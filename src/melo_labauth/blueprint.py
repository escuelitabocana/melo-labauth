"""The JSON blueprint: sign-up, email verification, login, logout, current-user lookup,
password reset by emailed link, password change and logging out other devices.

Login and reset requests are rate-limited by email and by client IP, in the database. Sign-up and
reset requests answer the same whether or not the address has an account.

Nothing here logs: passwords, tokens, links and addresses must never reach a log.
"""
import hashlib
import hmac
import secrets
from datetime import UTC, datetime, timedelta
from functools import cache
from urllib.parse import urlsplit

from flask import Blueprint, abort, jsonify, make_response, request
from sqlalchemy import delete, func, insert, select, update
from sqlalchemy.exc import IntegrityError
from werkzeug.security import check_password_hash, generate_password_hash

from .models import email_tokens, rate_limit_hits, sessions, users

SESSION_COOKIE = "labauth_session"
CSRF_HEADER = "X-CSRF-Token"
SESSION_LIFETIME = timedelta(days=30)
SESSION_RENEW_AFTER = timedelta(days=1)
VERIFY_LIFETIME = timedelta(hours=24)
RESET_LIFETIME = timedelta(hours=1)
MIN_PASSWORD_LENGTH = 10
MAX_PASSWORD_LENGTH = 1024
LOCALHOSTS = {"localhost", "127.0.0.1", "::1"}
# (action, dimension) -> (most requests, per window). Override any of them in create_blueprint.
DEFAULT_RATE_LIMITS = {
    ("login", "email"): (10, timedelta(minutes=15)),
    ("login", "ip"): (50, timedelta(minutes=15)),
    ("reset", "email"): (5, timedelta(hours=1)),
    ("reset", "ip"): (20, timedelta(hours=1)),
}


def _now():
    return datetime.now(UTC).replace(tzinfo=None)


def _hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def _hash_password(password):
    return generate_password_hash(password, method="scrypt")


@cache
def _dummy_hash():
    return _hash_password(secrets.token_urlsafe(16))


def _csrf_token(session_token):
    return hmac.new(session_token.encode(), b"labauth-csrf", hashlib.sha256).hexdigest()


def _error(code, status):
    return jsonify(error=code), status


def _json_body():
    # Requiring application/json also makes cross-site form posts impossible without CORS.
    data = request.get_json(silent=True) if request.is_json else None
    if not isinstance(data, dict):
        abort(make_response(*_error("json_required", 400 if request.is_json else 415)))
    return data


def _text(data, key):
    value = data.get(key)
    return value if isinstance(value, str) else ""


def _email(data):
    email = _text(data, "email").strip().lower()
    local, _, domain = email.partition("@")
    return email if local and "." in domain and len(email) <= 254 and " " not in email else ""


def _issue_token(conn, user_id, purpose, lifetime, now, password_hash=None):
    token = secrets.token_urlsafe(32)
    conn.execute(insert(email_tokens).values(
        user_id=user_id, purpose=purpose, token_hash=_hash(token), created_at=now,
        expires_at=now + lifetime, password_hash=password_hash,
    ))
    return token


def _consume_token(conn, token, purpose, now):
    """Mark an emailed link used and return its row, or None if it is not usable."""
    row = conn.execute(select(email_tokens).where(
        email_tokens.c.token_hash == _hash(token), email_tokens.c.purpose == purpose,
    )).first()
    if not token or row is None or row.used_at is not None or row.expires_at <= now:
        return None
    used = conn.execute(update(email_tokens).where(
        email_tokens.c.id == row.id, email_tokens.c.used_at.is_(None),
    ).values(used_at=now, password_hash=None))
    return row if used.rowcount == 1 else None


def create_blueprint(engine, send_email, verify_url, reset_url, *,
                     insecure_localhost_cookies=False, rate_limits=None, name="labauth"):
    """Build the blueprint.

    `send_email(to, subject, text)` is the host's delivery function. `verify_url` and
    `reset_url` are the pages that receive the emailed links, each with a `{token}`
    placeholder. `insecure_localhost_cookies` drops the Secure cookie flag only for requests
    addressed to localhost (local demo only). `rate_limits` overrides entries of
    `DEFAULT_RATE_LIMITS`.
    """
    for url in (verify_url, reset_url):
        if "{token}" not in url:
            raise ValueError("verify_url and reset_url need a {token} placeholder")
    limits = {**DEFAULT_RATE_LIMITS, **(rate_limits or {})}
    if set(limits) != set(DEFAULT_RATE_LIMITS):
        raise ValueError("unknown rate limit: " + repr(set(limits) - set(DEFAULT_RATE_LIMITS)))
    bp = Blueprint(name, __name__)

    def cookie_secure():
        host = urlsplit("//" + request.host).hostname
        return not (insecure_localhost_cookies and host in LOCALHOSTS)

    def set_session_cookie(response, token):
        response.set_cookie(SESSION_COOKIE, token, max_age=int(SESSION_LIFETIME.total_seconds()),
                            httponly=True, secure=cookie_secure(), samesite="Lax", path="/")

    def delete_session_cookie(response):
        response.delete_cookie(SESSION_COOKIE, path="/", httponly=True, secure=cookie_secure(),
                               samesite="Lax")

    def current_session(conn):
        token = request.cookies.get(SESSION_COOKIE)
        if not token:
            return None, None
        row = conn.execute(
            select(sessions.c.id, sessions.c.expires_at, users.c.id.label("user_id"),
                   users.c.email)
            .join(users, users.c.id == sessions.c.user_id)
            .where(sessions.c.token_hash == _hash(token), sessions.c.expires_at > _now())
        ).first()
        return (row, token) if row else (None, None)

    def authenticated(conn):
        """The current session, after checking its CSRF token; otherwise abort with 401/403."""
        row, token = current_session(conn)
        if row is None:
            abort(make_response(*_error("not_authenticated", 401)))
        if not hmac.compare_digest(request.headers.get(CSRF_HEADER, ""), _csrf_token(token)):
            abort(make_response(*_error("csrf_failed", 403)))
        return row

    def revoke_other_sessions(conn, row):
        conn.execute(delete(sessions).where(sessions.c.user_id == row.user_id,
                                            sessions.c.id != row.id))

    def rate_limited(action, email):
        """Count this request against its email and IP; True if either is over its limit.

        Every request counts, allowed or not, in its own committed transaction.
        """
        now, over = _now(), False
        with engine.begin() as conn:
            for dimension, value in (("email", email), ("ip", request.remote_addr or "")):
                if dimension == "email" and not value:
                    continue
                most, window = limits[action, dimension]
                key = _hash(f"{action}:{dimension}:{value}")
                conn.execute(delete(rate_limit_hits).where(
                    rate_limit_hits.c.key_hash == key, rate_limit_hits.c.created_at <= now - window,
                ))
                conn.execute(insert(rate_limit_hits).values(key_hash=key, created_at=now))
                hits = conn.execute(select(func.count()).where(
                    rate_limit_hits.c.key_hash == key)).scalar_one()
                over = over or hits > most
        return over

    def user_payload(row, token):
        return {"user": {"id": row.user_id, "email": row.email}, "csrf_token": _csrf_token(token)}

    @bp.post("/signup")
    def signup():
        data = _json_body()
        email, password = _email(data), _text(data, "password")
        if not email:
            return _error("invalid_email", 400)
        if not MIN_PASSWORD_LENGTH <= len(password) <= MAX_PASSWORD_LENGTH:
            return _error("password_length", 400)
        now, password_hash = _now(), _hash_password(password)  # hashed either way: same work
        try:
            with engine.begin() as conn:
                user = conn.execute(select(users).where(users.c.email == email)).first()
                if user is None:
                    user_id = conn.execute(insert(users).values(
                        email=email, password_hash=password_hash, created_at=now,
                    )).inserted_primary_key[0]
                elif user.email_verified_at is None:
                    # A new link carrying this password; whoever proves the inbox sets it.
                    user_id = user.id
                else:
                    # Only the owner's inbox learns the account exists; the response does not.
                    send_email(email, "You already have an account",
                               "Someone tried to sign up with this address, which already has "
                               "an account. Log in, or reset your password if you forgot it.\n")
                    user_id = None
                if user_id is not None:
                    token = _issue_token(conn, user_id, "verify", VERIFY_LIFETIME, now,
                                         password_hash)
                    # Inside the transaction: if delivery fails, the sign-up rolls back.
                    send_email(email, "Verify your email address",
                               "Open this link within 24 hours to verify your email address:\n\n"
                               + verify_url.format(token=token) + "\n")
        except IntegrityError:
            pass  # a concurrent sign-up for the same address won; answer the same
        return jsonify(status="verification_sent"), 201

    @bp.post("/verify")
    def verify():
        token, now = _text(_json_body(), "token"), _now()
        with engine.begin() as conn:
            link = _consume_token(conn, token, "verify", now)
            if link is None:
                return _error("invalid_or_expired_token", 400)
            # The password is the one sent with this link's sign-up, not whichever came first, so
            # nobody can pre-register someone else's address with their own password.
            values = {"email_verified_at": now}
            if link.password_hash is not None:
                values["password_hash"] = link.password_hash
            conn.execute(update(users).where(
                users.c.id == link.user_id, users.c.email_verified_at.is_(None),
            ).values(**values))
            conn.execute(update(email_tokens).where(
                email_tokens.c.user_id == link.user_id, email_tokens.c.purpose == "verify",
                email_tokens.c.used_at.is_(None),
            ).values(used_at=now, password_hash=None))  # other sign-ups' links die with this one
        return jsonify(status="verified")

    @bp.post("/reset-request")
    def reset_request():
        email = _email(_json_body())
        if not email:
            return _error("invalid_email", 400)
        if rate_limited("reset", email):
            return _error("rate_limited", 429)
        with engine.begin() as conn:
            user = conn.execute(select(users.c.id).where(users.c.email == email)).first()
            if user is not None:
                token = _issue_token(conn, user.id, "reset", RESET_LIFETIME, _now())
                # Inside the transaction: if delivery fails, the link is not stored.
                send_email(email, "Reset your password",
                           "Open this link within 1 hour to choose a new password:\n\n"
                           + reset_url.format(token=token) + "\n")
        # The same answer whether or not the account exists.
        return jsonify(status="reset_sent"), 202

    @bp.post("/reset")
    def reset():
        data = _json_body()
        token, password = _text(data, "token"), _text(data, "password")
        if not MIN_PASSWORD_LENGTH <= len(password) <= MAX_PASSWORD_LENGTH:
            return _error("password_length", 400)
        password_hash, now = _hash_password(password), _now()
        # One transaction: the new password, the used link(s) and the revoked sessions commit
        # together or not at all.
        with engine.begin() as conn:
            link = _consume_token(conn, token, "reset", now)
            if link is None:
                return _error("invalid_or_expired_token", 400)
            user_id = link.user_id
            conn.execute(update(email_tokens).where(
                email_tokens.c.user_id == user_id, email_tokens.c.purpose == "reset",
                email_tokens.c.used_at.is_(None),
            ).values(used_at=now))  # older reset links die with this one
            conn.execute(update(users).where(users.c.id == user_id)
                         .values(password_hash=password_hash))
            conn.execute(delete(sessions).where(sessions.c.user_id == user_id))
        response = jsonify(status="password_reset")
        delete_session_cookie(response)
        return response

    @bp.post("/login")
    def login():
        data = _json_body()
        email, password = _email(data), _text(data, "password")
        if rate_limited("login", email):
            return _error("rate_limited", 429)
        with engine.begin() as conn:
            user = conn.execute(select(users).where(users.c.email == email)).first()
            if user is None:
                check_password_hash(_dummy_hash(), password)  # same work as a real check
                return _error("invalid_credentials", 401)
            if not check_password_hash(user.password_hash, password):
                return _error("invalid_credentials", 401)
            if user.email_verified_at is None:
                return _error("email_not_verified", 403)
            now, token = _now(), secrets.token_urlsafe(32)
            conn.execute(insert(sessions).values(
                user_id=user.id, token_hash=_hash(token), created_at=now,
                expires_at=now + SESSION_LIFETIME,
            ))
        response = jsonify(user={"id": user.id, "email": user.email},
                           csrf_token=_csrf_token(token))
        set_session_cookie(response, token)
        return response

    @bp.post("/logout")
    def logout():
        with engine.begin() as conn:
            row = authenticated(conn)
            conn.execute(delete(sessions).where(sessions.c.id == row.id))
        response = jsonify(status="logged_out")
        delete_session_cookie(response)
        return response

    @bp.post("/logout-others")
    def logout_others():
        with engine.begin() as conn:
            revoke_other_sessions(conn, authenticated(conn))
        return jsonify(status="other_sessions_logged_out")

    @bp.post("/password")
    def change_password():
        # One transaction: the new password and the revoked sessions commit together or not at
        # all. The current session stays.
        with engine.begin() as conn:
            row = authenticated(conn)
            data = _json_body()
            current, new = _text(data, "current_password"), _text(data, "new_password")
            if not MIN_PASSWORD_LENGTH <= len(new) <= MAX_PASSWORD_LENGTH:
                return _error("password_length", 400)
            stored = conn.execute(select(users.c.password_hash)
                                  .where(users.c.id == row.user_id)).scalar_one()
            if not check_password_hash(stored, current):
                return _error("wrong_password", 403)
            conn.execute(update(users).where(users.c.id == row.user_id)
                         .values(password_hash=_hash_password(new)))
            revoke_other_sessions(conn, row)
        return jsonify(status="password_changed")

    @bp.get("/me")
    def me():
        now = _now()
        with engine.begin() as conn:
            row, token = current_session(conn)
            if row is None:
                return _error("not_authenticated", 401)
            renew = row.expires_at < now + SESSION_LIFETIME - SESSION_RENEW_AFTER
            if renew:
                conn.execute(update(sessions).where(sessions.c.id == row.id)
                             .values(expires_at=now + SESSION_LIFETIME))
        response = jsonify(user_payload(row, token))
        if renew:
            set_session_cookie(response, token)
        return response

    return bp
