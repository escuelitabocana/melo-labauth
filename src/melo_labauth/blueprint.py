"""The JSON blueprint: sign-up, email verification, login, logout and current-user lookup.

Nothing here logs: passwords, tokens, links and addresses must never reach a log.
"""
import hashlib
import hmac
import secrets
from datetime import UTC, datetime, timedelta
from functools import cache
from urllib.parse import urlsplit

from flask import Blueprint, abort, jsonify, make_response, request
from sqlalchemy import delete, insert, select, update
from sqlalchemy.exc import IntegrityError
from werkzeug.security import check_password_hash, generate_password_hash

from .models import email_tokens, sessions, users

SESSION_COOKIE = "labauth_session"
CSRF_HEADER = "X-CSRF-Token"
SESSION_LIFETIME = timedelta(days=30)
SESSION_RENEW_AFTER = timedelta(days=1)
VERIFY_LIFETIME = timedelta(hours=24)
MIN_PASSWORD_LENGTH = 10
MAX_PASSWORD_LENGTH = 1024
LOCALHOSTS = {"localhost", "127.0.0.1", "::1"}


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


def create_blueprint(engine, send_email, verify_url, *, insecure_localhost_cookies=False,
                     name="labauth"):
    """Build the blueprint.

    `send_email(to, subject, text)` is the host's delivery function. `verify_url` is the
    page that receives the link, with a `{token}` placeholder. `insecure_localhost_cookies`
    drops the Secure cookie flag only for requests addressed to localhost (local demo only).
    """
    if "{token}" not in verify_url:
        raise ValueError("verify_url needs a {token} placeholder")
    bp = Blueprint(name, __name__)

    def cookie_secure():
        host = urlsplit("//" + request.host).hostname
        return not (insecure_localhost_cookies and host in LOCALHOSTS)

    def set_session_cookie(response, token):
        response.set_cookie(SESSION_COOKIE, token, max_age=int(SESSION_LIFETIME.total_seconds()),
                            httponly=True, secure=cookie_secure(), samesite="Lax", path="/")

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
        now, token = _now(), secrets.token_urlsafe(32)
        try:
            with engine.begin() as conn:
                user_id = conn.execute(insert(users).values(
                    email=email, password_hash=_hash_password(password), created_at=now,
                )).inserted_primary_key[0]
                conn.execute(insert(email_tokens).values(
                    user_id=user_id, purpose="verify", token_hash=_hash(token), created_at=now,
                    expires_at=now + VERIFY_LIFETIME,
                ))
                # Inside the transaction: if delivery fails, the sign-up rolls back.
                send_email(email, "Verify your email address",
                           "Open this link within 24 hours to verify your email address:\n\n"
                           + verify_url.format(token=token) + "\n")
        except IntegrityError:
            return _error("email_taken", 409)
        return jsonify(status="verification_sent"), 201

    @bp.post("/verify")
    def verify():
        token, now = _text(_json_body(), "token"), _now()
        with engine.begin() as conn:
            row = conn.execute(select(email_tokens).where(
                email_tokens.c.token_hash == _hash(token), email_tokens.c.purpose == "verify",
            )).first()
            if not token or row is None or row.used_at is not None or row.expires_at <= now:
                return _error("invalid_or_expired_token", 400)
            used = conn.execute(update(email_tokens).where(
                email_tokens.c.id == row.id, email_tokens.c.used_at.is_(None),
            ).values(used_at=now))
            if used.rowcount != 1:
                return _error("invalid_or_expired_token", 400)
            conn.execute(update(users).where(
                users.c.id == row.user_id, users.c.email_verified_at.is_(None),
            ).values(email_verified_at=now))
        return jsonify(status="verified")

    @bp.post("/login")
    def login():
        data = _json_body()
        email, password = _email(data), _text(data, "password")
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
            row, token = current_session(conn)
            if row is None:
                return _error("not_authenticated", 401)
            if not hmac.compare_digest(request.headers.get(CSRF_HEADER, ""), _csrf_token(token)):
                return _error("csrf_failed", 403)
            conn.execute(delete(sessions).where(sessions.c.id == row.id))
        response = jsonify(status="logged_out")
        response.delete_cookie(SESSION_COOKIE, path="/", httponly=True, secure=cookie_secure(),
                               samesite="Lax")
        return response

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
