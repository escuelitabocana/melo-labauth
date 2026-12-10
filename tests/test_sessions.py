import logging
from datetime import timedelta

import pytest
from conftest import PASSWORD, link_token, log_in, sign_up
from sqlalchemy import select, update

from melo_labauth.blueprint import SESSION_COOKIE, _hash, _now
from melo_labauth.models import sessions


@pytest.fixture
def logged_in(client, outbox):
    sign_up(client, outbox)
    response = log_in(client)
    assert response.status_code == 200
    return response


def session_cookie(response):
    return next(h for h in response.headers.getlist("Set-Cookie") if h.startswith(SESSION_COOKIE))


def test_login_sets_a_secure_http_only_lax_cookie_for_30_days(logged_in):
    cookie = session_cookie(logged_in)
    assert "HttpOnly" in cookie and "Secure" in cookie and "SameSite=Lax" in cookie
    assert f"Max-Age={30 * 24 * 3600}" in cookie and "Path=/" in cookie


def test_the_database_stores_only_a_hash_of_the_browser_token(client, logged_in, engine):
    token = client.get_cookie(SESSION_COOKIE).value
    with engine.connect() as conn:
        row = conn.execute(select(sessions)).one()
    assert row.token_hash == _hash(token) and token not in row.token_hash
    assert row.expires_at - row.created_at == timedelta(days=30)


@pytest.mark.parametrize("email, password", [
    ("ada@example.com", "wrong password"),
    ("nobody@example.com", PASSWORD),
    ("", ""),
])
def test_login_refuses_wrong_credentials(client, outbox, email, password):
    sign_up(client, outbox)
    response = log_in(client, email, password)
    assert response.status_code == 401 and response.json == {"error": "invalid_credentials"}
    assert client.get_cookie(SESSION_COOKIE) is None


def test_me_returns_the_current_user(client, logged_in):
    response = client.get("/auth/me")
    assert response.status_code == 200
    assert response.json["user"]["email"] == "ada@example.com"
    assert response.json["csrf_token"] == logged_in.json["csrf_token"]


def test_me_rejects_missing_and_invalid_sessions(client, outbox):
    assert client.get("/auth/me").status_code == 401
    client.set_cookie(SESSION_COOKIE, "made-up-token")
    assert client.get("/auth/me").json == {"error": "not_authenticated"}


def test_expired_sessions_are_rejected(client, logged_in, engine):
    with engine.begin() as conn:
        conn.execute(update(sessions).values(expires_at=_now() - timedelta(seconds=1)))
    assert client.get("/auth/me").status_code == 401


def test_sessions_renew_while_used(client, logged_in, engine):
    with engine.begin() as conn:
        conn.execute(update(sessions).values(expires_at=_now() + timedelta(days=2)))
    response = client.get("/auth/me")
    assert f"Max-Age={30 * 24 * 3600}" in session_cookie(response)
    with engine.connect() as conn:
        expires_at = conn.execute(select(sessions.c.expires_at)).scalar_one()
    assert expires_at > _now() + timedelta(days=29)


def test_a_fresh_session_is_not_rewritten_on_every_request(client, logged_in):
    assert "Set-Cookie" not in client.get("/auth/me").headers


def test_sessions_survive_a_server_restart(client, logged_in, make_app):
    token = client.get_cookie(SESSION_COOKIE).value
    restarted = make_app().test_client()
    restarted.set_cookie(SESSION_COOKIE, token)
    assert restarted.get("/auth/me").status_code == 200


def test_logout_needs_the_csrf_token_and_ends_the_session(client, logged_in, make_app):
    token = client.get_cookie(SESSION_COOKIE).value
    csrf = logged_in.json["csrf_token"]
    response = client.post("/auth/logout", headers={"X-CSRF-Token": csrf})
    assert response.status_code == 200
    assert "Max-Age=0" in session_cookie(response)
    assert client.get("/auth/me").status_code == 401
    replay = make_app().test_client()
    replay.set_cookie(SESSION_COOKIE, token)
    assert replay.get("/auth/me").status_code == 401
    assert replay.post("/auth/logout", headers={"X-CSRF-Token": csrf}).status_code == 401


@pytest.mark.parametrize("headers", [{}, {"X-CSRF-Token": ""}, {"X-CSRF-Token": "0" * 64}])
def test_logout_without_a_valid_csrf_token_is_refused(client, logged_in, headers):
    response = client.post("/auth/logout", headers=headers)
    assert response.status_code == 403 and response.json == {"error": "csrf_failed"}
    assert client.get("/auth/me").status_code == 200


def test_csrf_tokens_belong_to_one_session(client, outbox, logged_in, make_app):
    other = make_app().test_client()
    other_csrf = log_in(other).json["csrf_token"]
    assert client.post("/auth/logout", headers={"X-CSRF-Token": other_csrf}).status_code == 403


def test_logout_without_a_session_is_refused(client):
    assert client.post("/auth/logout").status_code == 401


def test_cookies_stay_secure_by_default_on_localhost(make_app, outbox):
    client = make_app().test_client()
    sign_up(client, outbox)
    assert "Secure" in session_cookie(client.post(
        "http://localhost/auth/login", json={"email": "ada@example.com", "password": PASSWORD}))


@pytest.mark.parametrize("host, secure", [
    ("localhost:5000", False), ("127.0.0.1", False), ("[::1]:8000", False),
    ("example.com", True), ("localhost.example.com", True),
])
def test_the_localhost_demo_option_drops_secure_only_for_localhost(make_app, outbox, host, secure):
    client = make_app(insecure_localhost_cookies=True).test_client()
    sign_up(client, outbox)
    response = client.post(f"http://{host}/auth/login",
                           json={"email": "ada@example.com", "password": PASSWORD})
    assert ("Secure" in session_cookie(response)) is secure


def test_nothing_secret_reaches_the_logs(client, outbox, caplog):
    caplog.set_level(logging.DEBUG)
    sign_up(client, outbox, verify=False)
    link = link_token(outbox)
    client.post("/auth/verify", json={"token": link})
    token = log_in(client).headers["Set-Cookie"].split(";")[0].split("=", 1)[1]
    client.get("/auth/me")
    for secret in ("ada@example.com", PASSWORD, link, token):
        assert secret not in caplog.text
