import logging
from datetime import timedelta

import pytest
from conftest import PASSWORD, log_in, sign_up
from sqlalchemy import event, select, update

from melo_labauth.blueprint import SESSION_COOKIE, _now
from melo_labauth.models import sessions, users

NEW_PASSWORD = "a brand new secret"


@pytest.fixture
def devices(client, outbox, make_app):
    """Three independent sessions of one user: (client, csrf_token) each."""
    sign_up(client, outbox)
    result = []
    for device in (client, make_app().test_client(), make_app().test_client()):
        response = log_in(device)
        assert response.status_code == 200
        result.append((device, response.json["csrf_token"]))
    return result


def change(device, csrf, current=PASSWORD, new=NEW_PASSWORD):
    return device.post("/auth/password", headers={"X-CSRF-Token": csrf},
                       json={"current_password": current, "new_password": new})


def logged_in(device):
    return device.get("/auth/me").status_code == 200


def password_hash(engine):
    with engine.connect() as conn:
        return conn.execute(select(users.c.password_hash)).scalar_one()


def test_sessions_are_independent(devices):
    tokens = {device.get_cookie(SESSION_COOKIE).value for device, _ in devices}
    assert len(tokens) == 3 and len({csrf for _, csrf in devices}) == 3
    (first, csrf), *others = devices
    assert first.post("/auth/logout", headers={"X-CSRF-Token": csrf}).status_code == 200
    assert not logged_in(first) and all(logged_in(device) for device, _ in others)


def test_changing_the_password_keeps_only_the_current_session(devices, engine):
    (device, csrf), *others = devices
    response = change(device, csrf)
    assert response.status_code == 200 and response.json == {"status": "password_changed"}
    assert "Set-Cookie" not in response.headers
    assert logged_in(device) and not any(logged_in(other) for other, _ in others)
    stored = password_hash(engine)
    assert stored.startswith("scrypt:") and NEW_PASSWORD not in stored
    assert log_in(others[0][0]).status_code == 401
    assert log_in(others[0][0], password=NEW_PASSWORD).status_code == 200


def test_a_wrong_current_password_changes_nothing(devices, engine):
    (device, csrf), *_ = devices
    before = password_hash(engine)
    for current in ("wrong password", "", None, 42):
        response = change(device, csrf, current=current)
        assert response.status_code == 403 and response.json == {"error": "wrong_password"}
    assert password_hash(engine) == before
    assert all(logged_in(d) for d, _ in devices)


@pytest.mark.parametrize("new", ["123456789", "x" * 1025, 12345678901, None])
def test_the_new_password_must_follow_the_rules(devices, engine, new):
    (device, csrf), *_ = devices
    before = password_hash(engine)
    response = change(device, csrf, new=new)
    assert response.status_code == 400 and response.json == {"error": "password_length"}
    assert password_hash(engine) == before and all(logged_in(d) for d, _ in devices)


@pytest.mark.parametrize("path", ["/auth/password", "/auth/logout-others"])
def test_unauthenticated_requests_are_refused(client, path):
    response = client.post(path, json={"current_password": PASSWORD, "new_password": NEW_PASSWORD})
    assert response.status_code == 401 and response.json == {"error": "not_authenticated"}


@pytest.mark.parametrize("path", ["/auth/password", "/auth/logout-others"])
@pytest.mark.parametrize("headers", [{}, {"X-CSRF-Token": ""}, {"X-CSRF-Token": "0" * 64}])
def test_csrf_invalid_requests_are_refused(devices, engine, path, headers):
    (device, _), (_, other_csrf), _ = devices
    before = password_hash(engine)
    for h in (headers, {"X-CSRF-Token": other_csrf}):
        response = device.post(path, headers=h, json={"current_password": PASSWORD,
                                                      "new_password": NEW_PASSWORD})
        assert response.status_code == 403 and response.json == {"error": "csrf_failed"}
    assert password_hash(engine) == before and all(logged_in(d) for d, _ in devices)


def test_a_change_needs_a_json_body(devices):
    (device, csrf), *_ = devices
    headers = {"X-CSRF-Token": csrf}
    assert device.post("/auth/password", headers=headers, data={"a": "b"}).status_code == 415
    assert device.post("/auth/password", headers=headers, json=["a"]).status_code == 400


def test_a_failed_change_changes_nothing(devices, engine):
    (device, csrf), *_ = devices
    before = password_hash(engine)

    def fail_on_session_revocation(conn, cursor, statement, *args):
        if statement.startswith("DELETE FROM labauth_sessions"):
            raise RuntimeError("database down")
    event.listen(engine, "before_cursor_execute", fail_on_session_revocation)
    assert change(device, csrf).status_code == 500
    event.remove(engine, "before_cursor_execute", fail_on_session_revocation)
    assert password_hash(engine) == before and all(logged_in(d) for d, _ in devices)


def test_logging_out_other_devices_keeps_the_current_session(devices, engine):
    (device, csrf), *others = devices
    before = password_hash(engine)
    response = device.post("/auth/logout-others", headers={"X-CSRF-Token": csrf})
    assert response.status_code == 200
    assert response.json == {"status": "other_sessions_logged_out"}
    assert logged_in(device) and not any(logged_in(other) for other, _ in others)
    assert password_hash(engine) == before


def test_other_users_sessions_are_untouched(client, outbox, devices, make_app):
    bob = make_app().test_client()
    sign_up(bob, outbox, email="bob@example.com")
    assert log_in(bob, email="bob@example.com").status_code == 200
    (device, csrf), *_ = devices
    assert device.post("/auth/logout-others", headers={"X-CSRF-Token": csrf}).status_code == 200
    assert change(device, csrf).status_code == 200
    assert logged_in(bob)


def test_sessions_stay_valid_across_a_restart_until_logout_or_expiry(devices, make_app, engine):
    restarted = []
    for device, csrf in devices:
        client = make_app().test_client()  # a fresh app on the same database
        client.set_cookie(SESSION_COOKIE, device.get_cookie(SESSION_COOKIE).value)
        restarted.append((client, csrf))
    assert all(logged_in(d) for d, _ in restarted)
    (first, csrf), (second, _), (third, _) = restarted
    assert first.post("/auth/logout", headers={"X-CSRF-Token": csrf}).status_code == 200
    assert not logged_in(first) and logged_in(second) and logged_in(third)
    token = third.get_cookie(SESSION_COOKIE).value
    with engine.begin() as conn:
        conn.execute(update(sessions).values(expires_at=_now() - timedelta(seconds=1)))
    again = make_app().test_client()
    again.set_cookie(SESSION_COOKIE, token)
    assert not logged_in(second) and not logged_in(again)


def test_a_change_after_a_restart_still_revokes_the_others(devices, make_app):
    (device, csrf), *others = devices
    restarted = make_app().test_client()
    restarted.set_cookie(SESSION_COOKIE, device.get_cookie(SESSION_COOKIE).value)
    assert change(restarted, csrf).status_code == 200
    assert logged_in(restarted) and not any(logged_in(other) for other, _ in others)


def test_nothing_secret_from_a_change_reaches_the_logs(devices, caplog):
    caplog.set_level(logging.DEBUG)
    (device, csrf), *_ = devices
    change(device, csrf)
    device.post("/auth/logout-others", headers={"X-CSRF-Token": csrf})
    for secret in ("ada@example.com", PASSWORD, NEW_PASSWORD, csrf, SESSION_COOKIE + "="):
        assert secret not in caplog.text
