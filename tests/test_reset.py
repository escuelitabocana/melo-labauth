import logging
from datetime import timedelta

import pytest
from conftest import link_token, log_in, sign_up
from sqlalchemy import event, select, update

from melo_labauth.blueprint import SESSION_COOKIE, _hash
from melo_labauth.models import email_tokens, sessions, users

NEW_PASSWORD = "a brand new secret"


@pytest.fixture
def account(client, outbox):
    sign_up(client, outbox)
    assert log_in(client).status_code == 200


def request_reset(client, email="ada@example.com"):
    response = client.post("/auth/reset-request", json={"email": email})
    assert response.status_code == 202 and response.json == {"status": "reset_sent"}


def reset(client, token, password=NEW_PASSWORD):
    return client.post("/auth/reset", json={"token": token, "password": password})


def reset_rows(engine):
    with engine.connect() as conn:
        return conn.execute(select(email_tokens).where(email_tokens.c.purpose == "reset")).all()


def test_a_reset_link_sets_a_new_password(client, outbox, account, engine):
    request_reset(client, " ADA@example.com ")
    to, text = outbox[-1]
    assert to == "ada@example.com" and "https://app.test/reset?token=" in text
    token = link_token(outbox)
    assert len(token) >= 40
    [stored] = reset_rows(engine)
    assert stored.token_hash == _hash(token) and token not in stored.token_hash
    assert stored.expires_at - stored.created_at == timedelta(hours=1)
    response = reset(client, token)
    assert response.status_code == 200 and response.json == {"status": "password_reset"}
    with engine.connect() as conn:
        password_hash = conn.execute(select(users.c.password_hash)).scalar_one()
    assert password_hash.startswith("scrypt:") and NEW_PASSWORD not in password_hash
    assert log_in(client).status_code == 401
    assert log_in(client, password=NEW_PASSWORD).status_code == 200


def test_each_reset_request_gets_a_different_link(client, outbox, account):
    request_reset(client)
    request_reset(client)
    assert link_token(outbox[-2:-1]) != link_token(outbox)


def test_unknown_accounts_get_the_same_answer_and_no_email(client, outbox, account):
    count = len(outbox)
    request_reset(client, "nobody@example.com")
    assert len(outbox) == count


def test_a_reset_request_needs_a_valid_email(client, outbox):
    response = client.post("/auth/reset-request", json={"email": "not-an-email"})
    assert response.status_code == 400 and response.json == {"error": "invalid_email"}


def test_a_reset_revokes_every_session(client, outbox, account, make_app):
    other = make_app().test_client()
    assert log_in(other).status_code == 200
    request_reset(client)
    response = reset(make_app().test_client(), link_token(outbox))
    assert "Max-Age=0" in response.headers["Set-Cookie"]
    assert client.get("/auth/me").status_code == 401
    assert other.get("/auth/me").status_code == 401


def test_a_reset_link_works_once(client, outbox, account):
    request_reset(client)
    token = link_token(outbox)
    assert reset(client, token).status_code == 200
    again = reset(client, token, "yet another password")
    assert again.status_code == 400 and again.json == {"error": "invalid_or_expired_token"}
    assert log_in(client, password=NEW_PASSWORD).status_code == 200


def test_using_a_reset_link_kills_older_ones(client, outbox, account):
    request_reset(client)
    older = link_token(outbox)
    request_reset(client)
    assert reset(client, link_token(outbox)).status_code == 200
    assert reset(client, older, "yet another password").status_code == 400


def test_an_expired_reset_link_fails(client, outbox, account, engine):
    request_reset(client)
    with engine.begin() as conn:
        conn.execute(update(email_tokens).where(email_tokens.c.purpose == "reset")
                     .values(expires_at=email_tokens.c.created_at))
    assert reset(client, link_token(outbox)).status_code == 400
    assert log_in(client).status_code == 200


def test_a_reset_link_just_inside_an_hour_still_works(client, outbox, account, engine):
    request_reset(client)
    [row] = reset_rows(engine)
    with engine.begin() as conn:
        conn.execute(update(email_tokens).where(email_tokens.c.id == row.id)
                     .values(expires_at=row.expires_at - timedelta(minutes=59)))
    assert reset(client, link_token(outbox)).status_code == 200


@pytest.mark.parametrize("token", ["", "nope", None, 42])
def test_invalid_reset_links_fail(client, outbox, account, token):
    assert reset(client, token).status_code == 400
    assert log_in(client).status_code == 200


def test_a_verification_link_cannot_reset_a_password(client, outbox):
    sign_up(client, outbox, verify=False)
    assert reset(client, link_token(outbox)).status_code == 400


@pytest.mark.parametrize("password", ["123456789", "x" * 1025, 12345678901, None])
def test_a_reset_refuses_bad_passwords_and_keeps_the_link(client, outbox, account, password):
    request_reset(client)
    response = reset(client, link_token(outbox), password)
    assert response.status_code == 400 and response.json == {"error": "password_length"}
    assert reset(client, link_token(outbox), "0123456789").status_code == 200


def test_a_failed_reset_changes_nothing(client, outbox, account, engine):
    request_reset(client)

    def fail_on_session_revocation(conn, cursor, statement, *args):
        if statement.startswith("DELETE FROM labauth_sessions"):
            raise RuntimeError("database down")
    event.listen(engine, "before_cursor_execute", fail_on_session_revocation)
    assert reset(client, link_token(outbox)).status_code == 500
    event.remove(engine, "before_cursor_execute", fail_on_session_revocation)
    assert reset_rows(engine)[0].used_at is None
    with engine.connect() as conn:
        assert conn.execute(select(sessions)).first() is not None
    assert client.get("/auth/me").status_code == 200
    assert log_in(client).status_code == 200


def test_a_failed_delivery_stores_no_reset_link(make_app, client, outbox, account, engine):
    def broken(to, subject, text):
        raise RuntimeError("mail down")
    response = make_app(send_email=broken).test_client().post(
        "/auth/reset-request", json={"email": "ada@example.com"})
    assert response.status_code == 500 and reset_rows(engine) == []


def test_reset_endpoints_require_a_json_body(client):
    for path in ("/auth/reset-request", "/auth/reset"):
        assert client.post(path, data={"email": "a@example.com"}).status_code == 415
        assert client.post(path, json=["a"]).status_code == 400


def test_nothing_secret_from_a_reset_reaches_the_logs(client, outbox, account, caplog):
    caplog.set_level(logging.DEBUG)
    request_reset(client)
    token = link_token(outbox)
    reset(client, token)
    for secret in ("ada@example.com", NEW_PASSWORD, token, SESSION_COOKIE + "="):
        assert secret not in caplog.text
