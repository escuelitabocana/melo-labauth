from datetime import timedelta

import pytest
from conftest import PASSWORD, link_token, log_in, sign_up
from sqlalchemy import select, update

from melo_labauth import create_blueprint
from melo_labauth.blueprint import _hash
from melo_labauth.models import email_tokens, users


def test_sign_up_emails_a_verification_link_and_stores_only_hashes(client, outbox, engine):
    sign_up(client, outbox, email=" Ada@Example.com ", verify=False)
    assert outbox[0][0] == "ada@example.com"
    token = link_token(outbox)
    assert len(token) >= 40
    with engine.connect() as conn:
        user = conn.execute(select(users)).one()
        stored = conn.execute(select(email_tokens)).one()
    assert user.password_hash.startswith("scrypt:")
    assert PASSWORD not in user.password_hash
    assert stored.token_hash == _hash(token) and token not in stored.token_hash
    assert stored.expires_at - stored.created_at == timedelta(hours=24)


def test_each_sign_up_gets_a_different_link(client, outbox):
    sign_up(client, outbox, email="a@example.com", verify=False)
    sign_up(client, outbox, email="b@example.com", verify=False)
    assert link_token(outbox[:1]) != link_token(outbox)


@pytest.mark.parametrize("body, error", [
    ({"email": "not-an-email", "password": PASSWORD}, "invalid_email"),
    ({"email": "ada@example.com", "password": "123456789"}, "password_length"),
    ({"email": "ada@example.com", "password": "x" * 1025}, "password_length"),
    ({"email": "ada@example.com", "password": 12345678901}, "password_length"),
])
def test_sign_up_refuses_bad_input(client, outbox, body, error):
    response = client.post("/auth/signup", json=body)
    assert response.status_code == 400 and response.json == {"error": error}
    assert outbox == []


def test_a_ten_character_password_is_enough(client, outbox):
    sign_up(client, outbox, password="0123456789")
    assert log_in(client, password="0123456789").status_code == 200


def test_sign_up_of_a_taken_email_keeps_the_account_and_tells_only_its_inbox(client, outbox):
    sign_up(client, outbox)
    response = client.post("/auth/signup", json={"email": "ADA@example.com",
                                                 "password": "an attacker's password"})
    assert response.status_code == 201 and len(outbox) == 2
    assert outbox[-1][0] == "ada@example.com" and "already has an account" in outbox[-1][1]
    assert "token=" not in outbox[-1][1]
    assert log_in(client).status_code == 200
    assert log_in(client, password="an attacker's password").status_code == 401


def test_signing_up_again_before_verifying_sends_a_link_that_sets_the_new_password(
        client, outbox, engine):
    # An attacker pre-registers the victim's address; the victim signs up and verifies.
    sign_up(client, outbox, password="an attacker's password", verify=False)
    attackers_link = link_token(outbox)
    sign_up(client, outbox, email="ADA@example.com", verify=False)
    assert client.post("/auth/verify", json={"token": link_token(outbox)}).status_code == 200
    assert log_in(client, password="an attacker's password").status_code == 401
    assert log_in(client).status_code == 200
    # The earlier sign-up's link is dead and cannot swap the password back.
    response = client.post("/auth/verify", json={"token": attackers_link})
    assert response.status_code == 400 and response.json == {"error": "invalid_or_expired_token"}
    assert log_in(client).status_code == 200
    with engine.connect() as conn:
        assert all(row.password_hash is None for row in conn.execute(select(email_tokens)))


def test_the_first_sign_ups_link_sets_the_first_password(client, outbox):
    sign_up(client, outbox, verify=False)
    first_link = link_token(outbox)
    sign_up(client, outbox, password="another password", verify=False)
    assert client.post("/auth/verify", json={"token": first_link}).status_code == 200
    assert log_in(client, password="another password").status_code == 401
    assert log_in(client).status_code == 200


def test_a_failed_delivery_rolls_the_sign_up_back(make_app, engine):
    def broken(to, subject, text):
        raise RuntimeError("mail down")
    client = make_app(send_email=broken).test_client()
    body = {"email": "a@example.com", "password": PASSWORD}
    assert client.post("/auth/signup", json=body).status_code == 500
    with engine.connect() as conn:
        assert conn.execute(select(users)).first() is None


def test_post_endpoints_require_a_json_body(client):
    for path in ("/auth/signup", "/auth/verify", "/auth/login"):
        form = client.post(path, data={"email": "a@example.com", "password": PASSWORD})
        assert form.status_code == 415
        assert client.post(path, json=["a"]).status_code == 400


@pytest.mark.parametrize("verify_url, reset_url", [
    ("https://app.test/verify", "https://app.test/reset?token={token}"),
    ("https://app.test/verify?token={token}", "https://app.test/reset"),
])
def test_link_urls_need_a_placeholder(engine, verify_url, reset_url):
    with pytest.raises(ValueError):
        create_blueprint(engine, print, verify_url, reset_url)


def test_unverified_users_cannot_log_in(client, outbox):
    sign_up(client, outbox, verify=False)
    response = log_in(client)
    assert response.status_code == 403 and response.json == {"error": "email_not_verified"}
    assert "Set-Cookie" not in response.headers


def test_a_verification_link_works_once(client, outbox):
    sign_up(client, outbox, verify=False)
    token = link_token(outbox)
    assert client.post("/auth/verify", json={"token": token}).status_code == 200
    again = client.post("/auth/verify", json={"token": token})
    assert again.status_code == 400 and again.json == {"error": "invalid_or_expired_token"}
    assert log_in(client).status_code == 200


def test_an_expired_verification_link_fails(client, outbox, engine):
    sign_up(client, outbox, verify=False)
    with engine.begin() as conn:
        row = conn.execute(select(email_tokens)).one()
        conn.execute(update(email_tokens).values(expires_at=row.created_at))
    assert client.post("/auth/verify", json={"token": link_token(outbox)}).status_code == 400
    assert log_in(client).status_code == 403


def test_a_link_just_inside_24_hours_still_works(client, outbox, engine):
    sign_up(client, outbox, verify=False)
    with engine.begin() as conn:
        row = conn.execute(select(email_tokens)).one()
        conn.execute(update(email_tokens).values(
            expires_at=row.expires_at - timedelta(hours=23, minutes=59)))
    assert client.post("/auth/verify", json={"token": link_token(outbox)}).status_code == 200


@pytest.mark.parametrize("token", ["", "nope", None, 42])
def test_invalid_verification_links_fail(client, outbox, token):
    sign_up(client, outbox, verify=False)
    assert client.post("/auth/verify", json={"token": token}).status_code == 400
    assert log_in(client).status_code == 403
