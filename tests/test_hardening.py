"""Rate limits, responses that don't hint which addresses have accounts, and no secret output."""
import re
from pathlib import Path

import pytest
from conftest import PASSWORD, log_in, sign_up
from sqlalchemy import func, select, update

from melo_labauth.blueprint import DEFAULT_RATE_LIMITS, SESSION_COOKIE
from melo_labauth.models import rate_limit_hits, users

PACKAGE = Path(__file__).resolve().parents[1] / "src" / "melo_labauth"
LIMITS = {("login", "email"): 3, ("login", "ip"): 5, ("reset", "email"): 2, ("reset", "ip"): 4}


@pytest.fixture
def limited(make_app):
    def make():
        return make_app(rate_limits={
            key: (most, DEFAULT_RATE_LIMITS[key][1]) for key, most in LIMITS.items()
        }).test_client()
    return make


def attempt(client, action, email, ip="198.51.100.7"):
    env = {"REMOTE_ADDR": ip}
    if action == "login":
        return client.post("/auth/login", json={"email": email, "password": "wrong password"},
                           environ_base=env)
    return client.post("/auth/reset-request", json={"email": email}, environ_base=env)


def age_hits(engine, by):
    with engine.begin() as conn:  # in Python: SQLite can't subtract intervals
        for row in conn.execute(select(rate_limit_hits)).all():
            conn.execute(update(rate_limit_hits).where(rate_limit_hits.c.id == row.id)
                         .values(created_at=row.created_at - by))


@pytest.mark.parametrize("action", ["login", "reset"])
def test_too_many_requests_for_one_email_are_refused_from_any_ip_until_the_window_ends(
        limited, engine, action):
    most, window = LIMITS[action, "email"], DEFAULT_RATE_LIMITS[action, "email"][1]
    for n in range(most):
        assert attempt(limited(), action, "ada@example.com", f"198.51.100.{n}").status_code != 429
    refused = attempt(limited(), action, "ADA@example.com", "203.0.113.1")
    assert refused.status_code == 429 and refused.json == {"error": "rate_limited"}
    assert attempt(limited(), action, "bob@example.com", "203.0.113.2").status_code != 429
    age_hits(engine, window * 0.9)
    assert attempt(limited(), action, "ada@example.com", "203.0.113.3").status_code == 429
    age_hits(engine, window)
    assert attempt(limited(), action, "ada@example.com", "203.0.113.4").status_code != 429


@pytest.mark.parametrize("action", ["login", "reset"])
def test_too_many_requests_from_one_ip_are_refused_for_any_email_until_the_window_ends(
        limited, engine, action):
    most, window = LIMITS[action, "ip"], DEFAULT_RATE_LIMITS[action, "ip"][1]
    for n in range(most):
        assert attempt(limited(), action, f"user{n}@example.com").status_code != 429
    assert attempt(limited(), action, "new@example.com").status_code == 429
    assert attempt(limited(), action, "new@example.com", "203.0.113.9").status_code != 429
    age_hits(engine, window)
    assert attempt(limited(), action, "other@example.com").status_code != 429


def test_the_ip_limit_counts_logins_without_a_valid_email(limited):
    for _ in range(LIMITS["login", "ip"]):
        assert attempt(limited(), "login", "").status_code == 401
    assert attempt(limited(), "login", "").status_code == 429


def test_a_rate_limited_login_is_refused_even_with_the_right_password(limited, outbox):
    client = limited()
    sign_up(client, outbox)
    for _ in range(LIMITS["login", "email"]):
        attempt(client, "login", "ada@example.com")
    response = log_in(client)
    assert response.status_code == 429 and client.get_cookie(SESSION_COOKIE) is None


def test_limits_live_in_the_database_hashed(limited, engine):
    attempt(limited(), "login", "ada@example.com")
    with engine.connect() as conn:
        keys = conn.execute(select(rate_limit_hits.c.key_hash)).scalars().all()
    assert len(keys) == 2 and all(re.fullmatch(r"[0-9a-f]{64}", k) for k in keys)


def test_expired_hits_are_cleaned_up(limited, engine):
    attempt(limited(), "reset", "ada@example.com")
    age_hits(engine, DEFAULT_RATE_LIMITS["reset", "email"][1])
    attempt(limited(), "reset", "ada@example.com")
    with engine.connect() as conn:
        assert conn.execute(select(func.count()).select_from(rate_limit_hits)).scalar() == 2


def test_unknown_rate_limits_are_refused(make_app):
    with pytest.raises(ValueError):
        make_app(rate_limits={("signup", "email"): (1, DEFAULT_RATE_LIMITS["login", "ip"][1])})


def same_response(first, second):
    assert first.status_code == second.status_code
    assert first.get_data() == second.get_data()
    assert sorted(first.headers.items()) == sorted(second.headers.items())


def test_sign_up_answers_the_same_for_new_unverified_and_verified_addresses(make_app, outbox):
    sign_up(make_app().test_client(), outbox, email="verified@example.com")
    sign_up(make_app().test_client(), outbox, email="pending@example.com", verify=False)
    responses = [make_app().test_client().post(
        "/auth/signup", json={"email": email, "password": PASSWORD}
    ) for email in ("new@example.com", "pending@example.com", "verified@example.com")]
    for response in responses[1:]:
        same_response(responses[0], response)
    assert responses[0].status_code == 201
    assert "Set-Cookie" not in responses[0].headers


def test_reset_requests_answer_the_same_for_known_and_unknown_addresses(make_app, outbox):
    sign_up(make_app().test_client(), outbox)
    known, unknown = (make_app().test_client().post("/auth/reset-request", json={"email": email})
                      for email in ("ada@example.com", "nobody@example.com"))
    same_response(known, unknown)
    assert known.status_code == 202 and "Set-Cookie" not in known.headers


def test_the_package_never_prints_or_logs():
    for source in PACKAGE.glob("*.py"):
        text = source.read_text()
        pattern = r"\bprint\(|import logging|getLogger|sys\.std(out|err)"
        assert not re.search(pattern, text), source.name


def test_password_changes_store_only_scrypt_hashes(client, outbox, engine):
    sign_up(client, outbox)
    with engine.connect() as conn:
        stored = conn.execute(select(users.c.password_hash)).scalar_one()
    assert stored.startswith("scrypt:") and PASSWORD not in stored
