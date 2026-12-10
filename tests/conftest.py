import re

import pytest
from flask import Flask
from sqlalchemy import create_engine

from melo_labauth import create_blueprint, metadata

PASSWORD = "correct horse battery"


@pytest.fixture
def engine(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'auth.sqlite3'}")
    metadata.create_all(engine)  # stands in for the host app's migration
    return engine


@pytest.fixture
def outbox():
    return []


@pytest.fixture
def make_app(engine, outbox):
    def make(send_email=None, **options):
        app = Flask(__name__)
        send_email = send_email or (lambda to, subject, text: outbox.append((to, text)))
        bp = create_blueprint(engine, send_email, "https://app.test/verify?token={token}",
                              "https://app.test/reset?token={token}", **options)
        app.register_blueprint(bp, url_prefix="/auth")
        return app
    return make


@pytest.fixture
def client(make_app):
    return make_app().test_client()


def link_token(outbox):
    return re.search(r"token=(\S+)", outbox[-1][1]).group(1)


def sign_up(client, outbox, email="ada@example.com", password=PASSWORD, verify=True):
    response = client.post("/auth/signup", json={"email": email, "password": password})
    assert response.status_code == 201, response.json
    if verify:
        assert client.post("/auth/verify", json={"token": link_token(outbox)}).status_code == 200


def log_in(client, email="ada@example.com", password=PASSWORD):
    return client.post("/auth/login", json={"email": email, "password": password})
