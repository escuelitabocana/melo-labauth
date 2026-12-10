import re

import pytest
from sqlalchemy import create_engine

from demo.app import PAGES, create_app, print_email


def test_the_demo_serves_its_pages_and_runs_the_flow_over_http_on_localhost(tmp_path):
    outbox = []
    app = create_app(create_engine(f"sqlite:///{tmp_path / 'demo.sqlite3'}"),
                     lambda to, subject, text: outbox.append(text), "http://localhost:8765")
    client = app.test_client()
    for path in PAGES:
        assert client.get(path).status_code == 200
    assert client.get("/static/demo.js").status_code == 200
    body = {"email": "ada@example.com", "password": "correct horse battery"}
    assert client.post("/auth/signup", json=body).status_code == 201
    link = re.search(r"http://localhost:8765/verify\?token=(\S+)", outbox[0])
    assert client.post("/auth/verify", json={"token": link.group(1)}).status_code == 200
    login = client.post("http://localhost:8765/auth/login", json=body)
    cookie = login.headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie and "Secure" not in cookie
    me = client.get("http://localhost:8765/auth/me")
    assert me.json["user"]["email"] == "ada@example.com"
    client.post("/auth/reset-request", json={"email": "ada@example.com"})
    link = re.search(r"http://localhost:8765/reset\?token=(\S+)", outbox[-1])
    new = {"token": link.group(1), "password": "a brand new secret"}
    assert client.post("http://localhost:8765/auth/reset", json=new).status_code == 200
    assert client.get("http://localhost:8765/auth/me").status_code == 401
    body["password"] = new["password"]
    login = client.post("http://localhost:8765/auth/login", json=body)
    csrf = {"X-CSRF-Token": login.json["csrf_token"]}
    change = {"current_password": body["password"], "new_password": "the changed secret"}
    assert client.post("http://localhost:8765/auth/password", json=change,
                       headers=csrf).status_code == 200
    assert client.post("http://localhost:8765/auth/logout-others", headers=csrf).status_code == 200
    assert client.get("http://localhost:8765/auth/me").status_code == 200


def test_the_demo_prints_emails_to_the_terminal(capsys):
    print_email("ada@example.com", "Verify", "http://localhost/verify?token=abc\n")
    assert "token=abc" in capsys.readouterr().err


@pytest.mark.parametrize("base_url", ["https://app.example", "http://localhost.example.com"])
def test_the_demo_refuses_to_run_anywhere_but_localhost(tmp_path, base_url):
    with pytest.raises(ValueError):
        create_app(create_engine(f"sqlite:///{tmp_path / 'demo.sqlite3'}"), print_email, base_url)
