"""Local-only demo: plain pages on localhost over the JSON blueprint. Not for production.

Emails are printed to the terminal here, and only here.
"""
import os
import sys
from urllib.parse import urlsplit

from flask import Flask
from sqlalchemy import create_engine

from melo_labauth import create_blueprint, metadata

PAGES = {"/": "index.html", "/signup": "signup.html", "/verify": "verify.html",
         "/login": "login.html", "/forgot": "forgot.html", "/reset": "reset.html"}


def print_email(to, subject, text):
    print(f"\n--- demo email to {to}: {subject}\n{text}---\n", file=sys.stderr, flush=True)


def create_app(engine, send_email, base_url):
    if urlsplit(base_url).hostname not in {"localhost", "127.0.0.1"}:
        raise ValueError("the demo prints emails and serves plain HTTP: localhost only")
    metadata.create_all(engine)  # a host app would run its own migration instead
    app = Flask(__name__)
    app.register_blueprint(create_blueprint(
        engine, send_email, base_url + "/verify?token={token}", base_url + "/reset?token={token}",
        insecure_localhost_cookies=True,  # plain HTTP on localhost only
    ), url_prefix="/auth")
    for path, page in PAGES.items():
        app.add_url_rule(path, page, lambda page=page: app.send_static_file(page))
    return app


if __name__ == "__main__":
    port = int(os.environ.get("LABAUTH_DEMO_PORT", "8765"))
    engine = create_engine("sqlite:///" + os.environ.get("LABAUTH_DEMO_DB", "demo.sqlite3"))
    create_app(engine, print_email, f"http://localhost:{port}").run("127.0.0.1", port)
