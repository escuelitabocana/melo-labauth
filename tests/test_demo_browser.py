"""Chromium clicks through the localhost demo and saves screenshots to screenshots/.

Run it with scripts/e2e.sh. Without Playwright installed (as in CI) it is skipped.
"""
import os
import re
import threading
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from werkzeug.serving import make_server

from demo.app import create_app

REQUIRED = os.environ.get("LABAUTH_E2E") == "1"
SCREENSHOTS = Path(__file__).resolve().parents[1] / "screenshots"
try:
    from playwright.sync_api import Error, expect, sync_playwright
except ImportError:
    if REQUIRED:
        raise
    pytest.skip("Playwright is not installed; scripts/e2e.sh runs this", allow_module_level=True)


@pytest.fixture
def base_url(tmp_path):
    outbox = []
    server = make_server("127.0.0.1", 0, None)
    base = f"http://localhost:{server.server_port}"
    server.app = create_app(create_engine(f"sqlite:///{tmp_path / 'demo.sqlite3'}"),
                            lambda to, subject, text: outbox.append(text), base)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield base, outbox
    server.shutdown()


@pytest.fixture
def page():
    with sync_playwright() as playwright:
        try:
            browser = playwright.chromium.launch()
        except Error:
            if REQUIRED:
                raise
            pytest.skip("Chromium is not installed; scripts/e2e.sh installs it")
        yield browser.new_page()
        browser.close()


def test_sign_up_verify_log_in_out_reset_and_change_in_chromium(base_url, page):
    base, outbox = base_url
    SCREENSHOTS.mkdir(exist_ok=True)
    result = page.get_by_role("status")

    def shot(name):
        page.screenshot(path=SCREENSHOTS / f"{name}.png", full_page=True)

    def log_in(password="correct horse battery", page=page):
        page.goto(base + "/login")
        page.get_by_label("Email").fill("ada@example.com")
        page.get_by_label("Password").fill(password)
        page.get_by_role("button", name="Log in").click()
        return page.get_by_role("status")

    page.goto(base + "/signup")
    page.get_by_label("Email").fill("ada@example.com")
    page.get_by_label("Password").fill("correct horse battery")
    page.get_by_role("button", name="Sign up").click()
    expect(result).to_have_text("Check the terminal for your verification link.")
    shot("01-signed-up")

    log_in()
    expect(result).to_have_text("Error: email_not_verified")
    shot("02-login-refused-before-verification")

    page.goto(re.search(r"http://\S+", outbox[-1]).group(0))
    page.get_by_role("button", name="Verify my email").click()
    expect(result).to_have_text("Your email is verified. You can log in now.")
    shot("03-verified")

    log_in()
    expect(result).to_have_text("Logged in as ada@example.com")
    cookie = next(c for c in page.context.cookies() if c["name"] == "labauth_session")
    assert cookie["httpOnly"] and cookie["sameSite"] == "Lax"
    shot("04-logged-in")

    page.get_by_role("button", name="Log out", exact=True).click()
    expect(result).to_have_text("You are logged out.")
    page.reload()
    expect(result).to_have_text("You are not logged in.")
    shot("05-logged-out")

    log_in()
    expect(result).to_have_text("Logged in as ada@example.com")
    shot("06-logged-in-again")

    page.goto(base + "/login")
    page.get_by_role("link", name="Forgot your password?").click()
    page.get_by_label("Email").fill("ada@example.com")
    page.get_by_role("button", name="Send reset link").click()
    expect(result).to_have_text("If that account exists, its reset link is in the terminal.")
    shot("07-reset-requested")

    link = re.search(r"http://\S+/reset\?token=\S+", outbox[-1]).group(0)
    page.goto(link)
    page.get_by_label("New password").fill("a brand new secret")
    page.get_by_role("button", name="Set new password").click()
    expect(result).to_contain_text("Your password is changed")
    shot("08-password-reset")

    page.goto(base + "/")
    expect(result).to_have_text("You are not logged in.")  # the reset revoked the session
    page.goto(link)
    page.get_by_label("New password").fill("another new secret")
    page.get_by_role("button", name="Set new password").click()
    expect(result).to_have_text("Error: invalid_or_expired_token")
    shot("09-used-link-refused")

    log_in()
    expect(result).to_have_text("Error: invalid_credentials")
    log_in("a brand new secret")
    expect(result).to_have_text("Logged in as ada@example.com")
    shot("10-logged-in-with-new-password")

    other = page.context.browser.new_context().new_page()  # a second device
    expect(log_in("a brand new secret", other)).to_have_text("Logged in as ada@example.com")
    page.goto(base + "/")
    page.get_by_label("Current password").fill("wrong password")
    page.get_by_label("New password").fill("the changed secret")
    page.get_by_role("button", name="Change password").click()
    expect(result).to_have_text("Error: wrong_password")
    shot("11-change-refused-with-wrong-password")

    page.get_by_label("Current password").fill("a brand new secret")
    page.get_by_role("button", name="Change password").click()
    expect(result).to_have_text("Your password is changed and your other devices are logged out.")
    shot("12-password-changed")
    page.reload()
    expect(result).to_have_text("Logged in as ada@example.com")  # this session stays
    other.goto(base + "/")
    expect(other.get_by_role("status")).to_have_text("You are not logged in.")

    expect(log_in("the changed secret", other)).to_have_text("Logged in as ada@example.com")
    page.get_by_role("button", name="Log out other devices").click()
    expect(result).to_have_text("Your other devices are logged out.")
    shot("13-other-devices-logged-out")
    page.reload()
    expect(result).to_have_text("Logged in as ada@example.com")
    other.reload()
    expect(other.get_by_role("status")).to_have_text("You are not logged in.")

    for _ in range(10):  # the email's login limit is 10 per 15 minutes; this pushes past it
        log_in("not my password", other)
    expect(other.get_by_role("status")).to_have_text("Error: rate_limited")
    other.screenshot(path=SCREENSHOTS / "14-login-rate-limited.png", full_page=True)
