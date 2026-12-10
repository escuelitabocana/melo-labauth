# melo-labauth

Shared sign-up, login and account auth for the lab's Flask apps, on SQLAlchemy.

Status: being built (see `ROADMAP.md`). This first slice (sign-up, email verification, login,
logout, current user) is **for the local demo only, not production or release**: rate limits and
responses that hide whether an account exists arrive in a later slice.

## Install

Pin a released tag:

```
uv add "melo-labauth @ git+https://github.com/escuelitabocana/melo-labauth@v0.1.0"
```

## Integrate

```python
from melo_labauth import create_blueprint, metadata

def send_email(to, subject, text):  # your delivery; labauth never logs addresses or links
    ...

app.register_blueprint(
    create_blueprint(engine, send_email, "https://app.example/verify?token={token}"),
    url_prefix="/auth",
)
```

- `engine` is a SQLAlchemy engine. `metadata` holds the tables `labauth_users`,
  `labauth_sessions` and `labauth_email_tokens`; create them in your own migration (with
  Alembic, include `metadata` in `target_metadata` and autogenerate).
- `verify_url` is your page for the emailed link; it should POST the token to `/verify`.
- Session cookies (`labauth_session`, path `/`) are HttpOnly, Secure and SameSite=Lax.
  `insecure_localhost_cookies=True` drops Secure only for requests addressed to localhost; it is
  for the local demo, never production.

## JSON API

POST bodies must be JSON (`Content-Type: application/json`). Errors are `{"error": "<code>"}`.

| Request | Success | Refusals |
| --- | --- | --- |
| `POST /signup {email, password}` | 201, emails a verification link | 400 `invalid_email`, `password_length` (10–1024 chars); 409 `email_taken` |
| `POST /verify {token}` | 200 | 400 `invalid_or_expired_token` (unknown, used, or older than 24 hours) |
| `POST /login {email, password}` | 200 `{user, csrf_token}`, sets the session cookie | 401 `invalid_credentials`; 403 `email_not_verified` |
| `GET /me` | 200 `{user, csrf_token}` | 401 `not_authenticated` |
| `POST /logout` with header `X-CSRF-Token` | 200, deletes the session | 401 `not_authenticated`; 403 `csrf_failed` |

Passwords are hashed with Werkzeug scrypt. Sessions are stored in the database as hashes of the
browser token, last 30 days and renew while used (`/me` renews after a day), so they survive
restarts. Verification links are random, single-use and stored only as hashes.
Cookie-authenticated state changes need the `csrf_token` in the `X-CSRF-Token` header.

## Demo (localhost only)

```
scripts/demo.sh   # http://localhost:8765/signup; verification links print in this terminal
scripts/e2e.sh    # Chromium clicks through the demo; screenshots land in screenshots/
```

`scripts/e2e.sh` installs the locked `e2e` group (Playwright) and Chromium; CI skips that test.

## Develop

```
uv sync --frozen
scripts/test.sh
```
