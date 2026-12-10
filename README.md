# melo-labauth

Shared sign-up, login and account auth for the lab's Flask apps, on SQLAlchemy.

Status: being built (see `ROADMAP.md`). The slices so far (sign-up, email verification, login,
logout, current user, forgotten-password reset, password change, logging out other devices) are **for the local demo only, not production or
release**: rate limits and responses that hide whether an account exists arrive in a later slice.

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
    create_blueprint(engine, send_email, "https://app.example/verify?token={token}",
                     "https://app.example/reset?token={token}"),
    url_prefix="/auth",
)
```

- `engine` is a SQLAlchemy engine. `metadata` holds the tables `labauth_users`,
  `labauth_sessions` and `labauth_email_tokens`; create them in your own migration (with
  Alembic, include `metadata` in `target_metadata` and autogenerate).
- `verify_url` and `reset_url` are your pages for the emailed links, each with a `{token}`
  placeholder. The verify page POSTs the token to `/verify`; the reset page asks for a new
  password and POSTs both to `/reset`.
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
| `POST /reset-request {email}` | 202, emails a reset link if the account exists (same answer either way) | 400 `invalid_email` |
| `POST /reset {token, password}` | 200, sets the new password, revokes every session and clears the cookie | 400 `password_length` (10–1024 chars; the link stays usable), `invalid_or_expired_token` (unknown, used, superseded, or older than 1 hour) |
| `GET /me` | 200 `{user, csrf_token}` | 401 `not_authenticated` |
| `POST /logout` with header `X-CSRF-Token` | 200, deletes the session | 401 `not_authenticated`; 403 `csrf_failed` |
| `POST /logout-others` with header `X-CSRF-Token` | 200, deletes the user's other sessions; this one stays | 401 `not_authenticated`; 403 `csrf_failed` |
| `POST /password {current_password, new_password}` with header `X-CSRF-Token` | 200, sets the new password and deletes the user's other sessions; this one stays | 401 `not_authenticated`; 403 `csrf_failed`, `wrong_password`; 400 `password_length` (10–1024 chars) |

Passwords are hashed with Werkzeug scrypt. Sessions are stored in the database as hashes of the
browser token, last 30 days and renew while used (`/me` renews after a day), so they survive
restarts. Verification and reset links are random, single-use and stored only as hashes; using a
reset link also voids the user's older ones. A reset writes the new password, uses up the link and
deletes every session of the user in one transaction, so a failure changes nothing. A password
change likewise writes the new password and deletes the user's other sessions in one transaction;
a refused or failed change leaves both as they were.
Cookie-authenticated state changes need the `csrf_token` in the `X-CSRF-Token` header; the reset
endpoints use no cookie (the emailed token is the credential), and the JSON-only bodies keep
cross-site forms out.

## Demo (localhost only)

```
scripts/demo.sh   # http://localhost:8765/signup; verification and reset links print here
                  # the home page changes the password and logs out other devices
scripts/e2e.sh    # Chromium clicks through the demo; screenshots land in screenshots/
```

`scripts/e2e.sh` installs the locked `e2e` group (Playwright) and Chromium; CI skips that test.

## Develop

```
uv sync --frozen
scripts/test.sh
```
