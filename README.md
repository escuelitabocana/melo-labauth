# melo-labauth

Shared sign-up, login and account auth for the lab's Flask apps, on SQLAlchemy.

Status: Accounts v1 (v0.2.0): sign-up, email verification, login, logout, current user,
forgotten-password reset, password change and logging out other devices, with rate limits and
responses that don't reveal which addresses have accounts. See `ROADMAP.md`.

## Install

Pin a released tag:

```
uv add "melo-labauth @ git+https://github.com/escuelitabocana/melo-labauth@v0.2.0"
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
  `labauth_sessions`, `labauth_email_tokens` and `labauth_rate_limit_hits`. labauth never
  creates or alters tables: create them in your own migration (with Alembic, include `metadata`
  in `target_metadata` and autogenerate), and add a migration when a release changes them
  (v0.2.0 adds `labauth_rate_limit_hits` and the nullable column
  `labauth_email_tokens.password_hash`).
- `send_email(to, subject, text)` is your mail delivery (SMTP, an API, a queue). It runs inside
  the database transaction: if it raises, the sign-up or reset link is rolled back and the client
  gets a 500. Keep it quick (queue slow delivery) so response times don't differ between known
  and unknown addresses.
- `verify_url` and `reset_url` are your pages for the emailed links, each with a `{token}`
  placeholder. The verify page POSTs the token to `/verify`; the reset page asks for a new
  password and POSTs both to `/reset`.
- Session cookies (`labauth_session`, path `/`) are HttpOnly, Secure and SameSite=Lax.
  `insecure_localhost_cookies=True` drops Secure only for requests addressed to localhost; it is
  for the local demo, never production.
- `rate_limits` overrides any of `DEFAULT_RATE_LIMITS`, a dict of `(action, dimension)` to
  `(most requests, timedelta window)`:

  | Key | Default |
  | --- | --- |
  | `("login", "email")` | 10 per 15 minutes |
  | `("login", "ip")` | 50 per 15 minutes |
  | `("reset", "email")` | 5 per hour |
  | `("reset", "ip")` | 20 per hour |

  Every login and reset request counts (allowed or refused) against both its email and its
  client IP; over either limit the answer is 429 `rate_limited`, until the window has passed
  without the extra requests. Hits are stored as hashes in `labauth_rate_limit_hits`, so limits
  hold across restarts and across instances sharing the database. The IP is
  `request.remote_addr`: behind a reverse proxy, apply Werkzeug's `ProxyFix` (trusting only your
  proxy), or every client shares the proxy's address.

## JSON API

POST bodies must be JSON (`Content-Type: application/json`). Errors are `{"error": "<code>"}`.

| Request | Success | Refusals |
| --- | --- | --- |
| `POST /signup {email, password}` | 201 (same answer either way): a new or unverified address gets a verification link; a verified one gets a notice that it already has an account. A verified account's password never changes; verifying sets the password sent with that link's sign-up, and kills the address's other verify links | 400 `invalid_email`, `password_length` (10–1024 chars) |
| `POST /verify {token}` | 200 | 400 `invalid_or_expired_token` (unknown, used, or older than 24 hours) |
| `POST /login {email, password}` | 200 `{user, csrf_token}`, sets the session cookie | 401 `invalid_credentials`; 403 `email_not_verified`; 429 `rate_limited` |
| `POST /reset-request {email}` | 202, emails a reset link if the account exists (same answer either way) | 400 `invalid_email`; 429 `rate_limited` |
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

## Security assumptions

- Serve the app over HTTPS: session cookies are Secure, so plain HTTP only works through the
  localhost demo option.
- Sign-up and reset requests return the same status, body and headers whether or not the address
  has an account; only the owner's inbox learns more. Login does say `email_not_verified`, but
  only after the right password.
- labauth itself never prints or logs. Your own logs are yours to keep clean: links carry the
  token in the URL, so either keep query strings out of access logs or use a fragment
  (`https://app.example/verify#token={token}`), which browsers never send to servers.
- Hosts that serve other pages from the same site should not accept cross-site writes there
  either; labauth's own state changes need JSON bodies and, with a session, the CSRF header.

## Demo (localhost only)

```
scripts/demo.sh   # http://localhost:8765/signup; verification and reset links print here
                  # the home page changes the password and logs out other devices
scripts/e2e.sh    # Chromium clicks through the demo; screenshots land in screenshots/
```

`scripts/e2e.sh` installs the locked `e2e` group (Playwright) and Chromium; CI skips that test.
Only the demo prints emails (with their links) to the terminal; `demo.app.create_app` refuses any
base URL but localhost, and nothing in the package prints. In production, pass your own
`send_email`.

## Develop

```
uv sync --frozen
scripts/test.sh
```
