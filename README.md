# Account Breach Investigation

This branch contains the hosted ABI application: FastAPI with Jinja, HTML and CSS. It provides offline Telegram JSON analysis and static checks of uploaded Python files. No source is executed or fetched from remote targets. The separate local app and its SQLite setup are maintained on `main`.

## Repository layout

- `app.py`: Google sign-in, email verification, role enforcement, and web routes
- `backend/email_otp.py`: TLS email delivery and atomic one-time challenges
- `backend/modules/telegram_log_parser.py`: offline Telegram export analysis
- `backend/preview_repo.py`: static Python source checks
- `backend/templates/public.html`: browser UI
- `tests/test_hosted_access.py`: access and workflow regression tests

## Vercel configuration

Automatic Vercel deployments are disabled on this branch while cleanup is under review. Do not enable deployment until the owner asks.

Import this branch into Vercel as a FastAPI project, with the repository root as the project root. The local ABI launcher is separate; do not copy any local database, private directory, credentials, or evidence into Vercel.

Create a Google OAuth web application in a Google Cloud project you control. Set its audience to External and publish it if other Google users should be able to sign in. Register the exact redirect URI `https://YOUR-PRODUCTION-DOMAIN/auth/google/callback`. Add the following Vercel **Production** environment variables before redeploying:

| Variable | Value |
| --- | --- |
| `GOOGLE_CLIENT_ID` | OAuth web client ID |
| `GOOGLE_CLIENT_SECRET` | OAuth web client secret, stored in Vercel, not committed |
| `ABI_PUBLIC_ORIGIN` | Production HTTPS origin only, no path |
| `ABI_ADMIN_EMAIL` | Exact verified Google email of the single administrator |
| `ABI_SESSION_SECRET` | Long random cookie signing secret; generate with `python -c 'import secrets; print(secrets.token_urlsafe(64))'` and store securely |
| `UPSTASH_REDIS_REST_URL` | HTTPS REST endpoint for a dedicated Redis database |
| `UPSTASH_REDIS_REST_TOKEN` | Write-capable REST token, not the read-only token |
| `KV_REST_API_URL`, `KV_REST_API_TOKEN` | Alternative writable pair injected by the Vercel Upstash integration |
| `ABI_SMTP_HOST` | SMTP submission hostname from the mail provider |
| `ABI_SMTP_PORT` | `465` for implicit TLS (default), or `587` for mandatory STARTTLS |
| `ABI_SMTP_USERNAME` | SMTP login |
| `ABI_SMTP_PASSWORD` | Dedicated application credential, not an account's normal password |
| `ABI_SMTP_FROM` | Authorized sender address; defaults to the SMTP username |

The landing page is reachable without an account. Google first identifies a verified email address; ABI sends a six-digit code to that address. A correct code is required for each new Google identity, and again whenever its verified email changes, before any analysis, User, or Admin access. ABI never accepts an email typed into the verification form. After verification the exact configured owner can open `/admin`; other verified accounts are Users. Uploads and results are processed per request, not saved. There are no built-in demo samples, demo accounts, or public report archives.

The code expires after 10 minutes. Redis stores only keyed digests and expiring counters, with an atomic five-guess limit per code, one send per minute and five sends per hour per verified address. A resend replaces the prior code for that browser flow. A code can be used only once from the browser that initiated sign-in. A missing configuration, unavailable store or failed mail delivery does not grant access. Provider outages or rate limits may delay sign-in.

After successful OTP, the dedicated Redis database saves only the verified email and verification time under a key derived from the Google subject. On the next Google sign-in the same verified subject and unchanged email can enter without another OTP. Matching email alone never links profiles. No password, OAuth token, OTP, report or upload is stored with the account. Keep staging and production Redis databases separate. The current four-hour browser session is unchanged: after it expires or users sign out, they still sign in through Google. Existing sessions remain usable, but pre-release accounts are not backfilled and may need one first-use code after rollout.

Use one complete Redis pair. The app prefers `UPSTASH_REDIS_REST_URL` plus `UPSTASH_REDIS_REST_TOKEN` when both are set; otherwise it accepts `KV_REST_API_URL` plus the writable `KV_REST_API_TOKEN` from the Vercel integration. It does not mix pairs or accept the read-only integration token.

Use the mail provider's documented sender setup. A Gmail sender on `smtp.gmail.com:465` can use an app password if eligible and enabled; a custom sender with a transactional email provider may need control of its domain. Only enter credentials directly in Vercel’s protected Production settings. Do not send a test code to anyone who has not requested it. Set up a dedicated store and sender within approved cost limits; do not connect a paid plan solely to enable this branch.

For launch verification, confirm the Production URL is live and `/health` returns `"sign_in_configured": true`. This checks configuration presence, not external services. Sign in as the administrator and as a consenting second account; verify real mail delivery, the pending OTP gate, successful first verification, that repeat Google sign-in in a fresh browser skips OTP, and that only the administrator can open Administration. Repeat on the exact final domain registered in Google. The local regression suite in `tests/test_hosted_access.py` uses controlled Google responses, SMTP delivery and store state; it is not proof of live provider sign-in.


## Run the regression tests

Use Python 3.12:

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pytest -q
```

Test inputs are generated in code and excluded from the Vercel upload. There are no sample downloads, accounts, report archives, credentials, or databases in the deployed app.

If `redis-server` and `redis-cli` are installed, the suite also runs an integration test against an isolated local Redis Unix socket. It does not open a network port or send email. Without Redis, that one test is skipped.
