# Account Breach Investigation

This branch contains the hosted ABI application: FastAPI with Jinja, HTML and CSS. It provides offline Telegram JSON analysis and static checks of uploaded Python files. No source is executed or fetched from remote targets. The separate local app and its SQLite setup are maintained on `main`.

## Repository layout

- `app.py`: sign-in, role enforcement, upload limits, and web routes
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

The landing page is reachable without an account, but analysis routes require sign-in. Google-verified email determines the role server-side; no input or registration form can grant Admin. The exact configured owner can open `/admin`; other verified accounts are Users. Uploads and results are processed per request, not saved. There are no built-in demo samples, demo accounts, or public report archives.

For launch verification, sign in as the administrator and a second verified Google account; confirm only the administrator can open Administration. Also verify the production URL and that signed-out visitors see the sign-in option. The local regression suite in `tests/test_hosted_access.py` mocks the Google callback; it is not a substitute for a live provider sign-in.


## Run the regression tests

Use Python 3.12:

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pytest -q
```

Test inputs are generated in code and excluded from the Vercel upload. There are no sample downloads, accounts, report archives, credentials, or databases in the deployed app.
