# Account Breach Investigation (ABI)

A React/Vite and FastAPI application for reviewing Telegram account exports and creating investigative reports. A report highlights indicators, not proof of compromise. Use export files you own or are authorized to handle.

## Private demo (Docker Compose)

The demo binds to `127.0.0.1`, uses a persistent SQLite volume, and does not expose the API separately. It supports sign-in, Telegram export analysis, scan history and reports. Public registration, automatic account recovery, live network/repository checks and outbound Telegram lookups are off. Use synthetic data at first.

1. Install Docker with the Compose plugin.
2. Copy `.env.example` to `.env`. Set `JWT_SECRET` to a newly generated value:
   ```sh
   python -c 'import secrets; print(secrets.token_urlsafe(48))'
   ```
   Keep `.env` private. Do not reuse any secret or password from an earlier version.
3. Start the application:
   ```sh
   docker compose up -d --build
   docker compose ps
   ```
4. Create a test user. The operator CLI prompts for a password; no preset account exists.
   ```sh
   docker compose exec api python manage_account.py create demo@example.test demo_user
   ```
   Add `--admin` when creating an operator account, not for a normal demo user. If needed, the operator can reset an existing account password with `python manage_account.py reset-password EMAIL` inside the API container. It revokes prior sessions.
5. Open `http://127.0.0.1:8080` and sign in. For a private demo on a remote server, use an SSH local port forward or another authenticated access layer; do not change the Compose binding to a public address. Do not upload real evidence to a demo.

The database persists across a restart or `docker compose down`. Do not use `docker compose down -v` unless intentionally deleting it. Back up data securely before migrating an existing install. Older versions may have retained raw files under `backend/uploads/`; these aren't automatically imported or purged. Start the demo with a fresh volume, and review any old upload folders, database backups, and legacy accounts separately.

## Local development

Use Python 3.12 and Node 24 (the locked Vite build doesn't support Node 18). Open two terminals.

Backend:
```sh
cd backend
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt -c requirements.lock.txt
cp .env.example .env
# Add a generated JWT_SECRET to backend/.env before starting.
python -m uvicorn main:app --host 127.0.0.1 --port 8000 --reload
```

Frontend:
```sh
cd frontend
npm ci --ignore-scripts
npm run dev -- --host 127.0.0.1
```

Vite forwards `/api` to the backend locally. If SMTP is not set, development prints the verification link in the backend terminal instead of sending a message. Do not use development mode on a shared or public host. New Telegram uploads aren't retained after processing. If you generate an incident report, it is saved under your account; only use approved test evidence.

## Verification before hosting

- Run `npm run build` in `frontend/`. Use Node 24 and the checked-in lock file.
- Run `python -m pytest -q tests/test_status.py tests/test_deployment_config.py tests/test_report.py` in `backend/`. Tests create a disposable SQLite database and upload directory; don't run the old live-integration scripts against external targets.
- Validate the deployment with `docker compose config --quiet` after configuring the secret. Then verify that sign-in, a test upload, report generation, and persisted scan history work through the same URL, including after a restart.
- Before any shared or public rollout, configure HTTPS and a real `APP_BASE_URL`, use an explicit CORS allowlist if serving on separate origins, test SMTP delivery and the verification link if public signup is desired, and review access, backups and evidence retention. Keep outbound scan features unavailable on hosted deployments.
