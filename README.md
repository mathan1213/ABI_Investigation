# Account Breach Investigation (ABI)

Private, Python-first investigation demo. FastAPI serves Jinja templates using HTML and CSS. No Node, React, or external service credentials are needed.

- **Telegram Forensics:** Upload session and login-alert exports. Review devices, flagged indicators, gaps in the export, and recommended actions. Saved Telegram reports can be reopened and downloaded as PDFs.
- **Repository File Check:** Review an uploaded Python source file or a ZIP containing Python files. The checker flags selected risky patterns and explains their location, reason, and suggested fix. It never executes code or clones a repository. It is not a malware detector or dependency audit. Files with no flags are not proven safe.
- **Administration:** Authorized admins can view read-only counts, account metadata, and activity. Report downloads are restricted to the report owner.

## Run the local demo

Use Python 3.12. From the repository root:

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -r backend/requirements.txt -c backend/requirements.lock.txt -r requirements-preview.txt
.venv/bin/python run_preview.py account create demo@example.test demo_user
.venv/bin/python run_preview.py serve
```

Open http://127.0.0.1:8091/login. Create a separate administrator with `.venv/bin/python run_preview.py account create admin@example.test demo_admin --admin` if needed. Account setup requires an interactive password of at least 12 characters. No demo credentials are committed.

Use synthetic files to evaluate the demo. Telegram export instructions are shown in the app. Reports and local account data live in `.private/`, which must stay out of version control. Uploaded files are processed in the request; original source and Telegram export bytes are not persisted by the app. Risk indicators are not confirmation of account compromise. A local-only demo is not a production hosting configuration.

## Test with disposable data

```sh
.venv/bin/python -m pytest -q tests/test_preview.py
```

The preview tests run with synthetic fixtures and a separate temporary database. Run them separately from the legacy backend test suite.
