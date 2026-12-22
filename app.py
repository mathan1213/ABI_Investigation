"""Vercel entry point: stateless public ABI with no accounts or persistence."""
import io
import json
import os
from pathlib import Path
import secrets
import sys

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile

ROOT = Path(__file__).resolve().parent
os.environ.update(ENVIRONMENT="demo", ALLOW_LOCAL_ENRICHMENT="false",
                  ALLOW_REGISTRATION="false", JWT_SECRET=secrets.token_urlsafe(48))
sys.path.insert(0, str(ROOT / "backend"))

from config import settings
from modules.telegram_log_parser import parse_and_analyze_telegram_export
from preview_repo import scan_code

if settings.live_tools_enabled or settings.ALLOW_REGISTRATION:
    raise RuntimeError("Public ABI can only run with offline analysis and registration disabled.")

app = FastAPI(title="ABI Public", docs_url=None, redoc_url=None, openapi_url=None)
views = Jinja2Templates(directory=ROOT / "backend" / "templates")
MAX_FILE = 128 * 1024
DEMO_ALERT = json.dumps({
    "id": 777000, "name": "Telegram", "type": "saved_messages",
    "messages": [{"id": 1, "type": "message", "date": "2026-12-20T12:05:00Z",
                  "text": "Login alert: We detected a login to your account from a new device."}],
}).encode()


@app.middleware("http")
async def public_headers(request, call_next):
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = (
        "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
        "base-uri 'none'; frame-ancestors 'none'"
    )
    return response


def render(request, mode="", status=200, **data):
    return views.TemplateResponse(request=request, name="public.html", status_code=status,
                                  context={"mode": mode, **data})


@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    return render(request)


@app.get("/health")
def health():
    return {"status": "ok", "mode": "public-stateless"}


async def telegram_result(data):
    file = UploadFile(io.BytesIO(data), filename="result.json")
    try:
        result = await parse_and_analyze_telegram_export([file])
        return result.model_dump(by_alias=True)
    finally:
        await file.close()


@app.get("/telegram", response_class=HTMLResponse)
async def telegram(request: Request, sample: bool = False):
    return render(request, "telegram", telegram=await telegram_result(DEMO_ALERT) if sample else None,
                  sample=sample)


@app.get("/repo", response_class=HTMLResponse)
async def repository(request: Request, sample: str = ""):
    fixtures = {"flagged": b'def example():\n    return eval("40+2")\n',
                "clean": b"total = 40 + 2\n"}
    return render(request, "repo", review=scan_code("example.py", fixtures[sample]) if sample in fixtures else None,
                  sample=sample in fixtures)


@app.post("/telegram", response_class=HTMLResponse)
@app.post("/repo", response_class=HTMLResponse)
async def upload(request: Request):
    mode = request.url.path.rsplit("/", 1)[-1]
    size = request.headers.get("content-length", "")
    if not size.isascii() or not size.isdecimal() or len(size) > 12:
        return render(request, mode, 411, error="The upload size is required.")
    if int(size) > MAX_FILE + 4096:
        return render(request, mode, 413, error="Choose a file no larger than 128 KiB.")
    part_type = request.headers.get("content-type", "")
    if not part_type.lower().startswith("multipart/form-data;"):
        return render(request, mode, 415, error="Use the upload form.")
    # Enforce the actual streamed length instead of trusting only the header.
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > MAX_FILE + 4096:
            return render(request, mode, 413, error="Choose a file no larger than 128 KiB.")
        body.extend(chunk)
    sent = False

    async def receive():
        nonlocal sent
        if sent:
            return {"type": "http.disconnect"}
        sent = True
        return {"type": "http.request", "body": bytes(body), "more_body": False}

    replay = Request(request.scope, receive)
    try:
        async with replay.form(max_files=1, max_fields=1) as form:
            f = form.get("file")
            if form.get("consent") != "yes" or not isinstance(f, UploadFile) or not f.filename:
                return render(request, mode, 400, error="Choose a file and confirm you have permission to submit it.")
            ext = ".json" if mode == "telegram" else ".py"
            if not f.filename.lower().endswith(ext):
                return render(request, mode, 400, error=f"Choose a {ext} file.")
            data = await f.read(MAX_FILE + 1)
            name = Path(f.filename).name[-120:]
        if len(data) > MAX_FILE:
            return render(request, mode, 413, error="Choose a file no larger than 128 KiB.")
        if mode == "telegram":
            # Prevent an archive, HTML, or arbitrary pasted content reaching the export parser.
            decoded = json.loads(data)
            if not isinstance(decoded, (dict, list)):
                raise ValueError
            return render(request, mode, telegram=await telegram_result(data))
        return render(request, mode, review=await run_in_threadpool(scan_code, name, data))
    except (HTTPException, UnicodeError, ValueError, RecursionError):
        return render(request, mode, 400, error="This file could not be analyzed. Try the provided example or a smaller valid export.")
