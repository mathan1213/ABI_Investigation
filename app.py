"""Vercel entry point: stateless public ABI with no accounts or persistence."""
from datetime import datetime, timezone
import hmac
import io
import json
import os
from pathlib import Path
import secrets
import sys
from urllib.parse import urlsplit

from authlib.integrations.starlette_client import OAuth, OAuthError
from starlette.middleware.sessions import SessionMiddleware

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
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

app = FastAPI(title="ABI", docs_url=None, redoc_url=None, openapi_url=None)
OWNER_EMAIL = os.getenv("ABI_ADMIN_EMAIL", "").strip().casefold()
ORIGIN = os.getenv("ABI_PUBLIC_ORIGIN", "").strip().rstrip("/")
OAUTH_CLIENT = os.getenv("GOOGLE_CLIENT_ID", "")
OAUTH_SECRET = os.getenv("GOOGLE_CLIENT_SECRET", "")
SESSION_SECRET = os.getenv("ABI_SESSION_SECRET", "")
SESSION_AGE = 4 * 3600
_origin = urlsplit(ORIGIN)
AUTH_READY = bool(OAUTH_CLIENT and OAUTH_SECRET and OWNER_EMAIL and len(SESSION_SECRET) >= 48
                  and len(set(SESSION_SECRET)) >= 16 and _origin.scheme == "https" and _origin.hostname
                  and not (_origin.username or _origin.password or _origin.path or _origin.query or _origin.fragment))
# When configuration is incomplete, analysis and login fail closed.
app.add_middleware(SessionMiddleware, secret_key=SESSION_SECRET if AUTH_READY else secrets.token_urlsafe(48),
                   session_cookie="__Host-abi-session", same_site="lax", https_only=True, max_age=SESSION_AGE)
oauth = OAuth()
if AUTH_READY:
    oauth.register("google", client_id=OAUTH_CLIENT, client_secret=OAUTH_SECRET,
                   server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
                   client_kwargs={"scope": "openid email", "code_challenge_method": "S256"})

views = Jinja2Templates(directory=ROOT / "backend" / "templates")
MAX_FILE = 128 * 1024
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


def account(request):
    if not AUTH_READY:
        return None
    identity = request.session.get("identity")
    if not isinstance(identity, dict):
        return None
    email, issued = identity.get("email"), identity.get("issued")
    now = datetime.now(timezone.utc).timestamp()
    if not isinstance(email, str) or type(issued) is not int or not 0 <= now - issued < SESSION_AGE:
        return None
    return {"email": email, "role": "admin" if email == OWNER_EMAIL else "user"}


def csrf(request):
    return request.session.setdefault("csrf", secrets.token_urlsafe(32))


def valid_csrf(request, field):
    previous = request.session.get("csrf")
    return isinstance(previous, str) and isinstance(field, str) and hmac.compare_digest(
        previous.encode(), field.encode()
    )


def render(request, mode="", status=200, **data):
    signed_in = account(request)
    return views.TemplateResponse(request=request, name="public.html", status_code=status,
                                 context={"mode": mode, "account": signed_in, "auth_ready": AUTH_READY,
                                          "csrf": csrf(request) if signed_in else "", **data})


def sign_in_redirect():
    return RedirectResponse("/login", status_code=303)


@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    return render(request)


@app.get("/health")
def health():
    return {"status": "ok", "sign_in_configured": AUTH_READY}


@app.get("/login", response_class=HTMLResponse)
def login(request: Request):
    return render(request, "login", 200 if AUTH_READY else 503)


@app.get("/login/google")
async def google_start(request: Request):
    if not AUTH_READY:
        return render(request, "login", 503)
    return await oauth.google.authorize_redirect(request, ORIGIN + "/auth/google/callback")


@app.get("/auth/google/callback")
async def google_callback(request: Request):
    if not AUTH_READY:
        return render(request, "login", 503)
    try:
        token = await oauth.google.authorize_access_token(request)
    except (OAuthError, ValueError):
        return render(request, "login", 400, error="Google sign-in could not be verified. Please start again.")
    profile = token.get("userinfo") or {}
    email = profile.get("email")
    if not token.get("id_token") or profile.get("email_verified") is not True or not isinstance(email, str):
        return render(request, "login", 403, error="Sign in using a verified Google email.")
    email = email.strip().casefold()
    if not email or len(email) > 254 or "@" not in email:
        return render(request, "login", 403, error="The account has no valid email.")
    request.session.clear()
    request.session["identity"] = {"email": email, "issued": int(datetime.now(timezone.utc).timestamp())}
    return RedirectResponse("/", status_code=303)


@app.post("/logout")
async def logout(request: Request):
    if not account(request):
        return sign_in_redirect()
    async with request.form(max_files=0, max_fields=1) as form:
        if not valid_csrf(request, form.get("csrf")):
            raise HTTPException(403, "Reload and try again.")
    request.session.clear()
    return RedirectResponse("/", status_code=303)


@app.get("/admin", response_class=HTMLResponse)
def admin(request: Request):
    identity = account(request)
    if not identity:
        return sign_in_redirect()
    if identity["role"] != "admin":
        return render(request, "", 403, error="Administrator access is required.")
    return render(request, "admin")


async def telegram_result(data):
    file = UploadFile(io.BytesIO(data), filename="result.json")
    try:
        result = await parse_and_analyze_telegram_export([file])
        return result.model_dump(by_alias=True)
    finally:
        await file.close()


@app.get("/telegram", response_class=HTMLResponse)
def telegram(request: Request):
    return render(request, "telegram") if account(request) else sign_in_redirect()


@app.get("/repo", response_class=HTMLResponse)
def repository(request: Request):
    return render(request, "repo") if account(request) else sign_in_redirect()


@app.post("/telegram", response_class=HTMLResponse)
@app.post("/repo", response_class=HTMLResponse)
async def upload(request: Request):
    if not account(request):
        return sign_in_redirect()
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
        async with replay.form(max_files=1, max_fields=2) as form:
            if not valid_csrf(request, form.get("csrf")):
                return render(request, mode, 403, error="Reload the form and try again.")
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
        return render(request, mode, 400, error="This file could not be analyzed. Try a smaller valid file.")
