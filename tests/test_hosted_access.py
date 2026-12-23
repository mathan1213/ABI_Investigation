"""Hosted access regressions with controlled Google, SMTP and command store."""
from base64 import b64encode
import importlib
import json
import re
import secrets
import sys
import time
from types import SimpleNamespace

import httpx
from fastapi.testclient import TestClient
from itsdangerous import TimestampSigner

import pytest


ORIGIN = "https://abi.example.test"
COOKIE = "__Host-abi-session"
UPSTASH_KEYS = ("UPSTASH_REDIS_REST_URL", "UPSTASH_REDIS_REST_TOKEN")
KV_KEYS = ("KV_REST_API_URL", "KV_REST_API_TOKEN")


def load_app(monkeypatch, configured=True, *, omit=(), kv_values=(None, None)):
    config = {
        "ABI_ADMIN_EMAIL": "owner@example.test", "ABI_PUBLIC_ORIGIN": ORIGIN,
        "GOOGLE_CLIENT_ID": "fake-test-client", "GOOGLE_CLIENT_SECRET": secrets.token_urlsafe(42),
        "ABI_SESSION_SECRET": secrets.token_urlsafe(64),
        "UPSTASH_REDIS_REST_URL": "https://store.example.test",
        "UPSTASH_REDIS_REST_TOKEN": "test-token",
        "ABI_SMTP_HOST": "smtp.example.test", "ABI_SMTP_PORT": "465",
        "ABI_SMTP_USERNAME": "from@example.test", "ABI_SMTP_PASSWORD": "test-mail-password",
        "ABI_SMTP_FROM": "from@example.test",
    }
    for key in (*KV_KEYS, "KV_REST_API_READ_ONLY_TOKEN"):
        monkeypatch.delenv(key, raising=False)
    for key, value in config.items():
        monkeypatch.delenv(key, raising=False)
        if configured and key not in omit:
            monkeypatch.setenv(key, value)
    for key, value in zip(KV_KEYS, kv_values):
        if value is not None:
            monkeypatch.setenv(key, value)
    monkeypatch.delitem(sys.modules, "app", raising=False)
    return importlib.import_module("app")


class TestStore:
    """Test double: predictable clock and behavior of the production EVAL calls."""
    __test__ = False

    def __init__(self, issue_script, verify_script):
        self.issue_script = issue_script
        self.verify_script = verify_script
        self.now = 0
        self.unavailable = False
        self.data = {}

    def read(self, key):
        record = self.data.get(key)
        return record[0] if record is not None and record[1] > self.now else None

    async def eval(self, script, keys, digest, *opts):
        if self.unavailable:
            raise sys.modules["email_otp"].Unavailable()
        prev = self.read(keys[0])
        if script == self.issue_script:
            age, cooldown, window, limit = opts
            if prev and prev.get("used"):
                return -1
            count = self.read(keys[2]) or 0
            if self.read(keys[1]) or count >= limit:
                return 0
            self.data[keys[0]] = ({"digest": digest, "failed": 0}, self.now + age)
            self.data[keys[1]] = (True, self.now + cooldown)
            self.data[keys[2]] = (count + 1, self.data[keys[2]][1] if count else self.now + window)
            return 1
        assert script == self.verify_script
        limit, pending = opts
        if not prev or not prev.get("digest"):
            return 0
        if prev["digest"] == digest:
            self.data[keys[0]] = ({"used": True}, self.now + pending)
            return 1
        prev["failed"] += 1
        if prev["failed"] >= limit:
            del prev["digest"]
            return -1
        return 0


@pytest.fixture
def auth(monkeypatch):
    mod = load_app(monkeypatch)
    otpmod = sys.modules["email_otp"]
    store = TestStore(otpmod.ISSUE, otpmod.VERIFY)
    mock = SimpleNamespace(store=store, profile={}, deliveries=[], fail_mail=False, next_code=0)
    assert mod.AUTH_READY

    profiles = {}
    mock.profiles = profiles
    mock.block_profile_reads = False
    mock.block_profile_writes = False

    async def profile_store(command):
        operation, key, *args = command
        assert key.startswith("abi:profile:v1:google:")
        if operation == "GET":
            if mock.block_profile_reads:
                raise otpmod.Unavailable()
            return profiles.get(key)
        assert operation == "SET" and len(args) == 1
        if mock.block_profile_writes:
            raise otpmod.Unavailable()
        profiles[key] = args[0]
        return "OK"

    monkeypatch.setattr(mod.email_otp, "_command", profile_store)

    async def verified_callback(request):
        return {"id_token": "dummy-library-test", "userinfo": mock.profile.copy()}

    def numbers(n):
        mock.next_code += 1
        return mock.next_code

    def deliver(email, code):
        if mock.fail_mail:
            raise otpmod.Unavailable()
        mock.deliveries.append((email, code))

    monkeypatch.setattr(mod.oauth.google, "authorize_access_token", verified_callback)
    monkeypatch.setattr(mod.email_otp, "_eval", store.eval)
    monkeypatch.setattr(mod.email_otp, "_send", deliver)
    monkeypatch.setattr(otpmod.secrets, "randbelow", numbers)
    return mod, mock


def csrf(page):
    return re.search('name="csrf" value="([^"]+)"', page.text).group(1)


def begin(client, mock, email, verified=True, subject="default"):
    if subject == "default":
        subject = "mock-" + email.casefold()
    mock.profile.update(email=email, email_verified=verified, sub=subject)
    return client.get("/auth/google/callback", follow_redirects=False)


def submit(client, token, code, **opts):
    return client.post("/verify-email", data={"code": code, "csrf": token}, follow_redirects=False, **opts)


@pytest.mark.parametrize("configured,omit", [
    (False, ()), (True, ("UPSTASH_REDIS_REST_TOKEN",)), (True, ("ABI_SMTP_PASSWORD",)),
    (True, ("GOOGLE_CLIENT_SECRET",)),
])
def test_missing_configuration_fails_closed(monkeypatch, configured, omit):
    mod = load_app(monkeypatch, configured, omit=omit)
    with TestClient(mod.app, base_url=ORIGIN) as client:
        assert client.get("/health").json() == {"status": "ok", "sign_in_configured": False}
        assert client.get("/login").status_code == 503
        assert client.get("/admin", follow_redirects=False).headers["location"] == "/login"
        assert client.get("/auth/google/callback").status_code == 503
        assert client.post("/verify-email", follow_redirects=False).headers["location"] == "/login"


@pytest.mark.parametrize("omit,kv_values,selected", [
    (UPSTASH_KEYS, ("https://kv.example.test/", " writable-kv "), ("https://kv.example.test", "writable-kv")),
    ((), ("https://kv.example.test", "writable-kv"), ("https://store.example.test", "test-token")),
    (UPSTASH_KEYS[:1], ("https://kv.example.test", "writable-kv"), ("https://kv.example.test", "writable-kv")),
    (UPSTASH_KEYS[1:], ("https://kv.example.test", "writable-kv"), ("https://kv.example.test", "writable-kv")),
    (UPSTASH_KEYS[:1], ("https://kv.example.test", None), None),
    (UPSTASH_KEYS[1:], (None, "writable-kv"), None),
    (UPSTASH_KEYS, ("https://kv.example.test", None), None),
    (UPSTASH_KEYS, (None, "writable-kv"), None),
])
def test_accepts_only_complete_store_pairs(monkeypatch, omit, kv_values, selected):
    mod = load_app(monkeypatch, omit=omit, kv_values=kv_values)
    # Presence of a read-only token cannot make a partial pair valid.
    monkeypatch.setenv("KV_REST_API_READ_ONLY_TOKEN", "never-use-this")
    independently_loaded = sys.modules["email_otp"].Settings.from_environment()
    with TestClient(mod.app, base_url=ORIGIN) as client:
        assert client.get("/health").json()["sign_in_configured"] is (selected is not None)
    if selected is None:
        assert independently_loaded is None
        assert mod.email_otp is None
    else:
        settings = mod.email_otp.settings
        assert (settings.store_url, settings.store_token) == selected
        assert independently_loaded == settings


def test_old_pre_otp_signed_session_does_not_bypass_auth(auth):
    mod, _ = auth
    with TestClient(mod.app, base_url=ORIGIN) as client:
        legacy = {"identity": {"email": "owner@example.test", "issued": int(time.time())}}
        signed = TimestampSigner(mod.SESSION_SECRET).sign(b64encode(json.dumps(legacy).encode()))
        client.cookies.set(COOKIE, signed.decode())
        assert client.get("/admin", follow_redirects=False).headers["location"] == "/login"
        assert client.get("/repo", follow_redirects=False).headers["location"] == "/login"


def test_google_then_email_for_owner_and_user(auth):
    mod, mock = auth
    with TestClient(mod.app, base_url=ORIGIN) as owner, TestClient(mod.app, base_url=ORIGIN) as user:
        assert user.get("/repo", follow_redirects=False).headers["location"] == "/login"
        assert begin(owner, mock, "owner@example.test", verified=False).status_code == 403
        assert mock.deliveries == []
        login = begin(owner, mock, "OWNER@example.test")
        assert login.status_code == 303 and login.headers["location"] == "/verify-email"
        cookie = login.headers["set-cookie"].lower()
        assert COOKIE.lower() in cookie and "httponly" in cookie and "secure" in cookie
        assert owner.get("/admin", follow_redirects=False).headers["location"] == "/verify-email"
        assert owner.post("/repo", follow_redirects=False).headers["location"] == "/verify-email"
        page = owner.get("/verify-email")
        assert "owner@example.test" in page.text and "Verify and sign in" in page.text
        email, code = mock.deliveries[-1]
        assert email == "owner@example.test" and len(code) == 6
        assert code not in page.text
        assert submit(owner, csrf(page), code).headers["location"] == "/"
        assert "Signed in as <strong>Admin</strong>" in owner.get("/admin").text

        assert begin(user, mock, "reader@example.test").headers["location"] == "/verify-email"
        assert mock.deliveries[-1][0] == "reader@example.test"
        assert submit(user, csrf(user.get("/verify-email")), mock.deliveries[-1][1]).status_code == 303
        assert user.get("/admin").status_code == 403
        assert "Signed in · User" in user.get("/").text
        assert "synthetic" not in user.get("/telegram?sample=true").text.lower()
        review = user.get("/repo?sample=flagged")
        assert review.status_code == 200 and "Dynamic evaluation" not in review.text
        form_token = csrf(review)
        payload = {"file": ("review.py", b"total = 42\n", "text/plain")}
        assert user.post("/repo", files=payload, data={"consent": "yes"}).status_code == 403
        check = user.post("/repo", files=payload, data={"consent": "yes", "csrf": form_token})
        assert check.status_code == 200 and "No supported patterns were flagged" in check.text
        alert = {"id": 777000, "name": "Telegram", "type": "saved_messages",
                 "messages": [{"id": 1, "type": "message", "date": "2026-12-20T12:05:00Z",
                               "text": "Login alert: We detected a login to your account from a new device."}]}
        report = user.post("/telegram", files={"file": ("result.json", json.dumps(alert), "application/json")},
                           data={"consent": "yes", "csrf": form_token})
        assert report.status_code == 200 and "Login alerts: Detected" in report.text
        assert user.post("/logout", data={"csrf": form_token}, follow_redirects=False).status_code == 303
        assert user.get("/telegram", follow_redirects=False).headers["location"] == "/login"


def test_browser_binding_and_replay(auth):
    mod, mock = auth
    with TestClient(mod.app, base_url=ORIGIN) as client, TestClient(mod.app, base_url=ORIGIN) as other:
        begin(client, mock, "owner@example.test")
        token = csrf(client.get("/verify-email"))
        saved_cookie = client.cookies.get(COOKIE)
        code = mock.deliveries[-1][1]
        assert submit(other, token, code).headers["location"] == "/login"
        assert submit(client, "wrong-token", code).status_code == 403
        assert submit(client, token, code).headers["location"] == "/"
        # A copy of the original pending browser session is not reusable.
        other.cookies.set(COOKIE, saved_cookie)
        assert submit(other, token, code).status_code == 400
        assert other.get("/admin", follow_redirects=False).headers["location"] == "/verify-email"


def test_expiry_attempt_limit_resend_and_cross_browser_throttle(auth):
    mod, mock = auth
    otpmod = sys.modules["email_otp"]
    with TestClient(mod.app, base_url=ORIGIN) as client, TestClient(mod.app, base_url=ORIGIN) as other:
        begin(client, mock, "owner@example.test")
        token = csrf(client.get("/verify-email"))
        original = mock.deliveries[-1][1]
        assert begin(other, mock, "owner@example.test").status_code == 429
        assert len(mock.deliveries) == 1
        assert client.post("/verify-email/resend", data={"csrf": token}).status_code == 429
        assert len(mock.deliveries) == 1
        for _ in range(otpmod.MAX_ATTEMPTS):
            assert submit(client, token, "999999").status_code == 400
        assert submit(client, token, original).status_code == 400
        mock.store.now += otpmod.RESEND_SECONDS
        assert client.post("/verify-email/resend", data={"csrf": token}, follow_redirects=False).status_code == 303
        second = mock.deliveries[-1][1]
        assert second != original
        assert submit(client, token, original).status_code == 400
        mock.store.now += otpmod.OTP_SECONDS
        assert submit(client, token, second).status_code == 400
        for _ in range(3):
            assert client.post("/verify-email/resend", data={"csrf": token}, follow_redirects=False).status_code == 303
            mock.store.now += otpmod.RESEND_SECONDS
        assert len(mock.deliveries) == otpmod.SEND_LIMIT
        assert client.post("/verify-email/resend", data={"csrf": token}).status_code == 429
        mock.store.now = otpmod.SEND_WINDOW_SECONDS
        assert client.post("/verify-email/resend", data={"csrf": token}, follow_redirects=False).status_code == 303


def test_transport_failure_never_signs_in(auth):
    mod, mock = auth
    with TestClient(mod.app, base_url=ORIGIN) as client:
        mock.fail_mail = True
        login = begin(client, mock, "owner@example.test")
        assert login.status_code == 503 and "Could not send" in login.text
        assert "test-mail-password" not in login.text and "test-token" not in login.text
        assert client.get("/admin", follow_redirects=False).headers["location"] == "/verify-email"
        token = csrf(login)
        mock.store.unavailable = True
        assert submit(client, token, "123456").status_code == 503
        assert client.get("/admin", follow_redirects=False).headers["location"] == "/verify-email"
        mock.fail_mail = False
        mock.store.unavailable = False
        mock.store.now += 60
        assert client.post("/verify-email/resend", data={"csrf": token}, follow_redirects=False).status_code == 303
        assert submit(client, token, mock.deliveries[-1][1]).headers["location"] == "/"


def test_upstash_request_does_not_transmit_raw_address_or_code(monkeypatch):
    mod = load_app(monkeypatch)
    otpmod = sys.modules["email_otp"]
    actual = httpx.AsyncClient
    seen = []

    def response(req):
        assert str(req.url) == "https://store.example.test"
        assert req.headers["authorization"] == "Bearer test-token"
        command = json.loads(req.content)
        assert command[0] == "EVAL" and command[2] == 1
        assert "owner@example.test" not in req.content.decode()
        assert command[-3] != "049251"
        seen.append(command)
        return httpx.Response(200, json={"result": 0})

    monkeypatch.setattr(otpmod.httpx, "AsyncClient",
                        lambda **kw: actual(**kw, transport=httpx.MockTransport(response)))

    async def exercise():
        assert await mod.email_otp.verify("owner@example.test", "example-flow", "049251") == 0

    import asyncio
    asyncio.run(exercise())
    assert seen


def test_remembered_account_across_browser_sessions(auth, monkeypatch):
    mod, mock = auth

    async def unexpected_prompt(*args):
        pytest.fail("An active session must not be sent to Google again")

    monkeypatch.setattr(mod.oauth.google, "authorize_redirect", unexpected_prompt)
    with TestClient(mod.app, base_url=ORIGIN) as first, TestClient(mod.app, base_url=ORIGIN) as returning:
        email = "owner@example.test"
        subject = "google-owner-001"
        assert begin(first, mock, email, subject=subject).headers["location"] == "/verify-email"
        assert mock.profiles == {}
        page = first.get("/verify-email")
        assert submit(first, csrf(page), mock.deliveries[-1][1]).headers["location"] == "/"
        assert len(mock.profiles) == 1
        record = json.loads(next(iter(mock.profiles.values())))
        assert set(record) == {"email", "verified_at"}
        assert record["email"] == email and record["verified_at"] > 0
        assert first.get("/admin").status_code == 200
        for path in ("/login", "/login/google"):
            assert first.get(path, follow_redirects=False).headers["location"] == "/"
        assert first.post("/logout", data={"csrf": csrf(first.get("/"))}).status_code == 200
        assert first.get("/admin", follow_redirects=False).headers["location"] == "/login"
        assert begin(returning, mock, email, verified=False, subject=subject).status_code == 403
        assert begin(returning, mock, email, subject=None).status_code == 403
        assert begin(returning, mock, email, subject=subject).headers["location"] == "/"
        assert len(mock.deliveries) == 1
        assert returning.get("/admin").status_code == 200


def test_no_email_linking_and_email_change_rechecks_role(auth):
    mod, mock = auth
    with TestClient(mod.app, base_url=ORIGIN) as first, TestClient(mod.app, base_url=ORIGIN) as changed:
        email = "owner@example.test"
        subject = "google-owner-001"
        begin(first, mock, email, subject=subject)
        assert submit(first, csrf(first.get("/verify-email")), mock.deliveries[-1][1]).headers["location"] == "/"
        mock.store.now += 60
        # A second verified Google identity using the same email does not inherit a saved OTP.
        assert begin(changed, mock, email, subject="google-other-002").headers["location"] == "/verify-email"
        assert changed.get("/admin", follow_redirects=False).headers["location"] == "/verify-email"
        assert len(mock.profiles) == 1
        # A new email on the original Google identity needs OTP and loses admin privileges.
        assert begin(changed, mock, "member@example.test", subject=subject).headers["location"] == "/verify-email"
        assert mock.deliveries[-1][0] == "member@example.test"
        assert submit(changed, csrf(changed.get("/verify-email")), mock.deliveries[-1][1]).headers["location"] == "/"
        assert changed.get("/admin").status_code == 403
        assert len(mock.profiles) == 1
        assert json.loads(next(iter(mock.profiles.values())))["email"] == "member@example.test"


def test_profile_store_failure_never_grants_access(auth):
    mod, mock = auth
    with TestClient(mod.app, base_url=ORIGIN) as first:
        mock.block_profile_reads = True
        assert begin(first, mock, "owner@example.test", subject="google-owner-001").status_code == 503
        assert mock.deliveries == [] and mock.profiles == {}
        mock.block_profile_reads = False
        assert begin(first, mock, "owner@example.test", subject="google-owner-001").headers["location"] == "/verify-email"
        mock.block_profile_writes = True
        response = submit(first, csrf(first.get("/verify-email")), mock.deliveries[-1][1])
        assert response.status_code == 503 and mock.profiles == {}
        assert first.get("/admin", follow_redirects=False).headers["location"] == "/verify-email"
