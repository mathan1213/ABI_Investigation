"""Authorization regression checks; Google responses are mocked, not a live login."""
import importlib
import json
import re
import secrets
import sys

from fastapi.testclient import TestClient


def load_app(monkeypatch, configured):
    for key in ("ABI_ADMIN_EMAIL", "ABI_PUBLIC_ORIGIN", "GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET", "ABI_SESSION_SECRET"):
        monkeypatch.delenv(key, raising=False)
    if configured:
        for k, v in {
            "ABI_ADMIN_EMAIL": "owner@example.test", "ABI_PUBLIC_ORIGIN": "https://abi.example.test",
            "GOOGLE_CLIENT_ID": "fake-test-client", "GOOGLE_CLIENT_SECRET": secrets.token_urlsafe(42),
            "ABI_SESSION_SECRET": secrets.token_urlsafe(64),
        }.items():
            monkeypatch.setenv(k, v)
    monkeypatch.delitem(sys.modules, "app", raising=False)
    return importlib.import_module("app")


def test_missing_configuration_fails_closed(monkeypatch):
    mod = load_app(monkeypatch, False)
    with TestClient(mod.app, base_url="https://abi.example.test") as client:
        assert client.get("/login").status_code == 503
        assert client.get("/admin", follow_redirects=False).status_code == 303
        assert client.get("/auth/google/callback").status_code == 503


def test_verified_owner_and_user(monkeypatch):
    mod = load_app(monkeypatch, True)
    profile = {}
    async def verified_callback(request):
        return {"id_token": "dummy-library-test", "userinfo": profile.copy()}
    monkeypatch.setattr(mod.oauth.google, "authorize_access_token", verified_callback)
    origin = "https://abi.example.test"
    with TestClient(mod.app, base_url=origin) as owner, TestClient(mod.app, base_url=origin) as user:
        assert user.get("/repo", follow_redirects=False).status_code == 303
        profile.update(email="owner@example.test", email_verified=False)
        assert owner.get("/auth/google/callback", follow_redirects=False).status_code == 403
        assert owner.get("/admin", follow_redirects=False).status_code == 303
        profile.update(email="OWNER@example.test", email_verified=True)
        login = owner.get("/auth/google/callback", follow_redirects=False)
        assert login.status_code == 303
        cookie = login.headers["set-cookie"].lower()
        assert "__host-abi-session" in cookie and "httponly" in cookie and "secure" in cookie
        assert owner.get("/admin").status_code == 200
        assert "Signed in as <strong>Admin</strong>" in owner.get("/admin").text
        profile.update(email="reader@example.test", email_verified=True)
        assert user.get("/auth/google/callback", follow_redirects=False).status_code == 303
        assert user.get("/admin").status_code == 403
        assert "Signed in · User" in user.get("/").text
        assert "synthetic" not in user.get("/telegram?sample=true").text.lower()
        review = user.get("/repo?sample=flagged")
        assert review.status_code == 200 and "Dynamic evaluation" not in review.text
        form_token = re.search('name="csrf" value="([^"]+)"', review.text).group(1)
        payload = {"file": ("review.py", b"total = 42\n", "text/plain")}
        assert user.post("/repo", files=payload, data={"consent": "yes"}).status_code == 403
        check = user.post("/repo", files=payload, data={"consent": "yes", "csrf": form_token})
        assert check.status_code == 200 and "No supported patterns were flagged" in check.text
        alert = {"id": 777000, "name": "Telegram", "type": "saved_messages",
                 "messages": [{"id": 1, "type": "message", "date": "2026-12-20T12:05:00Z",
                               "text": "Login alert: We detected a login to your account from a new device."}]}
        verified = user.post("/telegram", files={"file": ("result.json", json.dumps(alert), "application/json")},
                             data={"consent": "yes", "csrf": form_token})
        assert verified.status_code == 200 and "Login alerts: Detected" in verified.text
        assert user.post("/logout", data={"csrf": form_token}, follow_redirects=False).status_code == 303
        assert user.get("/telegram", follow_redirects=False).status_code == 303
