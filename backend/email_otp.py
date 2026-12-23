"""Server-side single-use sign-in challenges for the hosted ABI app."""
from dataclasses import dataclass
from email.headerregistry import Address
from email.errors import MessageDefect, MessageError
from email.message import EmailMessage
from hashlib import sha256
import hmac
import json
import os
import secrets
import smtplib
import ssl
from urllib.parse import urlsplit

import httpx
from starlette.concurrency import run_in_threadpool


PENDING_SECONDS = 30 * 60
OTP_SECONDS = 10 * 60
RESEND_SECONDS = 60
SEND_WINDOW_SECONDS = 60 * 60
SEND_LIMIT = 5
MAX_ATTEMPTS = 5

# A per-address cooldown and send limit survive restart and new browser sessions.
# The challenge is bound to a single browser flow, not just an email address.
ISSUE = """
if redis.call('HGET', KEYS[1], 'used') then return -1 end
if redis.call('EXISTS', KEYS[2]) == 1 then return 0 end
local sends = tonumber(redis.call('GET', KEYS[3]) or '0')
if sends >= tonumber(ARGV[5]) then return 0 end
redis.call('SET', KEYS[2], '1', 'EX', tonumber(ARGV[3]))
local incremented = redis.call('INCR', KEYS[3])
if incremented == 1 then redis.call('EXPIRE', KEYS[3], tonumber(ARGV[4])) end
redis.call('HSET', KEYS[1], 'digest', ARGV[1], 'failed', 0)
redis.call('EXPIRE', KEYS[1], tonumber(ARGV[2]))
return 1
"""

VERIFY = """
local digest = redis.call('HGET', KEYS[1], 'digest')
if not digest then return 0 end
local failed = tonumber(redis.call('HGET', KEYS[1], 'failed'))
if failed >= tonumber(ARGV[2]) then return -1 end
local difference = 0
for i = 1, #digest do
    difference = bit.bor(difference, bit.bxor(digest:byte(i), ARGV[1]:byte(i)))
end
if difference == 0 then
    redis.call('HDEL', KEYS[1], 'digest', 'failed')
    redis.call('HSET', KEYS[1], 'used', 1)
    redis.call('EXPIRE', KEYS[1], tonumber(ARGV[3]))
    return 1
end
failed = redis.call('HINCRBY', KEYS[1], 'failed', 1)
if failed >= tonumber(ARGV[2]) then
    redis.call('HDEL', KEYS[1], 'digest')
    return -1
end
return 0
"""


class Unavailable(Exception):
    """Mail or challenge persistence is temporarily unavailable."""


def mailbox(value):
    if not isinstance(value, str) or not 3 <= len(value) <= 254 or not value.isascii():
        return False
    if any(not 33 <= ord(char) <= 126 for char in value):
        return False
    try:
        address = Address(addr_spec=value)
    except (MessageDefect, MessageError, ValueError):
        return False
    return bool(address.username and address.domain and address.addr_spec == value)


@dataclass(frozen=True, repr=False)
class Settings:
    store_url: str
    store_token: str
    mail_host: str
    mail_port: int
    mail_user: str
    mail_password: str
    mail_sender: str

    @classmethod
    def from_environment(cls):
        # Direct Upstash and Vercel's marketplace integration use different names.
        # Never borrow a token from a different pair, and prefer explicit credentials.
        url, token = next(
            (pair for pair in (
                (os.getenv("UPSTASH_REDIS_REST_URL", "").strip().rstrip("/"),
                 os.getenv("UPSTASH_REDIS_REST_TOKEN", "").strip()),
                (os.getenv("KV_REST_API_URL", "").strip().rstrip("/"),
                 os.getenv("KV_REST_API_TOKEN", "").strip()),
            ) if all(pair)),
            ("", ""),
        )
        host = os.getenv("ABI_SMTP_HOST", "").strip()
        port = os.getenv("ABI_SMTP_PORT", "465").strip()
        user = os.getenv("ABI_SMTP_USERNAME", "").strip()
        password = os.getenv("ABI_SMTP_PASSWORD", "")
        sender = os.getenv("ABI_SMTP_FROM", user).strip()
        try:
            endpoint = urlsplit(url)
        except ValueError:
            return None
        if not (endpoint.scheme == "https" and endpoint.hostname and
                not (endpoint.username or endpoint.password or endpoint.path or endpoint.query
                     or endpoint.fragment) and token and host and port in ("465", "587")
                and user and password and mailbox(sender)):
            return None
        return cls(url, token, host, int(port), user, password, sender)


class EmailOtp:
    def __init__(self, settings, session_secret, origin):
        self.settings = settings
        self.key = hmac.digest(session_secret.encode(), b"abi-email-otp-v1", "sha256")
        self.namespace = self._tag("origin", origin)[:16]

    def _tag(self, kind, *values):
        return hmac.new(self.key, "\0".join((kind, *values)).encode(), "sha256").hexdigest()

    def _keys(self, email, flow):
        owner = self._tag("recipient", email)
        prefix = f"abi:otp:{self.namespace}:{{{owner}}}:"
        return [prefix + "flow:" + flow, prefix + "cooldown", prefix + "sends"]

    async def _command(self, command):
        try:
            async with httpx.AsyncClient(timeout=5.0, follow_redirects=False, trust_env=False) as client:
                response = await client.post(
                    self.settings.store_url,
                    headers={"Authorization": f"Bearer {self.settings.store_token}"},
                    json=command,
                )
                response.raise_for_status()
                data = response.json()
                if isinstance(data, dict) and "result" in data and not data.get("error"):
                    return data["result"]
        except (httpx.HTTPError, ValueError):
            pass
        raise Unavailable("Email verification store unavailable.")

    async def _eval(self, script, keys, *values):
        result = await self._command(["EVAL", script, len(keys), *keys, *values])
        if type(result) is int and result in (-1, 0, 1):
            return result
        raise Unavailable("Email verification store returned an invalid result.")

    @staticmethod
    def _profile_key(subject):
        # Isolate identity by Google subject, never by email. Stable across origin or
        # cookie-key rotation; deployments must use a dedicated Redis database.
        return "abi:profile:v1:google:" + sha256(subject.encode("ascii")).hexdigest()

    async def profile_matches(self, subject, email):
        raw = await self._command(["GET", self._profile_key(subject)])
        if raw is None:
            return False
        if isinstance(raw, str):
            try:
                profile = json.loads(raw)
            except ValueError:
                profile = None
            if (isinstance(profile, dict) and mailbox(profile.get("email")) and
                    type(profile.get("verified_at")) is int and profile["verified_at"] > 0):
                return profile["email"] == email
        raise Unavailable("Account verification store returned an invalid record.")

    async def persist_profile(self, subject, email, verified_at):
        record = json.dumps({"email": email, "verified_at": verified_at}, separators=(",", ":"))
        if await self._command(["SET", self._profile_key(subject), record]) != "OK":
            raise Unavailable("Account verification record was not saved.")

    def _send(self, email, code):
        message = EmailMessage()
        message["From"] = self.settings.mail_sender
        message["To"] = email
        message["Subject"] = "Your ABI sign-in code"
        message.set_content(
            f"Your Account Breach Investigation sign-in code is {code}.\n\n"
            "It expires in 10 minutes and can only be used once. "
            "If you did not request this code, ignore this email. Do not share the code."
        )
        context = ssl.create_default_context()
        try:
            if self.settings.mail_port == 465:
                with smtplib.SMTP_SSL(self.settings.mail_host, 465, timeout=8, context=context) as smtp:
                    self._submit(smtp, message)
            else:
                with smtplib.SMTP(self.settings.mail_host, 587, timeout=8) as smtp:
                    smtp.starttls(context=context)
                    self._submit(smtp, message)
        except (OSError, ValueError, smtplib.SMTPException):
            raise Unavailable("Email delivery unavailable.") from None

    def _submit(self, smtp, message):
        smtp.login(self.settings.mail_user, self.settings.mail_password)
        smtp.send_message(message)

    async def issue(self, email, flow):
        code = f"{secrets.randbelow(10**6):06d}"
        digest = self._tag("code", email, flow, code)
        result = await self._eval(
            ISSUE, self._keys(email, flow), digest, OTP_SECONDS, RESEND_SECONDS,
            SEND_WINDOW_SECONDS, SEND_LIMIT,
        )
        if result == 1:
            await run_in_threadpool(self._send, email, code)
        return result

    async def verify(self, email, flow, code):
        return await self._eval(
            VERIFY, self._keys(email, flow)[:1], self._tag("code", email, flow, code),
            MAX_ATTEMPTS, PENDING_SECONDS,
        )
