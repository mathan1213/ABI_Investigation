import os
from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import AliasChoices, Field, SecretStr, field_validator, model_validator
from urllib.parse import urlsplit
from typing import Literal
from typing import Optional

class Settings(BaseSettings):
    """Configuration settings for Account Breach Investigation backend."""
    model_config = SettingsConfigDict(
        env_file=os.path.join(os.path.dirname(__file__), ".env"),
        env_file_encoding="utf-8",
        extra="ignore"
    )

    APP_NAME: str = "Account Breach Investigation API"
    ENVIRONMENT: Literal["development", "demo", "production"] = Field(
        default="development", validation_alias=AliasChoices("ENVIRONMENT", "APP_ENV")
    )
    ALLOW_REGISTRATION: bool = True
    ALLOW_LOCAL_ENRICHMENT: bool = False

    @property
    def live_tools_enabled(self) -> bool:
        return self.ENVIRONMENT == "development" and self.ALLOW_LOCAL_ENRICHMENT
    CORS_ORIGINS: list[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:5174",
        "http://127.0.0.1:5174",
        "http://localhost:5175",
        "http://127.0.0.1:5175",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://localhost:4173",
        "http://127.0.0.1:4173",
    ]

    # Database
    DATABASE_URL: str = "sqlite:///./app.db"

    # Authentication & JWT
    JWT_SECRET: SecretStr
    JWT_ALGORITHM: str = "HS256"
    JWT_EXPIRATION_HOURS: int = 24

    # Administrator accounts are created explicitly with manage_admin.py.
    UPLOAD_DIR: Optional[str] = None

    # Email / SMTP Configuration (Gmail STARTTLS by default)
    SMTP_HOST: str = "smtp.gmail.com"
    SMTP_PORT: int = 587
    SMTP_EMAIL: Optional[str] = None
    SMTP_PASSWORD: Optional[str] = None
    SMTP_USER: Optional[str] = None
    SMTP_APP_PASSWORD: Optional[str] = None
    SMTP_FROM: Optional[str] = None
    APP_BASE_URL: str = "http://localhost:5173"

    @property
    def smtp_username(self) -> Optional[str]:
        raw = self.SMTP_USER or self.SMTP_EMAIL
        return raw.strip() if raw and raw.strip() else None

    @property
    def smtp_pass(self) -> Optional[str]:
        raw = self.SMTP_PASSWORD or self.SMTP_APP_PASSWORD
        # Gmail App Passwords often contain spaces that must be stripped
        return raw.replace(" ", "").strip() if raw and raw.strip() else None

    # Security & Policy Settings
    MAX_FAILED_LOGINS: int = 10
    LOCKOUT_MINUTES: int = 15

    # Optional third-party threat intelligence keys
    ABUSEIPDB_KEY: Optional[str] = None
    VIRUSTOTAL_KEY: Optional[str] = None
    GITHUB_TOKEN: Optional[str] = None

    @field_validator("ABUSEIPDB_KEY", "VIRUSTOTAL_KEY", "GITHUB_TOKEN", "UPLOAD_DIR", mode="before")
    @classmethod
    def parse_empty_strings(cls, v):
        if isinstance(v, str) and not v.strip():
            return None
        return v

    @model_validator(mode="after")
    def validate_runtime(self):
        secret = self.JWT_SECRET.get_secret_value()
        if len(secret.encode("utf-8")) < 32 or secret != secret.strip() or len(set(secret)) < 10 or secret.lower().startswith(("your-", "abi-jwt-", "change-me")):
            raise ValueError("JWT_SECRET must be a generated secret of at least 32 bytes.")
        if self.ENVIRONMENT == "production":
            origin = urlsplit(self.APP_BASE_URL)
            if (
                origin.scheme != "https" or not origin.hostname
                or origin.username or origin.password
                or origin.path not in ("", "/") or origin.query or origin.fragment
                or origin.hostname in ("localhost", "127.0.0.1", "::1")
            ):
                raise ValueError("APP_BASE_URL must be the public HTTPS frontend origin in production.")
        if self.ENVIRONMENT != "development" and self.ALLOW_REGISTRATION:
            if not self.smtp_username or not self.smtp_pass:
                raise ValueError("Configure SMTP before enabling registrations outside development.")
        return self

    # Safety limits
    REQUEST_TIMEOUT_SECONDS: float = 5.0
    PORT_CHECK_TIMEOUT_SECONDS: float = 2.0
    RATE_LIMIT_PER_MINUTE: int = 20
    AUTH_LOGIN_RATE_LIMIT: int = 5  # 5 per minute per IP
    REPO_RATE_LIMIT_PER_MINUTE: int = 5
    REPO_CLONE_TIMEOUT_SECONDS: float = 60.0
    REPO_OVERALL_TIMEOUT_SECONDS: float = 120.0
    REPO_MAX_FILES: int = 3000
    REPO_MAX_FILE_BYTES: int = 1024 * 1024  # 1 MB
    REPO_MAX_SIZE_KB: int = 100 * 1024  # 100 MB
    MAX_REDIRECT_HOPS: int = 8
    TOR_EXIT_CACHE_HOURS: int = 6

settings = Settings()
