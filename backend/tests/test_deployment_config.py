import secrets
import pytest
from pydantic import ValidationError

import db_models
from config import Settings
from database import SessionLocal
from modules.file_storage import remove_legacy_uploads, save_user_uploaded_file, BASE_UPLOAD_DIR


def test_production_requires_smtp_for_public_signup():
    with pytest.raises(ValidationError, match="Configure SMTP"):
        Settings(_env_file=None, ENVIRONMENT="production", APP_BASE_URL="https://abi.example",
                 ALLOW_REGISTRATION=True, SMTP_USER="", SMTP_PASSWORD="")
    cfg = Settings(_env_file=None, ENVIRONMENT="production", APP_BASE_URL="https://abi.example",
                   ALLOW_REGISTRATION=False, ALLOW_LOCAL_ENRICHMENT=True, JWT_SECRET=secrets.token_urlsafe(48))
    assert not cfg.live_tools_enabled


def test_demo_requires_explicit_secret(monkeypatch):
    monkeypatch.delenv("JWT_SECRET")
    with pytest.raises(ValidationError, match="JWT_SECRET"):
        Settings(_env_file=None, ENVIRONMENT="demo", ALLOW_REGISTRATION=False)


def test_legacy_upload_removal_leaves_other_files_intact():
    with SessionLocal() as db:
        ids = []
        for i in (1, 2):
            u = db_models.User(
                name=f"Legacy test {i}", username=f"legacy_test_{i}", username_lower=f"legacy_test_{i}",
                email=f"legacy{i}@abi.example", password_hash="not-used",
            )
            db.add(u)
            db.flush()
            ids.append(u.id)
        records = []
        paths = []
        for user_id in ids:
            filename, relative, size = save_user_uploaded_file(user_id, "original.json", b"synthetic legacy file")
            records.append(db_models.UploadedFile(user_id=user_id, filename="original.json",
                                                 stored_filename=filename, file_path=relative, file_size=size))
            paths.append(BASE_UPLOAD_DIR / f"user_{user_id}" / filename)
        db.add_all(records)
        db.flush()
        remove_legacy_uploads(ids[0], [records[0]])
        assert not paths[0].exists()
        assert paths[1].read_bytes() == b"synthetic legacy file"
        paths[1].unlink()
        db.rollback()
