"""Provision or recover an account from trusted server-console access only."""
import argparse
from getpass import getpass
import json

import db_models
from database import SessionLocal, init_db
from modules.auth_module import (
    ALL_PERMISSIONS, hash_password, validate_email_format, validate_password_strength,
    validate_username,
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("create")
    create.add_argument("email")
    create.add_argument("username")
    create.add_argument("--admin", action="store_true")
    reset = commands.add_parser("reset-password")
    reset.add_argument("email")
    args = parser.parse_args()
    email = args.email.strip().lower()
    if not validate_email_format(email):
        parser.error("Enter a valid account email.")
    if args.command == "create":
        valid, message, _ = validate_username(args.username)
        if not valid:
            parser.error(message)

    init_db()
    with SessionLocal() as db:
        user = db.query(db_models.User).filter_by(email=email).one_or_none()
        if args.command == "create":
            if user or db.query(db_models.User).filter_by(username_lower=args.username.lower()).first():
                parser.error("Account or username already exists. No existing account was changed.")
        elif user is None:
            parser.error("Account does not exist.")
        password = getpass("New password: ")
        if len(password) < 12:
            parser.error("Use at least 12 characters.")
        valid, message = validate_password_strength(password)
        if not valid:
            parser.error(message)
        if password != getpass("Confirm password: "):
            parser.error("Passwords did not match.")
        password_hash = hash_password(password)
        if args.command == "create":
            user = db_models.User(
                name=args.username, username=args.username, username_lower=args.username.lower(),
                email=email, role="admin" if args.admin else "user",
                password_hash=password_hash, is_email_verified=True, is_active=True,
                token_version=1, permissions=json.dumps(ALL_PERMISSIONS if args.admin else []),
            )
            db.add(user)
        else:
            user.password_hash = password_hash
            user.token_version = (user.token_version or 1) + 1
            user.failed_login_attempts = 0
            user.locked_until = None
        db.commit()
    print("Account created." if args.command == "create" else "Password changed; prior sessions revoked.")


if __name__ == "__main__":
    main()
