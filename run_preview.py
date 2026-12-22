"""Start or provision the isolated ABI Python preview."""
import argparse
import json
import os
from pathlib import Path
import secrets
import sys

ROOT = Path(__file__).resolve().parent


def configure():
    private = ROOT / '.private'
    private.mkdir(exist_ok=True, mode=0o700)
    conf = private / 'keys.json'
    if not conf.exists():
        with os.fdopen(os.open(conf, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), 'w') as out:
            json.dump({k: secrets.token_urlsafe(48) for k in ('JWT_SECRET', 'ABI_UI_SESSION_SECRET')}, out)
    keys = json.loads(conf.read_text())
    os.environ.update(keys, ENVIRONMENT='demo', ALLOW_REGISTRATION='false',
                      ALLOW_LOCAL_ENRICHMENT='false', CORS_ORIGINS='[]',
                      DATABASE_URL=f'sqlite:///{private / "preview.db"}',
                      UPLOAD_DIR=str(private / 'legacy-uploads'))
    sys.path.insert(0, str(ROOT / 'backend'))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', nargs='?', choices=['serve', 'account'], default='serve')
    parser.add_argument('account_args', nargs='*')
    args = parser.parse_args()
    os.umask(0o077)
    configure()
    if args.command == 'account':
        from manage_account import main
        sys.argv = ['manage_account.py', *args.account_args]
        main()
    else:
        import uvicorn
        from python_ui import app
        uvicorn.run(app, host='127.0.0.1', port=8091, proxy_headers=False)
