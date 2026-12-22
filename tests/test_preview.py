import json
import io
import os
from zipfile import ZipFile
from pathlib import Path
import secrets
import sys

from bs4 import BeautifulSoup
from fastapi.testclient import TestClient


def csrf(response):
    page = BeautifulSoup(response.text, 'html.parser')
    return page.select_one('input[name="csrf"]')['value']


def test_private_demo_flow(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / 'backend'))
    for key, value in {
        'DATABASE_URL': f'sqlite:///{tmp_path / "fixture.db"}', 'UPLOAD_DIR': str(tmp_path / 'uploads'),
        'JWT_SECRET': secrets.token_urlsafe(48), 'ABI_UI_SESSION_SECRET': secrets.token_urlsafe(48),
        'ENVIRONMENT': 'demo', 'ALLOW_REGISTRATION': 'false', 'ALLOW_LOCAL_ENRICHMENT': 'false',
        'CORS_ORIGINS': '[]',
    }.items():
        monkeypatch.setenv(key, value)
    assert not {'config', 'database', 'main', 'python_ui'}.intersection(sys.modules)
    from config import settings
    assert settings.DATABASE_URL == f'sqlite:///{tmp_path / "fixture.db"}'
    assert Path(settings.UPLOAD_DIR).resolve() == tmp_path / 'uploads'
    assert not (tmp_path / 'fixture.db').exists()
    from python_ui import app
    from modules.telegram_log_parser import normalize_session_entry
    device = normalize_session_entry({'device_model':'Sample phone', 'application_name':'Telegram Android',
                                      'created':'2026-12-20T09:30:00', 'created_unixtime': '1797739200'})
    assert device['createdAt'].isoformat().endswith('04:00:00+00:00')
    assert device['lastActive'] is None
    from database import engine
    assert Path(engine.url.database).resolve() == tmp_path / 'fixture.db'
    from manage_account import main as manage
    import manage_account

    def create(email, username, password, admin=False):
        monkeypatch.setattr(sys, 'argv', ['manage_account.py', 'create', email, username] + (['--admin'] if admin else []))
        monkeypatch.setattr(manage_account, 'getpass', lambda _: password)
        manage()

    p1, p2 = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
    create('preview-one@example.test', 'preview_one', p1)
    create('preview-two@example.test', 'preview_two', p2)

    admin_password = secrets.token_urlsafe(24)
    create('admin-demo@example.test', 'preview_admin', admin_password, admin=True)

    def sign_in(client, username, password):
        start = client.get('/login')
        assert 'Sign In' in start.text and '<script' not in start.text
        signed = client.post('/login', data={'identifier': username, 'password': password,
                                             'csrf': csrf(start)}, follow_redirects=False)
        assert signed.status_code == 303
        assert 'httponly' in signed.headers['set-cookie'].lower()
        assert signed.headers['location'] == '/dashboard'

    origin = 'http://127.0.0.1'
    with TestClient(app, base_url=origin) as first, TestClient(app, base_url=origin) as second, TestClient(app, base_url=origin) as admin:
        sign_in(first, 'preview_one', p1)
        empty_dashboard = BeautifulSoup(first.get('/dashboard').text, 'html.parser')
        assert empty_dashboard.select_one('.abi-risk b').get_text() == '—'
        for nav in empty_dashboard.select('header nav'):
            assert nav.select_one('[aria-current="page"]')['href'] == '/dashboard'
            assert nav.select_one('a[href="/report"]')
            assert nav.select_one('form[action="/logout"] input[name="csrf"]')['value']
        upload = first.get('/telegram')
        assert upload.status_code == 200
        assert upload.text.index('Android or iPhone') < upload.text.index('Step 2: Upload')
        sample = {'id': 777000, 'name': 'Telegram', 'type': 'saved_messages',
                  'messages': [{'id':1,'type':'message','date':'2026-12-20T12:05:00Z',
                                'text':'Login alert: We detected a login to your account from a new device.'}]}
        scan = first.post('/telegram', data={'csrf': csrf(upload),'consent':'yes'},
                          files={'files':('sample.json',json.dumps(sample),'application/json')})
        assert scan.status_code == 200
        assert 'Telegram Analysis Complete' in scan.text
        assert 'Active sessions: Not included' in scan.text
        assert 'Recommended' in scan.text
        assert 'Login alerts: Detected' in scan.text
        dash = first.get('/dashboard')
        assert 'Report #1' in dash.text
        saved = first.get('/report/1')
        assert saved.status_code == 200 and 'Account Breach Investigation Report' in saved.text
        assert saved.headers['cache-control'] == 'no-store'
        saved_page = BeautifulSoup(saved.text, 'html.parser')
        assert saved_page.select_one('header [aria-current="page"]')['href'] == '/report'
        assert saved_page.select_one('.abi-risk b').get_text().endswith('/100')
        assert first.get('/report', follow_redirects=False).headers['location'] == '/report/1'
        assert 'Observed evidence' in saved.text and 'Possible explanations' in saved.text
        assert 'Active-session records: not detected' in saved.text
        assert 'appear secure' not in saved.text
        assert 'Review Telegram Settings' in saved.text
        pdf = first.get('/report/1/pdf')
        assert pdf.status_code == 200 and pdf.content.startswith(b'%PDF-')
        assert pdf.headers['content-type'] == 'application/pdf'
        assert 'attachment; filename="abi-report-1.pdf"' == pdf.headers['content-disposition']
        assert pdf.headers['cache-control'] == 'no-store'
        if sample_pdf := os.environ.get('ABI_QA_SAMPLE_PDF'):
            Path(sample_pdf).write_bytes(pdf.content)
        review = first.get('/repo')
        assert review.status_code == 200
        sample_source = b'def example():\n    return eval("40+2")\n'
        result = first.post('/repo', data={'csrf': csrf(review)},
                            files={'file':('example.py',sample_source,'text/plain')})
        assert result.status_code == 200 and 'Code Review Report' in result.text
        assert 'Dynamic evaluation' in result.text and 'Suggested fix' in result.text
        assert 'example.py:2' in result.text and '40+2' not in result.text
        archive = io.BytesIO()
        with ZipFile(archive, 'w') as z:
            z.writestr('sample/example.py', sample_source)
            z.writestr('sample/README.md', 'synthetic')
        result = first.post('/repo', data={'csrf': csrf(review)},
                            files={'file':('example.zip',archive.getvalue(),'application/zip')})
        assert 'sample/example.py:2' in result.text and 'Other files skipped: 1' in result.text
        clean = first.post('/repo', data={'csrf': csrf(review)},
                           files={'file':('clean.py',b'total = 40 + 2','text/plain')})
        assert 'No supported patterns were flagged' in clean.text
        assert first.get('/admin').status_code == 403
        sign_in(admin, 'preview_admin', admin_password)
        for section, title in [('','Risk distribution'),('/users','preview_one'),('/activity','generate_report')]:
            view = admin.get('/admin' + section)
            assert view.status_code == 200 and title in view.text
            assert 'preview-one@example.test' not in view.text
        assert admin.get('/report/1/pdf').status_code == 404
        sign_in(second, 'preview_two', p2)
        assert second.get('/report/1/pdf').status_code == 404
        assert 'No saved reports yet.' in second.get('/dashboard').text
        session_export = {"sessions": [{"device_model": "Sample device",
                           "application_name": "Sample third-party client",
                           "created": "2026-12-20T09:30:00", "created_unixtime": "1797739200",
                           "last_active": "2026-12-20T09:30:00", "last_active_unixtime": "1797739200"}]}
        session_scan = first.post('/telegram', data={'csrf': csrf(upload),'consent':'yes'},
                                  files={'files':('devices.json',json.dumps(session_export),'application/json')})
        assert session_scan.status_code == 200 and 'Active sessions: Detected' in session_scan.text
        assert 'Sample device' in session_scan.text and '04:00:00+00:00' in session_scan.text
        assert 'Why these indicators were flagged' in session_scan.text
        assert '/report/2' in session_scan.text
        out = first.post('/logout', data={'csrf': csrf(saved)}, follow_redirects=False)
        assert out.status_code == 303 and out.headers['location'] == '/login'
        assert not any(p.is_file() for p in (tmp_path / 'uploads').glob('**/*'))
