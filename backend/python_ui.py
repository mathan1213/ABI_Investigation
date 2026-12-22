"""Server-rendered ABI preview. The existing Python API remains the source of truth."""
import hmac
import os
from pathlib import Path
import secrets

import httpx
from fastapi import Form, HTTPException, Request
from fastapi.responses import RedirectResponse, Response
from starlette.concurrency import run_in_threadpool
from fastapi.templating import Jinja2Templates
from starlette.datastructures import UploadFile
from starlette.middleware.sessions import SessionMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware

from config import settings
from main import app
from preview_repo import MAX_UPLOAD, scan_code
from preview_reports import report_sections, render_report_pdf

if settings.ENVIRONMENT != 'demo' or settings.ALLOW_REGISTRATION or settings.ALLOW_LOCAL_ENRICHMENT:
    raise RuntimeError('The Python UI preview requires demo mode with registration and enrichment off.')

session_secret = os.environ.get('ABI_UI_SESSION_SECRET', '')
if len(session_secret) < 32 or session_secret == settings.JWT_SECRET.get_secret_value():
    raise RuntimeError('Set a separate random ABI_UI_SESSION_SECRET of at least 32 characters.')

app.add_middleware(SessionMiddleware, secret_key=session_secret, session_cookie='abi_python_preview',
                   same_site='strict', max_age=8 * 3600)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=['127.0.0.1', 'localhost'])
templates = Jinja2Templates(directory=Path(__file__).parent / 'templates')


@app.middleware('http')
async def ui_headers(request, call_next):
    response = await call_next(request)
    if not request.url.path.startswith('/api/'):
        response.headers['Cache-Control'] = 'no-store'
        response.headers['Content-Security-Policy'] = (
            "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; "
            "form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
        )
    return response


def token(request):
    return request.session.setdefault('csrf', secrets.token_urlsafe(32))


def validate_form(request, value):
    if not isinstance(value, str) or not hmac.compare_digest(value.encode(), token(request).encode()):
        raise HTTPException(403, 'This form expired. Reload the page and try again.')


def page(request, name, status_code=200, **data):
    context = dict(page=name, csrf=token(request), user=None, error=None, scans=[],
                   reports=[], result=None, report=None, report_id=None)
    context.update(data)
    score = None
    if name == 'dashboard' and context['reports']:
        score = context['reports'][0].get('overallScore')
    elif name == 'report' and context['report']:
        score = context['report'].get('overallScore', context['report'].get('overall_score'))
    context['nav_score'] = score if type(score) is int and 0 <= score <= 100 else None
    return templates.TemplateResponse(request=request, name='abi.html', context=context,
                                      status_code=status_code)


def redirect(path):
    return RedirectResponse(path, status_code=303)


async def api(request, method, path, **kwargs):
    peer = request.client.host if request.client else '127.0.0.1'
    transport = httpx.ASGITransport(app=app, client=(peer, 0))
    headers = {}
    if auth := request.session.get('auth'):
        headers['Authorization'] = f'Bearer {auth}'
    async with httpx.AsyncClient(transport=transport, base_url='http://127.0.0.1') as client:
        return await client.request(method, path, headers=headers, **kwargs)


async def signed_in(request):
    if not request.session.get('auth'):
        return None
    result = await api(request, 'GET', '/api/auth/me')
    if result.is_success:
        return result.json()
    request.session.clear()
    return None


@app.get('/login')
async def login_page(request: Request):
    return redirect('/dashboard') if await signed_in(request) else page(request, 'login')


@app.post('/login')
async def login_action(request: Request, identifier: str = Form(...), password: str = Form(...),
                       csrf: str = Form(...)):
    validate_form(request, csrf)
    data = await api(request, 'POST', '/api/auth/login',
                     json={'identifier': identifier.strip(), 'password': password})
    if not data.is_success:
        return page(request, 'login', 401 if data.status_code == 401 else data.status_code,
                    error='Could not sign in. Check your login details or try again later.')
    request.session.clear()
    request.session['auth'] = data.json()['token']
    return redirect('/dashboard')


@app.post('/logout')
async def logout(request: Request, csrf: str = Form(...)):
    validate_form(request, csrf)
    request.session.clear()
    return redirect('/login')


@app.get('/dashboard')
async def dashboard(request: Request):
    user = await signed_in(request)
    if not user:
        return redirect('/login')
    scan = await api(request, 'GET', '/api/scans/history?per_page=25')
    reports = await api(request, 'GET', '/api/report/history?per_page=25')
    if not scan.is_success or not reports.is_success:
        return page(request, 'dashboard', 503, user=user, error='History is temporarily unavailable.')
    return page(request, 'dashboard', user=user, scans=scan.json()['items'],
                reports=reports.json()['items'])


@app.get('/telegram')
async def telegram(request: Request):
    user = await signed_in(request)
    return page(request, 'telegram', user=user) if user else redirect('/login')


@app.post('/telegram')
async def analyze(request: Request):
    user = await signed_in(request)
    if not user:
        return redirect('/login')
    length = request.headers.get('content-length', '')
    if not length.isdecimal():
        return page(request, 'telegram', 411, user=user, error='The upload size is required.')
    if int(length) > 26 * 1024 ** 2:
        return page(request, 'telegram', 413, user=user, error='Upload is larger than the 25 MB file limit.')
    async with request.form(max_files=5, max_fields=3) as form:
        validate_form(request, form.get('csrf'))
        if form.get('consent') != 'yes':
            return page(request, 'telegram', 400, user=user, error='Confirm that you want to analyze these files.')
        files = [f for f in form.getlist('files') if isinstance(f, UploadFile) and f.filename]
        if not files:
            return page(request, 'telegram', 400, user=user, error='Choose at least one export file.')
        parts = []
        total = 0
        for f in files:
            contents = await f.read(10 * 1024 ** 2 + 1)
            total += len(contents)
            if len(contents) > 10 * 1024 ** 2 or total > 25 * 1024 ** 2:
                return page(request, 'telegram', 413, user=user, error='Keep files under 10 MB each and 25 MB total.')
            parts.append(('files', (Path(f.filename).name, contents, 'application/octet-stream')))
    resp = await api(request, 'POST', '/api/telegram/logs/analyze', files=parts)
    if not resp.is_success:
        return page(request, 'telegram', resp.status_code, user=user, error='Could not process this Telegram export.')
    result = resp.json()
    saved = await api(request, 'POST', '/api/report/generate', json={'telegram': result})
    saved_id = saved.headers.get('X-ABI-Report-ID', '')
    return page(request, 'telegram', user=user, result=result,
                report_id=int(saved_id) if saved.is_success and saved_id.isdecimal() else None,
                error=None if saved.is_success else 'Scan succeeded, but the report could not be saved.')


@app.get('/report')
@app.get('/report/{report_id}')
async def report_page(request: Request, report_id: int | None = None):
    user = await signed_in(request)
    if not user:
        return redirect('/login')
    if report_id is None:
        history = await api(request, 'GET', '/api/report/history?per_page=1')
        if not history.is_success:
            return page(request, 'report', history.status_code, user=user, error='Report history is unavailable.')
        rows = history.json()['items']
        return redirect(f"/report/{rows[0]['id']}") if rows else page(request, 'report', user=user)
    report = await api(request, 'GET', f'/api/report/{report_id}')
    if not report.is_success:
        return page(request, 'report', report.status_code, user=user, error='Report not available.')
    record = report.json()
    return page(request, 'report', user=user, report=record['reportData'], report_id=report_id,
                sections=report_sections(record), can_download=record['userId'] == user['id'])


@app.get('/report/{report_id}/pdf')
async def report_pdf(request: Request, report_id: int):
    user = await signed_in(request)
    if not user:
        return redirect('/login')
    response = await api(request, 'GET', f'/api/report/{report_id}')
    if not response.is_success:
        raise HTTPException(response.status_code, 'Report not available.')
    record = response.json()
    if record['userId'] != user['id']:
        raise HTTPException(404, 'Report not available.')
    content = await run_in_threadpool(render_report_pdf, report_id, report_sections(record))
    return Response(content, media_type='application/pdf', headers={
        'Content-Disposition': f'attachment; filename="abi-report-{report_id}.pdf"',
        'X-Content-Type-Options': 'nosniff',
    })


@app.get('/admin')
@app.get('/admin/{section}')
async def admin_page(request: Request, section: str = 'overview', p: int = 1):
    user = await signed_in(request)
    if not user:
        return redirect('/login')
    if user.get('role') not in {'admin', 'super_admin'}:
        return page(request, 'unavailable', 403, user=user, error='Administrator access is required.')
    if section not in {'overview', 'users', 'activity'} or not 1 <= p <= 10000:
        return page(request, 'unavailable', 404, user=user)
    path = {
        'overview': '/api/admin/overview',
        'users': f'/api/admin/users?page={p}&per_page=20',
        'activity': f'/api/admin/activity?limit=20&offset={(p - 1) * 20}',
    }[section]
    response = await api(request, 'GET', path)
    if not response.is_success:
        return page(request, 'admin', response.status_code, user=user, section=section,
                    details=None, error='This administration view is not available.')
    details = response.json()
    if section == 'activity':
        details['totalPages'] = (details['total'] + 19) // 20
    return page(request, 'admin', user=user, section=section, details=details, admin_page=p)



@app.get('/privacy')
async def privacy(request: Request):
    return page(request, 'privacy', user=await signed_in(request))


@app.get('/repo')
async def repo_page(request: Request):
    user = await signed_in(request)
    return page(request, 'repo', user=user) if user else redirect('/login')


@app.post('/repo')
async def repo_upload(request: Request):
    user = await signed_in(request)
    if not user:
        return redirect('/login')
    length = request.headers.get('content-length', '')
    if not length.isdecimal():
        return page(request, 'repo', 411, user=user, error='The upload size is required.')
    if int(length) > MAX_UPLOAD + 8192:
        return page(request, 'repo', 413, user=user, error='Upload is larger than 2 MiB.')
    async with request.form(max_files=1, max_fields=2) as form:
        validate_form(request, form.get('csrf'))
        f = form.get('file')
        if not isinstance(f, UploadFile) or not f.filename:
            return page(request, 'repo', 400, user=user, error='Choose a source file or ZIP.')
        data = await f.read(MAX_UPLOAD + 1)
        name = Path(f.filename).name
    if len(data) > MAX_UPLOAD:
        return page(request, 'repo', 413, user=user, error='Upload is larger than 2 MiB.')
    try:
        result = await run_in_threadpool(scan_code, name, data)
    except ValueError as exc:
        return page(request, 'repo', 400, user=user, error=str(exc))
    return page(request, 'repo', user=user, review=result)


@app.get('/network')
@app.get('/register')
async def unavailable(request: Request):
    return page(request, 'unavailable', user=await signed_in(request))
