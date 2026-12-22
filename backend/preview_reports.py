"""A shared evidence summary and an in-memory PDF, with no raw export attachment."""
from io import BytesIO
import re
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import HRFlowable, Paragraph, SimpleDocTemplate


def _texts(value):
    values = [value] if isinstance(value, str) else value if isinstance(value, list) else []
    return [v[:3000] for v in values[:30] if isinstance(v, str) and v.strip()]


def report_sections(record):
    report = record.get('reportData') or {}
    telegram = report.get('telegram') or {}
    coverage = telegram.get('detectedFiles') or telegram.get('detected_files') or {}
    observed = []
    limits = [line for line in _texts(report.get('limitations'))
              if not line.startswith('Telegram Data Coverage:')]
    context = []
    score = record.get('overallScore')
    risk = record.get('overallRisk')
    if type(score) is int and 0 <= score <= 100 and risk in {'low', 'medium', 'high', 'critical'}:
        context.append(f'Risk indicators: {score}/100 ({risk.title()}).')
    if telegram:
        for key, label in (('sessions', 'Active-session records'), ('loginAlerts', 'Telegram login alerts')):
            flag = coverage.get(key, coverage.get('login_alerts') if key == 'loginAlerts' else None)
            if flag is True:
                observed.append(f'{label}: detected in the export.')
            else:
                limits.insert(0, f'{label}: not detected in the export.')
        for finding in (telegram.get('findings') or [])[:15]:
            if isinstance(finding, dict):
                observed.extend(_texts(finding.get('title')))
    explanations = [line for line in _texts(report.get('howItHappened') or report.get('how_it_happened'))
                    if not line.startswith('All scanned assets: No active compromise indicators')]
    next_checks = []
    if telegram:
        next_checks.append('Review Telegram Settings > Devices. If you do not recognize a session, terminate it and enable Two-Step Verification.')
    for action in (report.get('whatToDoNow') or report.get('what_to_do_now') or [])[:12]:
        if isinstance(action, dict):
            next_checks.extend(_texts(': '.join(s for s in (action.get('title'), action.get('detail')) if isinstance(s, str))))
    return [
        ('Observed evidence', context + observed or ['No observations were recorded.']),
        ('Coverage and limitations', limits or ['Coverage was not recorded.']),
        ('Possible explanations', explanations or ['No explanation was established.']),
        ('Recommended next checks', next_checks or ['No next checks were recorded.']),
    ]


# Layout adapted from Claude's draft.
def _safe(value):
    text = str(value).replace('\r\n', '\n').replace('\r', '\n')
    text = re.sub(r"[^\x09\x0A\x20-\uD7FF\uE000-\uFFFD\U00010000-\U0010FFFF]", "", text)
    return escape(text).replace('\t', '    ').replace('\n', '<br/>')


def render_report_pdf(report_id, sections):
    navy, teal = colors.HexColor('#14284B'), colors.HexColor('#167D7F')
    output = BytesIO()
    doc = SimpleDocTemplate(output, pagesize=A4, leftMargin=50, rightMargin=50,
                            topMargin=50, bottomMargin=60, title=f'ABI Report {report_id}')
    base = getSampleStyleSheet()
    title = ParagraphStyle('TitleABI', parent=base['Title'], textColor=navy)
    heading = ParagraphStyle('HeadingABI', parent=base['Heading2'], textColor=navy, keepWithNext=True)
    body = ParagraphStyle('BodyABI', parent=base['BodyText'], leading=14, spaceAfter=6, splitLongWords=True)
    story = [Paragraph(f'Account Breach Investigation Report #{int(report_id)}', title),
             HRFlowable(width='100%', thickness=2, color=teal, spaceAfter=10),
             Paragraph('Indicators alone do not confirm compromise. A low score does not prove safety.', body)]
    for name, paragraphs in sections:
        story.append(Paragraph(_safe(name), heading))
        story.extend(Paragraph(_safe(p), body) for p in paragraphs)

    def footer(canvas, document):
        canvas.saveState()
        canvas.setStrokeColor(teal)
        canvas.line(50, 42, A4[0] - 50, 42)
        canvas.setFillColor(navy)
        canvas.setFont('Helvetica', 9)
        canvas.drawString(50, 28, 'ABI | Private forensics report')
        canvas.drawRightString(A4[0] - 50, 28, f'Page {document.page}')
        canvas.restoreState()

    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return output.getvalue()
