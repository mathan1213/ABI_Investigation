"""Bounded static checks. Never execute, import, extract, upload, or fetch input code."""
import ast
from io import BytesIO
import stat
import tokenize
from zipfile import BadZipFile, ZipFile

MAX_UPLOAD = 2 * 1024 * 1024
MAX_SOURCE = 128 * 1024
MAX_FILES = 40
MAX_MEMBERS = 400
MAX_FINDINGS = 100

RULES = {
    'eval': ('High', 'Dynamic evaluation', 'Untrusted input can become executable code.',
             'Replace dynamic evaluation with explicit parsing or a whitelist of permitted operations.'),
    'exec': ('High', 'Dynamic execution', 'Untrusted input can become executable code.',
             'Remove dynamic execution; use named, predefined operations instead.'),
    'os.system': ('High', 'Shell invocation', 'Shell interpretation is risky if command parts are user-controlled.',
                  'Use an argument list with shell disabled and validate arguments.'),
    'pickle.loads': ('High', 'Unsafe deserialization', 'Pickle is not safe for untrusted data.',
                     'Use JSON or another data-only format with schema validation.'),
    'pickle.load': ('High', 'Unsafe deserialization', 'Pickle is not safe for untrusted data.',
                    'Use JSON or another data-only format with schema validation.'),
    'yaml.unsafe_load': ('High', 'Unsafe YAML loading', 'The unsafe loader may construct arbitrary objects.',
                         'Use yaml.safe_load for untrusted YAML and validate the result.'),
}


def _name(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    return '.'.join([node.id, *reversed(parts)]) if isinstance(node, ast.Name) else ''


def check_python(source, name):
    encoding, _ = tokenize.detect_encoding(BytesIO(source).readline)
    tree = ast.parse(source.decode(encoding))
    aliases = {}
    nodes = list(ast.walk(tree))
    for node in nodes:
        if isinstance(node, ast.Import):
            aliases.update((n.asname or n.name.split('.')[0], n.name if n.asname else n.name.split('.')[0])
                           for n in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            aliases.update((n.asname or n.name, f'{node.module}.{n.name}') for n in node.names)
    for node in nodes:
        if not isinstance(node, ast.Call):
            continue
        raw = _name(node.func)
        head, dot, tail = raw.partition('.')
        full = aliases.get(head, head) + dot + tail
        full = full.removeprefix('builtins.')
        rule = RULES.get(full)
        if full in {'subprocess.run', 'subprocess.Popen', 'subprocess.call', 'subprocess.check_output', 'subprocess.check_call'}:
            if any(k.arg == 'shell' and isinstance(k.value, ast.Constant) and k.value.value is True for k in node.keywords):
                rule = RULES['os.system']
        if rule:
            severity, title, reason, fix = rule
            yield dict(file=name, line=node.lineno, severity=severity, title=title, reason=reason, fix=fix)


def scan_code(name, data):
    findings, skipped = [], []
    scanned, unsupported, capped = 0, 0, False

    def scan(file, content):
        nonlocal scanned, capped
        display = file[-240:]
        try:
            found = list(check_python(content, display))
        except (SyntaxError, UnicodeError, LookupError, ValueError, RecursionError, OverflowError):
            skipped.append((display, 'Could not parse as Python source'))
            return
        scanned += 1
        remaining = MAX_FINDINGS - len(findings)
        if len(found) > remaining:
            capped = True
        findings.extend(found[:remaining])

    lower = name.lower()
    if lower.endswith('.py'):
        if len(data) > MAX_SOURCE:
            raise ValueError('Python source is larger than 128 KiB.')
        scan(name, data)
    elif lower.endswith('.zip'):
        try:
            with ZipFile(BytesIO(data)) as archive:
                members = archive.infolist()
                if len(members) > MAX_MEMBERS:
                    raise ValueError('Use a ZIP with no more than 400 entries.')
                python_members = [m for m in members if not m.is_dir() and m.filename.lower().endswith('.py')]
                unsupported = sum(not m.is_dir() for m in members) - len(python_members)
                if len(python_members) > MAX_FILES:
                    raise ValueError('Use a ZIP with no more than 40 Python files.')
                for member in python_members:
                    if member.file_size > MAX_SOURCE or member.flag_bits & 1 or stat.S_ISLNK(member.external_attr >> 16):
                        skipped.append((member.filename[-240:], 'Oversized, encrypted, or symbolic-link entry'))
                        continue
                    try:
                        with archive.open(member) as f:
                            content = f.read(MAX_SOURCE + 1)
                        if len(content) > MAX_SOURCE:
                            skipped.append((member.filename[-240:], 'Oversized entry'))
                        else:
                            scan(member.filename, content)
                    except (BadZipFile, RuntimeError, NotImplementedError, OSError, EOFError):
                        skipped.append((member.filename[-240:], 'Unreadable archive entry'))
        except (BadZipFile, OSError, EOFError):
            raise ValueError('This is not a readable ZIP archive.') from None
    else:
        raise ValueError('Choose a .py file or a ZIP containing Python source.')
    return dict(scanned=scanned, findings=findings, skipped=skipped, unsupported=unsupported, capped=capped)
