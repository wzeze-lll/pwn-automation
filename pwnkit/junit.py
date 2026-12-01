"""JUnit XML export using only the standard library; no exploit execution."""
import os
import re
import tempfile
import xml.etree.ElementTree as ET


def _text(value):
    return re.sub(r'[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]', '\ufffd', str(value))


def write_junit(path, rows, suite='pwn-regression'):
    root = ET.Element('testsuite', name=suite, tests=str(len(rows)))
    failures = errors = skipped = 0
    for row in rows:
        case = ET.SubElement(root, 'testcase', name=_text(row['name']), classname=suite,
                             time=f"{row['elapsed']:.3f}")
        if row.get('expect') == 'todo' or row['code'] == 'SKIP':
            skipped += 1
            reason = 'TODO: not an acceptance assertion' if row.get('expect') == 'todo' else 'Environment unavailable'
            ET.SubElement(case, 'skipped', message=reason)
        elif not row['ok']:
            tag = 'error' if row['code'] in ('CONFIG', 'EXEC', 'MISSING') else 'failure'
            errors += tag == 'error'
            failures += tag == 'failure'
            ET.SubElement(case, tag, type=_text(row['code']), message=_text(f"code={row['code']}")).text = _text(row.get('output', ''))
        ET.SubElement(case, 'system-out').text = _text(row.get('output', ''))
    root.set('failures', str(failures)); root.set('errors', str(errors)); root.set('skipped', str(skipped))
    root.set('time', f"{sum(row['elapsed'] for row in rows):.3f}")
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    fd, staged = tempfile.mkstemp(prefix='.junit-', dir=parent)
    try:
        with os.fdopen(fd, 'wb') as file:
            ET.ElementTree(root).write(file, encoding='utf-8', xml_declaration=True)
        os.replace(staged, path)
    finally:
        if os.path.exists(staged): os.unlink(staged)
