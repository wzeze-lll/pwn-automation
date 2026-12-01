"""Runner checks with harmless Python commands; no ELF or remote connections."""
import importlib.util
import json
import io
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('regress', ROOT / 'regress.py')
regress = importlib.util.module_from_spec(spec)
spec.loader.exec_module(regress)


class RunnerTests(unittest.TestCase):
    def run_manifest(self, tests, *args):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / 'tests.json'
            manifest.write_text(json.dumps({'tests': tests}))
            return subprocess.run([sys.executable, str(ROOT / 'regress.py'), '--json', '--no-report',
                                   '--manifest', str(manifest), *args], capture_output=True, text=True)

    def case(self, program, **changes):
        return dict(name='fixture', cwd=str(ROOT), cmd=['python', '-c', program],
                    marker='MARKER', **changes)

    def test_json_stdout_is_parseable(self):
        result = self.run_manifest([self.case('print("MARKER")')])
        self.assertEqual(result.returncode, 0)
        self.assertTrue(json.loads(result.stdout)[0]['ok'])
        self.assertIn('PASS', result.stderr)

    def test_exit_zero_without_marker_is_failure(self):
        result = self.run_manifest([self.case('print("no evidence")')])
        self.assertEqual(result.returncode, 1)
        self.assertFalse(json.loads(result.stdout)[0]['ok'])

    def test_marker_with_nonzero_exit_is_failure(self):
        result = self.run_manifest([self.case('print("MARKER");raise SystemExit(2)')])
        self.assertEqual(result.returncode, 1)
        self.assertFalse(json.loads(result.stdout)[0]['ok'])

    def test_all_skipped_is_not_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            case = self.case('print("MARKER")')
            case['cwd'] = str(Path(tmp) / 'absent')
            result = self.run_manifest([case])
            self.assertEqual(result.returncode, 1)
            self.assertEqual(json.loads(result.stdout)[0]['code'], 'SKIP')

    def test_timeout_keeps_stderr_without_stdout(self):
        error = subprocess.TimeoutExpired(['python'], 1, output=None, stderr=b'failure evidence')
        with patch.object(regress.subprocess, 'run', side_effect=error):
            ok, _, code, output = regress.run_one(self.case(''), sys.executable)
        self.assertFalse(ok)
        self.assertEqual(code, 'TIMEOUT')
        self.assertEqual(output, 'failure evidence')

    def test_strict_missing_marker_never_runs(self):
        case = self.case('print("MARKER")'); case.pop('marker')
        with patch.object(regress.subprocess, 'run') as run:
            self.assertEqual(regress.run_one(case, sys.executable, strict=True)[2], 'CONFIG')
            run.assert_not_called()

    def test_bad_or_vacuous_marker_is_rejected(self):
        for marker in ('[', '.*', None):
            case = self.case(''); case['marker'] = marker
            with patch.object(regress.subprocess, 'run') as run:
                self.assertEqual(regress.run_one(case, sys.executable, strict=True)[2], 'CONFIG')
                run.assert_not_called()

    def test_strict_partial_skip_fails(self):
        case = self.case('print("MARKER")'); case['cwd'] = '/nonexistent-regress-fixture'
        result = self.run_manifest([self.case('print("MARKER")'), case], '--strict')
        self.assertEqual(result.returncode, 1)
        self.assertEqual(len(json.loads(result.stdout)), 2)

    def test_strict_empty_selection_returns_five(self):
        result = self.run_manifest([self.case('print("MARKER")')], '--strict', '--only', 'absent')
        self.assertEqual(result.returncode, 5)
        self.assertEqual(json.loads(result.stdout), [])

    def test_strict_selftest_todo_only_is_not_acceptance(self):
        rows = [dict(name='fixture', expect='todo', ok=True, elapsed=0)]
        for as_json in (False, True):
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(regress.selftest_summary(rows, as_json, strict=True), 5)
                self.assertEqual(regress.selftest_summary(rows, as_json), 0)
                self.assertEqual(regress.selftest_summary([{**rows[0], 'expect':'pass'}], as_json, strict=True), 0)

    def test_python_literal_and_py_output_argument_are_preserved(self):
        case = self.case('import sys;print("MARKER", *sys.argv[1:])')
        case['cmd'] += ['python', 'not-yet-created.py']
        ok, _, code, output = regress.run_one(case, sys.executable)
        self.assertTrue(ok);self.assertEqual(code,0)
        self.assertIn('MARKER python not-yet-created.py',output)

    def test_execution_error_is_recorded_and_later_tests_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            program = Path(tmp)/'not-executable';program.write_text('fixture');program.chmod(0o600)
            case = self.case('');case['cmd']=[str(program)]
            result=self.run_manifest([case,self.case('print("MARKER")')])
            rows=json.loads(result.stdout)
            self.assertEqual(result.returncode,1)
            self.assertEqual(rows[0]['code'],'EXEC');self.assertTrue(rows[1]['ok'])

    def test_missing_script_still_fails(self):
        case=self.case('');case['cmd']=['python','missing-fixture.py']
        self.assertEqual(regress.run_one(case,sys.executable)[2],'MISSING')

    def test_invalid_entry_settings_are_failures_and_batch_continues(self):
        for key, value in [('timeout', 'oops'), ('timeout', 0), ('timeout', -1),
                           ('timeout', float('nan')), ('timeout', float('inf')), ('timeout', True),
                           ('env', []), ('env', {'BAD=KEY': 'value'}), ('env', {'KEY': 'a\0b'}),
                           ('cwd', None), ('cmd', []), ('cmd', ['python', 'a\0b'])]:
            with self.subTest(key=key, value=value):
                case = self.case('print("MARKER")'); case[key] = value
                result = self.run_manifest([case, self.case('print("MARKER")')])
                rows = json.loads(result.stdout)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(rows[0]['code'], 'CONFIG')
                self.assertTrue(rows[1]['ok'])
                self.assertNotIn('Traceback', result.stderr)

    def test_invalid_manifest_returns_configuration_exit_without_traceback(self):
        for data in ['{', '[]', '{"tests": {}}', '{"tests": [null]}', '{"tests": [{}]}']:
            with self.subTest(data=data), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp)/'bad.json'; path.write_text(data)
                result = subprocess.run([sys.executable, str(ROOT/'regress.py'), '--manifest', str(path), '--no-report'], capture_output=True, text=True)
                self.assertEqual(result.returncode, 2)
                self.assertNotIn('Traceback', result.stderr)


if __name__ == '__main__':
    unittest.main()
