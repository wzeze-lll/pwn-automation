import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from unittest.mock import patch
from pwnkit.junit import write_junit

ROOT = Path(__file__).resolve().parents[1]

class JUnitTests(unittest.TestCase):
    def test_cli_json_and_junit_preserve_distinct_outcomes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp); cases = []
            for name, cmd in [('pass<&', ['python','-c','print("MARKER")']), ('fail', ['python','-c','print("wrong")']), ('config', [])]:
                cases.append(dict(name=name,cwd=tmp,cmd=cmd,marker='MARKER'))
            cases.append(dict(name='skip',cwd=str(path/'missing'),cmd=['python','-c',''],marker='MARKER'))
            manifest=path/'manifest.json';manifest.write_text(json.dumps({'tests':cases}))
            output=path/'results.xml'
            result=subprocess.run([sys.executable,str(ROOT/'regress.py'),'--manifest',str(manifest),'--no-report','--json','--junit',str(output)],capture_output=True,text=True)
            self.assertEqual(result.returncode,1);self.assertEqual(len(json.loads(result.stdout)),4)
            suite=ET.parse(output).getroot()
            self.assertEqual([suite.get(k) for k in ('tests','failures','errors','skipped')],['4','1','1','1'])
            self.assertEqual(suite.find('testcase').get('name'),'pass<&')

    def test_todo_is_not_counted_as_verified_and_invalid_xml_bytes_are_cleaned(self):
        with tempfile.TemporaryDirectory() as tmp:
            output=Path(tmp)/'report.xml'
            write_junit(output,[dict(name='todo',ok=True,code=0,elapsed=0.1,expect='todo',output='hello\0world')])
            suite=ET.parse(output).getroot()
            self.assertEqual(suite.get('skipped'),'1')
            self.assertEqual(suite.find('testcase/system-out').text,'hello\ufffdworld')

    def test_atomic_write_failure_preserves_old_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            output=Path(tmp)/'report.xml';output.write_text('previous')
            with patch('pwnkit.junit.os.replace',side_effect=OSError('disk failure')):
                with self.assertRaises(OSError): write_junit(output,[])
            self.assertEqual(output.read_text(),'previous')
            self.assertEqual(list(Path(tmp).glob('.junit-*')),[])

    def test_empty_selection_writes_zero_tests_and_keeps_strict_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp); manifest=path/'manifest.json'; output=path/'report.xml'
            manifest.write_text(json.dumps({'tests':[dict(name='fixture',cwd=tmp,cmd=['python','-c','print("OK")'],marker='OK')]}))
            result=subprocess.run([sys.executable,str(ROOT/'regress.py'),'--manifest',str(manifest),'--strict','--only','absent','--junit',str(output),'--no-report'],capture_output=True,text=True)
            self.assertEqual(result.returncode,5)
            self.assertEqual(ET.parse(output).getroot().get('tests'),'0')

    def test_report_write_failure_is_not_reported_as_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp);manifest=path/'manifest.json'
            manifest.write_text(json.dumps({'tests':[dict(name='fixture',cwd=tmp,cmd=['python','-c','print("OK")'],marker='OK')]}))
            result=subprocess.run([sys.executable,str(ROOT/'regress.py'),'--manifest',str(manifest),'--junit',tmp,'--no-report'],capture_output=True,text=True)
            self.assertEqual(result.returncode,2)
            self.assertIn('JUnit 报告写入失败',result.stderr)

if __name__=='__main__': unittest.main()
