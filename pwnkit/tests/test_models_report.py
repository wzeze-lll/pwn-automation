#!/usr/bin/env python3
"""pwnkit.models / pwnkit.report 回归测试（标准库 unittest）。

用法：
  python3 -m unittest discover -s pwnkit/tests -p "test_models_report.py" -v

覆盖：
- TestResult 的 9 项必填字段齐全（缺一即为无效记录）；
- report.py 的 start_run/record/finish 落盘格式与原子写；
- 同一条命令跑两次，result.json 除时间戳与耗时外逐字一致
  （generated_at / started_at / duration_s 是时间派生字段，比较时排除）。
"""
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, REPO)

from pwnkit import report  # noqa: E402
from pwnkit.models import (  # noqa: E402
    Evidence, TestResult, TEST_RESULT_SCHEMA, new_verification,
)

REQUIRED_9 = ["sample", "sample_sha256", "environment", "command", "expected",
              "actual", "exit_code", "duration_s", "verdict"]


def _make_result(name="tests/binaries/bof", verdict="PASS", duration=1.2):
    env = report.capture_environment(REPO)
    return TestResult(
        sample=name,
        sample_sha256="0" * 64,
        environment=env.to_dict(),
        command="python3 autoexp.py tests/binaries/bof --mode ret2win --auto-pad --run",
        expected="本地 PASS",
        actual="本地 PASS（exit 0）",
        exit_code=0,
        duration_s=duration,
        verdict=verdict,
        evidence=[Evidence(content="本地 PASS", source=name, method="run",
                           environment=env.to_dict(),
                           verification=new_verification(status="local-pass"),
                           logs={"command": "python3 autoexp.py …",
                                 "exit_code": 0, "output_ref": "log.txt",
                                 "duration_s": duration}).to_dict()],
    )


class TestTestResultFields(unittest.TestCase):
    def test_nine_required_fields_present(self):
        r = _make_result()
        d = r.to_dict()
        for f in REQUIRED_9:
            self.assertIn(f, d, f"缺必填字段 {f}")
        # 与 JSON Schema 的 required 一致
        for f in TEST_RESULT_SCHEMA["required"]:
            self.assertIn(f, d, f"Schema 要求但缺失 {f}")

    def test_verdict_enum(self):
        for v in ("PASS", "FAIL", "SKIP", "UNVERIFIED"):
            r = _make_result(verdict=v)
            self.assertEqual(r.to_dict()["verdict"], v)


class TestReportRun(unittest.TestCase):
    def test_finish_writes_layout(self):
        with tempfile.TemporaryDirectory() as td:
            run = report.start_run("selftest", {"mode": "selftest"},
                                   reports_dir=td, timestamp="20261129_120000")
            run.record(_make_result())
            run.log("line 1")
            out = report.finish(run)
            self.assertEqual(out, os.path.join(
                td, "run_selftest_20261129_120000"))
            for name in ("config.json", "result.json", "log.txt"):
                self.assertTrue(os.path.isfile(os.path.join(out, name)), name)
            with open(os.path.join(out, "result.json"), encoding="utf-8") as f:
                payload = json.load(f)
            self.assertEqual(payload["target"], "selftest")
            self.assertEqual(len(payload["results"]), 1)
            self.assertEqual(payload["results"][0]["sample"], "tests/binaries/bof")
            with open(os.path.join(out, "log.txt"), encoding="utf-8") as f:
                self.assertIn("line 1", f.read())

    def test_failed_run_writes_analysis_md(self):
        with tempfile.TemporaryDirectory() as td:
            run = report.start_run("selftest", {}, reports_dir=td,
                                   timestamp="20261129_120000")
            run.record(_make_result(verdict="FAIL", duration=0.5))
            out = report.finish(run)
            self.assertTrue(os.path.isfile(os.path.join(out, "analysis.md")))

    def test_determinism_modulo_time(self):
        """同一条命令跑两次：result.json 除时间派生字段外逐字一致。"""
        with tempfile.TemporaryDirectory() as td:
            run1 = report.start_run("selftest", {"mode": "selftest"},
                                    reports_dir=td, timestamp="20261129_120000")
            run1.record(_make_result(duration=1.2))
            d1 = report.finish(run1)
            run2 = report.start_run("selftest", {"mode": "selftest"},
                                    reports_dir=td, timestamp="20261129_120001")
            run2.record(_make_result(duration=1.9))
            d2 = report.finish(run2)

            def _norm(path):
                with open(path, encoding="utf-8") as f:
                    payload = json.load(f)
                payload.pop("generated_at", None)
                payload.pop("started_at", None)
                for r in payload["results"]:
                    r.pop("duration_s", None)
                    for e in r.get("evidence", []):
                        e.get("logs", {}).pop("duration_s", None)
                return json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True)

            self.assertEqual(_norm(os.path.join(d1, "result.json")),
                             _norm(os.path.join(d2, "result.json")))

    def test_same_second_runs_keep_both_reports(self):
        with tempfile.TemporaryDirectory() as td:
            first = report.start_run("same", {"sequence": 1}, td, timestamp="20261202_120000")
            first.log("first log"); report.finish(first)
            second = report.start_run("same", {"sequence": 2}, td, timestamp="20261202_120000")
            second.log("second log"); report.finish(second)
            self.assertNotEqual(first.run_dir, second.run_dir)
            for run, expected in [(first, "first log"), (second, "second log")]:
                with open(os.path.join(run.run_dir, "log.txt")) as f:
                    self.assertEqual(f.read().strip(), expected)

    def test_concurrent_runs_reserve_distinct_directories(self):
        from concurrent.futures import ThreadPoolExecutor
        with tempfile.TemporaryDirectory() as td:
            with ThreadPoolExecutor(max_workers=8) as pool:
                runs = list(pool.map(lambda _: report.start_run("same", {}, td, timestamp="20261202_120000"), range(16)))
            self.assertEqual(len({run.run_dir for run in runs}), 16)

    def test_atomic_write_json_is_sorted(self):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "x.json")
            report.atomic_write_json(p, {"b": 1, "a": {"d": 4, "c": 3}})
            with open(p, encoding="utf-8") as f:
                text = f.read()
            self.assertLess(text.index('"a"'), text.index('"b"'))
            self.assertLess(text.index('"c"'), text.index('"d"'))


if __name__ == "__main__":
    unittest.main()
