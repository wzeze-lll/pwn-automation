#!/usr/bin/env python3
"""回归集 runner：按 manifest 跑已验证脚本，只认 marker。

用法：
  regress.py --list
  regress.py                 # 全跑
  regress.py --only canary-  # 只跑名字含子串的
  regress.py --json
  regress.py --selftest      # 一键自测：对 tests/binaries 里的靶子跑 autoexp --run
  regress.py --selftest --only bof-  # 只自测某个靶子
"""
import argparse
import json
import math
import os
import re
import subprocess
import sys
import time
from pwnkit.junit import write_junit

try:
    # 结构化运行记录只写一份，见 pwnkit/report.py（§3.6）
    from pwnkit import report as _report
    from pwnkit.models import Evidence as _Evidence, TestResult as _TestResult
    from pwnkit.report import capture_environment as _capture_environment
    from pwnkit.report import sha256_file as _sha256_file
except ImportError:
    _report = None

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_MANIFEST = os.path.join(HERE, "regression-tests.json")
DEFAULT_SELFTEST = os.path.join(HERE, "tests", "selftest.json")
SELFTEST_MARKER = "本地 PASS"
SELFTEST_TIMEOUT = 300


def load(path):
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict) or not isinstance(data.get("tests"), list):
            raise ValueError("顶层必须包含 tests 列表")
        for index, entry in enumerate(data["tests"], 1):
            if not isinstance(entry, dict) or not isinstance(entry.get("name"), str) or not entry["name"].strip():
                raise ValueError(f"第 {index} 项必须是对象，并包含非空 name")
        return data["tests"]
    except (OSError, ValueError) as error:
        print(f"无法读取清单 {path}：{error}", file=sys.stderr)
        sys.exit(2)


def load_selftest(path):
    """读自测清单，转成回归集同款测试 dict。

    清单条目：{"name", "binary", "mode", "args"?, "expect"?, "timeout"?, "note"?}
    expect=pass：断言通过；expect=todo（默认）：只出报告，不影响退出码。
    命令固定：python autoexp.py <binary> --mode <mode> <args...> --run，
    在仓库根目录跑，成功判据是 autoexp 自己的“本地 PASS”。
    """
    entries = load(path)
    tests = []
    for e in entries:
        name = e.get("name", "")
        binary = e.get("binary", "")
        mode = e.get("mode", "")
        expect = e.get("expect", "todo")
        if expect not in ("pass", "todo"):
            print(f"自测清单条目 {name!r} 的 expect 只能是 pass/todo：{expect!r}",
                  file=sys.stderr)
            sys.exit(2)
        if not isinstance(binary, str) or not binary or "\0" in binary or not isinstance(mode, str) or not mode:
            print(f"自测清单条目 {name!r} 缺 binary 或 mode", file=sys.stderr)
            sys.exit(2)
        args = e.get("args", [])
        if not isinstance(args, list) or not all(isinstance(arg, str) for arg in args):
            print(f"自测清单条目 {name!r} 的 args 必须是字符串列表", file=sys.stderr)
            sys.exit(2)
        full = os.path.join(HERE, binary)
        if not os.path.isfile(full):
            print(f"自测靶子不存在：{full}（条目 {name!r}）", file=sys.stderr)
            sys.exit(2)
        tests.append({
            "name": name,
            "binary": binary,
            "cwd": HERE,
            "cmd": ["python", "autoexp.py", binary, "--mode", mode,
                    *args, "--run"],
            "marker": SELFTEST_MARKER,
            "timeout": e.get("timeout", SELFTEST_TIMEOUT),
            "expect": expect,
            "mode": mode,
            "note": e.get("note", ""),
        })
    return tests


def selftest_summary(results, as_json, strict=False):
    """自测收尾：todo 只报告不判；只有 expect=pass 的条目决定退出码。"""
    asserted = [r for r in results if r.get("expect") == "pass"]
    if as_json:
        print(json.dumps(results, ensure_ascii=False, indent=2))
        if strict and not asserted:
            print("严格模式：没有 expect=pass 的有效断言", file=sys.stderr)
            return 5
        return 0 if all(r["ok"] for r in asserted) else 1
    asserted = [r for r in results if r.get("expect") == "pass"]
    todo = [r for r in results if r.get("expect") == "todo"]
    print("\n== 自测结果 ==")
    print(f"{'条目':28s} {'模式':14s} {'预期':6s} {'结果':6s} {'耗时':>6s}")
    for r in results:
        print(f"{r['name']:28s} {r.get('mode', ''):14s} {r.get('expect', ''):6s} "
              f"{'PASS' if r['ok'] else 'FAIL':6s} {r['elapsed']:6.1f}s")
    lockable = [r["name"] for r in todo if r["ok"]]
    if lockable:
        print("\n以下 todo 已通过，可把 tests/selftest.json 里它们的 expect 改成 pass 锁定：")
        for n in lockable:
            print(f"  - {n}")
    failed_asserted = [r["name"] for r in asserted if not r["ok"]]
    if not asserted:
        print("\n当前全部为 todo，未做任何断言（VM 上确认通过后改 expect=pass 锁定）。")
        return 5 if strict else 0
    if failed_asserted:
        print(f"\n未通过的断言：{', '.join(failed_asserted)}")
        return 1
    print(f"\n断言全部通过：{len(asserted)}/{len(asserted)} pass，"
          f"{len(todo)} todo 仅报告。")
    return 0


def run_one(t, python, strict=False):
    marker = t.get("marker", "")
    if not isinstance(marker, str):
        return False, 0.0, "CONFIG", "marker 必须是字符串"
    try:
        pattern = re.compile(marker)
    except re.error:
        return False, 0.0, "CONFIG", "marker 必须是有效的正则表达式"
    if strict and (not marker or pattern.search("") is not None):
        return False, 0.0, "CONFIG", "严格模式要求非空且不能匹配空文本的 marker"
    cwd = t.get("cwd")
    if not isinstance(cwd, str) or not cwd or "\0" in cwd:
        return False, 0.0, "CONFIG", "cwd 必须是有效的目录字符串"
    raw_cmd = t.get("cmd")
    if not isinstance(raw_cmd, list) or not raw_cmd or not all(isinstance(arg, str) and "\0" not in arg for arg in raw_cmd) or not raw_cmd[0]:
        return False, 0.0, "CONFIG", "cmd 必须是非空字符串列表，且不能含空字节"
    timeout = t.get("timeout", 60)
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
        return False, 0.0, "CONFIG", "timeout 必须是大于零的有限秒数"
    overrides = t.get("env", {})
    if not isinstance(overrides, dict) or any(not isinstance(k, str) or not k or "=" in k or "\0" in k or "\0" in str(v) for k, v in overrides.items()):
        return False, 0.0, "CONFIG", "env 必须是合法的环境变量映射"
    if not os.path.isdir(cwd):
        return False, 0.0, "SKIP", f"cwd 不存在：{cwd}（清单里的题库不在本仓库，需改成本地路径）"
    cmd = list(raw_cmd)
    if cmd[0] == "python":
        cmd[0] = python
    # Only the interpreter's script argument is a script. Later *.py arguments
    # can be output paths or ordinary data; let the invoked program handle them.
    if len(cmd) > 1 and os.path.basename(cmd[0]).startswith("python") and cmd[1].endswith(".py"):
        script = cmd[1] if os.path.isabs(cmd[1]) else os.path.join(cwd, cmd[1])
        if not os.path.isfile(script):
            return False, 0.0, "MISSING", f"清单脚本不存在：{script}"
    env = os.environ.copy()
    env.setdefault("TERM", "xterm-256color")
    env.update({k: str(v) for k, v in overrides.items()})
    start = time.monotonic()
    try:
        r = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True,
                           text=True, errors="replace", timeout=timeout)
        out = (r.stdout or "") + (r.stderr or "")
        code = r.returncode
    except subprocess.TimeoutExpired as e:
        def decode(value):
            return value.decode(errors="replace") if isinstance(value, bytes) else (value or "")
        out = decode(e.stdout) + decode(e.stderr)
        code = "TIMEOUT"
    except FileNotFoundError as e:
        return False, 0.0, "SKIP", f"命令或目录不存在：{e.filename}"
    except OSError as e:
        return False, time.monotonic() - start, "EXEC", f"命令无法执行：{e.strerror or str(e)}"
    elapsed = time.monotonic() - start
    marker = t.get("marker", "")
    ok = code == 0 and re.search(marker, out) is not None if marker else code == 0
    return ok, elapsed, code, out


def _to_test_result(t, ok, elapsed, code, out, python, is_selftest, env_profile):
    """把一次 run_one 的结果转成 TestResult（§3.6 的 9 项必填）。"""
    raw_cmd = t.get("cmd")
    argv = raw_cmd if isinstance(raw_cmd, list) else []
    cmd = " ".join(python if i == 0 and c == "python" else str(c) for i, c in enumerate(argv))
    if is_selftest:
        sample = t.get("binary", t["name"])
        sample_path = os.path.join(HERE, sample)
    else:
        sample = t["name"]
        sample_path = None
        for c in argv[:2]:
            if isinstance(c, str) and c.endswith(".py") and isinstance(t.get("cwd"), str):
                sample_path = c if os.path.isabs(c) else os.path.join(t.get("cwd") or "", c)
                break
    try:
        sample_sha = _sha256_file(sample_path) if sample_path else None
    except Exception:
        sample_sha = None
    if code == "SKIP":
        verdict, actual = "SKIP", out[:200]
        skip_reason = out[:200]
    elif code == "TIMEOUT":
        verdict, actual = "FAIL", f"TIMEOUT（{t.get('timeout', 60)}s）"
        skip_reason = ""
    elif code == "MISSING":
        verdict, actual = "FAIL", out[:200]
        skip_reason = ""
    else:
        verdict = "PASS" if ok else "FAIL"
        actual = (f"marker={t.get('marker', '')!r} code={code}"
                  if ok else
                  " | ".join(out.strip().splitlines()[-3:])[:200] or f"code={code}")
        skip_reason = ""
    env = env_profile.to_dict() if env_profile is not None else {}
    return _TestResult(
        sample=sample,
        sample_sha256=sample_sha,
        environment=env,
        command=cmd,
        expected=(f"marker {t.get('marker', '')!r} 且 exit 0"
                  + (f"（expect={t['expect']}）" if is_selftest else "")),
        actual=actual,
        exit_code=code if isinstance(code, int) else None,
        duration_s=round(elapsed, 1),
        verdict=verdict,
        skip_reason=skip_reason,
        evidence=[_Evidence(
            content=f"{t['name']} {verdict}",
            source=sample, method="run", environment=env,
            logs={"command": cmd,
                  "exit_code": code if isinstance(code, int) else None,
                  "output_ref": "log.txt",
                  "duration_s": round(elapsed, 1)}).to_dict()],
    )


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", default=None)
    ap.add_argument("--only", action="append", default=[])
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--junit", metavar="PATH", help="写入供 CI 读取的 JUnit XML 报告")
    ap.add_argument("--strict", action="store_true",
                    help="CI 严格验收：要求有效 marker、禁止跳过回归，自测必须有 pass 断言")
    ap.add_argument("--tail", type=int, default=8)
    ap.add_argument("--selftest", action="store_true",
                    help="一键自测：对 tests/binaries 里的靶子跑 autoexp --run")
    ap.add_argument("--no-report", action="store_true",
                    help="不写 reports/ 下的结构化运行记录")
    ap.add_argument("--report-dir", default=None,
                    help="结构化运行记录的父目录（默认 <仓库>/reports）")
    a = ap.parse_args()

    if a.selftest:
        tests = load_selftest(a.manifest or DEFAULT_SELFTEST)
    else:
        tests = load(a.manifest or DEFAULT_MANIFEST)
    if a.only:
        tests = [t for t in tests if any(s in t["name"] for s in a.only)]
    if not tests:
        if a.junit:
            try: write_junit(a.junit, [])
            except OSError as error:
                print(f"JUnit 报告写入失败：{error}", file=sys.stderr)
                return 2
        print("没有匹配的测试", file=sys.stderr)
        if a.json:
            print("[]")
        return 5 if a.strict else 1
    if a.list:
        if a.json:
            print(json.dumps([{"name": t["name"], "cwd": t.get("cwd"),
                               "timeout": t.get("timeout", 60)} for t in tests],
                             ensure_ascii=False, indent=2))
        else:
            for t in tests:
                if a.selftest:
                    print(f"{t['name']:28s} mode={t['mode']:12s} "
                          f"expect={t['expect']}  timeout={t.get('timeout', 60)}")
                else:
                    print(f"{t['name']:28s} cwd={t.get('cwd')}  timeout={t.get('timeout', 60)}")
        return 0

    python = os.environ.get("PYTHON", sys.executable)
    progress = sys.stderr if a.json else sys.stdout
    results = []
    junit_results = []
    # 结构化运行记录（pwnkit.report；只新增 JSON 产物，不改终端输出）
    run = None
    env_profile = None
    if _report is not None and not a.no_report:
        try:
            env_profile = _capture_environment(HERE)
            target = "selftest" if a.selftest else "regression"
            run = _report.start_run(target, {
                "manifest": a.manifest or (DEFAULT_SELFTEST if a.selftest else DEFAULT_MANIFEST),
                "only": a.only, "python": python,
            }, reports_dir=a.report_dir or os.path.join(HERE, "reports"))
        except Exception as e:
            print(f"[!] 结构化报告启动失败（{e}），继续跑", file=sys.stderr)
            run = None
    for i, t in enumerate(tests, 1):
        print(f"[{i}/{len(tests)}] {t['name']} ...", file=progress, flush=True)
        ok, elapsed, code, out = run_one(t, python, strict=a.strict)
        entry = {"name": t["name"], "ok": ok, "elapsed": round(elapsed, 1),
                 "code": code}
        if a.selftest:
            entry["expect"] = t["expect"]
            entry["mode"] = t["mode"]
        results.append(entry)
        if a.junit: junit_results.append({**entry, "elapsed": elapsed, "output": out})
        if run is not None:
            run.record(_to_test_result(t, ok, elapsed, code, out, python,
                                       a.selftest, env_profile))
            run.log(f"== {t['name']} {'PASS' if ok else 'FAIL'} ==\n" + out)
        if code == "SKIP":
            print(f"    SKIP  ({out})", file=progress, flush=True)
            continue
        print(f"    {'PASS' if ok else 'FAIL'}  ({elapsed:.1f}s, code={code})", file=progress, flush=True)
        if not ok and a.tail:
            lines = out.strip().splitlines()[-a.tail:]
            for line in lines:
                print("      | " + line[:200], file=progress)

    if a.selftest:
        code = selftest_summary(results, a.json, strict=a.strict)
    else:
        passed = sum(1 for r in results if r["ok"])
        skipped = sum(1 for r in results if r["code"] == "SKIP")
        tail = f"，{skipped} SKIP" if skipped else ""
        if a.json:
            print(json.dumps(results, ensure_ascii=False, indent=2))
        print(f"\n== {passed}/{len(results)} PASS{tail} ==", file=progress)
        ran = len(results) - skipped
        code = 0 if ran > 0 and passed == ran and (not a.strict or skipped == 0) else 1
    if run is not None:
        try:
            run_dir = _report.finish(run)
            print(f"[+] 结构化报告: {run_dir}", file=progress)
        except Exception as e:
            print(f"[!] 结构化报告写失败（{e}）", file=sys.stderr)
    if a.junit:
        try:
            write_junit(a.junit, junit_results, "pwn-selftest" if a.selftest else "pwn-regression")
            print(f"[+] JUnit 报告: {a.junit}", file=progress)
        except OSError as error:
            print(f"JUnit 报告写入失败：{error}", file=sys.stderr)
            return 2
    return code


if __name__ == "__main__":
    sys.exit(main())
