#!/usr/bin/env python3
"""回归集 runner：按 manifest 跑已验证脚本，只认 marker。

用法：
  regress.py --list
  regress.py                 # 全跑
  regress.py --only canary-  # 只跑名字含子串的
  regress.py --json
"""
import argparse
import json
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_MANIFEST = os.path.join(HERE, "regression-tests.json")


def load(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)["tests"]
    except FileNotFoundError:
        print(f"清单文件不存在：{path}", file=sys.stderr)
        sys.exit(2)


def run_one(t, python):
    name = t["name"]
    cwd = t["cwd"]
    if not os.path.isdir(cwd):
        return False, 0.0, "SKIP", f"cwd 不存在：{cwd}（清单里的题库不在本仓库，需改成本地路径）"
    cmd = [python if c == "python" else c for c in t["cmd"]]
    # 清单脚本文件缺失是测试本身坏了，判 FAIL；只有解释器/可执行文件
    # 本身缺失（subprocess 抛 FileNotFoundError）才判 SKIP
    for c in cmd:
        if c.endswith(".py"):
            script = c if os.path.isabs(c) else os.path.join(cwd, c)
            if not os.path.isfile(script):
                return False, 0.0, "MISSING", f"清单脚本不存在：{script}"
    env = os.environ.copy()
    env.setdefault("TERM", "xterm-256color")
    env.update({k: str(v) for k, v in t.get("env", {}).items()})
    timeout = t.get("timeout", 60)
    start = time.time()
    try:
        r = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True,
                           text=True, errors="replace", timeout=timeout)
        out = (r.stdout or "") + (r.stderr or "")
        code = r.returncode
    except subprocess.TimeoutExpired as e:
        out = ((e.stdout or "") + (e.stderr or "")) if isinstance(e.stdout, str) else ""
        if isinstance(e.stdout, bytes):
            out = e.stdout.decode(errors="replace") + (e.stderr or b"").decode(errors="replace")
        code = "TIMEOUT"
    except FileNotFoundError as e:
        return False, 0.0, "SKIP", f"命令或目录不存在：{e.filename}"
    elapsed = time.time() - start
    marker = t.get("marker", "")
    ok = code == 0 and re.search(marker, out) is not None if marker else code == 0
    return ok, elapsed, code, out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", default=DEFAULT_MANIFEST)
    ap.add_argument("--only", action="append", default=[])
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--tail", type=int, default=8)
    a = ap.parse_args()

    tests = load(a.manifest)
    if a.only:
        tests = [t for t in tests if any(s in t["name"] for s in a.only)]
    if not tests:
        print("没有匹配的测试", file=sys.stderr)
        return 1
    if a.list:
        if a.json:
            print(json.dumps([{"name": t["name"], "cwd": t["cwd"],
                               "timeout": t.get("timeout", 60)} for t in tests],
                             ensure_ascii=False, indent=2))
        else:
            for t in tests:
                print(f"{t['name']:28s} cwd={t['cwd']}  timeout={t.get('timeout',60)}")
        return 0

    python = os.environ.get("PYTHON", sys.executable)
    results = []
    for i, t in enumerate(tests, 1):
        if not a.json:
            print(f"[{i}/{len(tests)}] {t['name']} ...", flush=True)
        ok, elapsed, code, out = run_one(t, python)
        results.append({"name": t["name"], "ok": ok, "elapsed": round(elapsed, 1),
                        "code": code})
        if code == "SKIP":
            if not a.json:
                print(f"    SKIP  ({out})", flush=True)
            continue
        if not a.json:
            print(f"    {'PASS' if ok else 'FAIL'}  ({elapsed:.1f}s, code={code})", flush=True)
            if not ok and a.tail:
                lines = out.strip().splitlines()[-a.tail:]
                for line in lines:
                    print("      | " + line[:200])

    passed = sum(1 for r in results if r["ok"])
    skipped = sum(1 for r in results if r["code"] == "SKIP")
    tail = f"，{skipped} SKIP" if skipped else ""
    if a.json:
        print(json.dumps(results, ensure_ascii=False, indent=2))
    else:
        print(f"\n== {passed}/{len(results)} PASS{tail} ==")
    ran = len(results) - skipped
    return 0 if ran > 0 and passed == ran else 1


if __name__ == "__main__":
    sys.exit(main())
