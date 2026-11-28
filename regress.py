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
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_MANIFEST = os.path.join(HERE, "regression-tests.json")
DEFAULT_SELFTEST = os.path.join(HERE, "tests", "selftest.json")
SELFTEST_MARKER = "本地 PASS"
SELFTEST_TIMEOUT = 300


def load(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)["tests"]
    except FileNotFoundError:
        print(f"清单文件不存在：{path}", file=sys.stderr)
        sys.exit(2)


def load_selftest(path):
    """读自测清单，转成回归集同款测试 dict。

    清单条目：{"name", "binary", "mode", "args"?, "expect"?, "timeout"?, "note"?}
    expect=pass：断言通过；expect=todo（默认）：只出报告，不影响退出码。
    命令固定：python autoexp.py <binary> --mode <mode> <args...> --run，
    在仓库根目录跑，成功判据是 autoexp 自己的“本地 PASS”。
    """
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        print(f"自测清单不存在：{path}", file=sys.stderr)
        sys.exit(2)
    tests = []
    for e in data.get("tests", []):
        name = e.get("name", "")
        binary = e.get("binary", "")
        mode = e.get("mode", "")
        expect = e.get("expect", "todo")
        if expect not in ("pass", "todo"):
            print(f"自测清单条目 {name!r} 的 expect 只能是 pass/todo：{expect!r}",
                  file=sys.stderr)
            sys.exit(2)
        if not binary or not mode:
            print(f"自测清单条目 {name!r} 缺 binary 或 mode", file=sys.stderr)
            sys.exit(2)
        full = os.path.join(HERE, binary)
        if not os.path.isfile(full):
            print(f"自测靶子不存在：{full}（条目 {name!r}）", file=sys.stderr)
            sys.exit(2)
        tests.append({
            "name": name,
            "cwd": HERE,
            "cmd": ["python", "autoexp.py", binary, "--mode", mode,
                    *e.get("args", []), "--run"],
            "marker": SELFTEST_MARKER,
            "timeout": e.get("timeout", SELFTEST_TIMEOUT),
            "expect": expect,
            "mode": mode,
            "note": e.get("note", ""),
        })
    return tests


def selftest_summary(results, as_json):
    """自测收尾：todo 只报告不判；只有 expect=pass 的条目决定退出码。"""
    if as_json:
        print(json.dumps(results, ensure_ascii=False, indent=2))
        asserted = [r for r in results if r.get("expect") == "pass"]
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
        return 0
    if failed_asserted:
        print(f"\n未通过的断言：{', '.join(failed_asserted)}")
        return 1
    print(f"\n断言全部通过：{len(asserted)}/{len(asserted)} pass，"
          f"{len(todo)} todo 仅报告。")
    return 0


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
    ap.add_argument("--manifest", default=None)
    ap.add_argument("--only", action="append", default=[])
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--tail", type=int, default=8)
    ap.add_argument("--selftest", action="store_true",
                    help="一键自测：对 tests/binaries 里的靶子跑 autoexp --run")
    a = ap.parse_args()

    if a.selftest:
        tests = load_selftest(a.manifest or DEFAULT_SELFTEST)
    else:
        tests = load(a.manifest or DEFAULT_MANIFEST)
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
                if a.selftest:
                    print(f"{t['name']:28s} mode={t['mode']:12s} "
                          f"expect={t['expect']}  timeout={t.get('timeout', 60)}")
                else:
                    print(f"{t['name']:28s} cwd={t['cwd']}  timeout={t.get('timeout', 60)}")
        return 0

    python = os.environ.get("PYTHON", sys.executable)
    results = []
    for i, t in enumerate(tests, 1):
        if not a.json:
            print(f"[{i}/{len(tests)}] {t['name']} ...", flush=True)
        ok, elapsed, code, out = run_one(t, python)
        entry = {"name": t["name"], "ok": ok, "elapsed": round(elapsed, 1),
                 "code": code}
        if a.selftest:
            entry["expect"] = t["expect"]
            entry["mode"] = t["mode"]
        results.append(entry)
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

    if a.selftest:
        return selftest_summary(results, a.json)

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
