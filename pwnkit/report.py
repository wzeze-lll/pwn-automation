"""pwnkit.report — 运行记录：start_run / record / finish + 原子写 JSON。

一次运行的目录格式（BoxPwnr 的 attempt 记录格式，ARCHITECTURE.md §3.6）：
  reports/run_<target>_<YYYYMMDD_HHMMSS>/
    config.json     本次运行的配置（二进制、模式、参数、环境）
    result.json     TestResult[]（结构化，可被脚本汇总）
    log.txt         全量日志
    analysis.md     仅失败时：已试过的模式、失败归因、下一步建议

写 JSON 是原子的：先写临时文件再 os.replace，避免半截文件。
`result.json` 是 README 统计行的唯一来源（手写数字不再被信任）。
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone

from pwnkit.models import EnvironmentProfile, TestResult, to_jsonable

REPORTS_DIRNAME = "reports"
RUN_DIR_PREFIX = "run_"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _tool_version(name: str, args=("--version",), timeout: int = 3):
    """取一个工具的版本号；未装或跑不起来返回 None。"""
    exe = shutil.which(name)
    if exe is None:
        return None
    try:
        r = subprocess.run([exe, *args], capture_output=True, text=True, timeout=timeout)
        out = (r.stdout or "") + (r.stderr or "")
        m = re.search(r"(\d+\.\d+(?:\.\d+)?)", out)
        return m.group(1) if m else "installed"
    except Exception:
        return "installed"


def capture_environment(repo_root: str = None) -> EnvironmentProfile:
    """抓一份 EnvironmentProfile（§3.2）；工具版本取不到就记 None，不报错。"""
    repo_root = repo_root or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    offsets_path = os.path.join(repo_root, "libc-offsets.json")
    pairs_path = os.path.join(repo_root, "libc-pairs.json")
    offsets_entries = pairs_entries = 0
    for path, slot in ((offsets_path, "offsets"), (pairs_path, "pairs")):
        try:
            with open(path, encoding="utf-8") as f:
                n = len(json.load(f).get("entries", []))
            if slot == "offsets":
                offsets_entries = n
            else:
                pairs_entries = n
        except Exception:
            pass
    tools = {
        "pwntools": None,
        "gdb": _tool_version("gdb"),
        "patchelf": _tool_version("patchelf"),
        "one_gadget": _tool_version("one_gadget"),
        "seccomp-tools": _tool_version("seccomp-tools"),
        "capstone": None,
    }
    try:
        import pwn as _pwn
        tools["pwntools"] = getattr(_pwn, "__version__", "installed")
    except Exception:
        pass
    try:
        import capstone as _cap
        tools["capstone"] = getattr(_cap, "__version__", "installed")
    except Exception:
        pass
    host = {
        "os": platform.system(),
        "os_version": platform.version(),
        "arch": platform.machine(),
        "python": sys.executable,
        "python_version": platform.python_version(),
    }
    private_roots = [p for p in (
        os.environ.get("PWNKIT_LIBC_DIR", ""),
        os.environ.get("LIBC_PAIRDB", ""),
    ) if p]
    return EnvironmentProfile(
        host=host,
        tools=tools,
        libc_db={"offsets_entries": offsets_entries, "pairs_entries": pairs_entries,
                 "offsets_schema_version": "1", "db_path": offsets_path},
        private_library={"present": bool(private_roots), "roots": private_roots},
        network={"libc_rip_reachable": False, "allow_download": False},
    )


def atomic_write_json(path: str, obj) -> None:
    """原子写 JSON：临时文件 + os.replace；内容排序键，保证确定性。"""
    text = json.dumps(to_jsonable(obj), indent=2, ensure_ascii=False, sort_keys=True)
    d = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=d)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text + "\n")
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def atomic_write_text(path: str, text: str) -> None:
    d = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=d)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


class RunRecord:
    """一次运行的记录器：start_run() 建，record() 攒，finish() 落盘。"""

    def __init__(self, run_dir: str, target: str, config: dict):
        self.run_dir = run_dir
        self.target = target
        self.config = dict(config)
        self.started_at = utc_now_iso()
        self.results: list = []
        self.log_lines: list = []

    def log(self, text: str) -> None:
        self.log_lines.append(text)

    def record(self, result: TestResult) -> None:
        self.results.append(result)


def _safe_target(target: str) -> str:
    base = os.path.basename(target or "run")
    base = re.sub(r"[^A-Za-z0-9_.-]+", "_", base).strip("._") or "run"
    return base[:64]


def start_run(target: str, config: dict, reports_dir: str = None,
              timestamp: str = None) -> RunRecord:
    """建一个运行目录并返回记录器；timestamp 可指定（测试确定性用）。"""
    reports_dir = reports_dir or REPORTS_DIRNAME
    ts = timestamp or datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    run_dir = os.path.join(reports_dir, f"{RUN_DIR_PREFIX}{_safe_target(target)}_{ts}")
    os.makedirs(reports_dir, exist_ok=True)
    try:
        os.mkdir(run_dir)
    except FileExistsError:
        # Reserve another directory atomically, including concurrent runs.
        run_dir = tempfile.mkdtemp(prefix=os.path.basename(run_dir) + "_", dir=reports_dir)
    run = RunRecord(run_dir, target, config)
    run.config.setdefault("target", target)
    run.config.setdefault("started_at", run.started_at)
    return run


def finish(run: RunRecord, analysis_md: str = None) -> str:
    """落盘 config.json / result.json / log.txt（失败时另写 analysis.md）。"""
    os.makedirs(run.run_dir, exist_ok=True)
    atomic_write_json(os.path.join(run.run_dir, "config.json"),
                      {**run.config, "finished_at": utc_now_iso()})
    payload = {
        "schema_version": "1",
        "target": run.target,
        "started_at": run.started_at,
        "generated_at": utc_now_iso(),
        "results": [r.to_dict() if isinstance(r, TestResult) else to_jsonable(r)
                    for r in run.results],
    }
    atomic_write_json(os.path.join(run.run_dir, "result.json"), payload)
    atomic_write_text(os.path.join(run.run_dir, "log.txt"),
                      "\n".join(run.log_lines) + ("\n" if run.log_lines else ""))
    failed = [r for r in run.results
              if isinstance(r, TestResult) and r.verdict in ("FAIL", "UNVERIFIED")]
    if analysis_md is not None or failed:
        body = analysis_md or "".join(
            f"- {r.sample}: {r.verdict}（{r.actual}）\n" for r in failed)
        atomic_write_text(os.path.join(run.run_dir, "analysis.md"),
                          "# 失败分析\n\n" + body)
    return run.run_dir
