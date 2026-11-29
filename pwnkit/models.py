"""pwnkit.models — 六个统一数据模型（dataclass + JSON Schema）。

字段定义见 ARCHITECTURE.md §3：
- §3.1 BinaryProfile（二进制画像）
- §3.2 EnvironmentProfile（环境画像）
- §3.3 AnalysisResult（分析结果，含 SeccompVerdict）
- §3.4 Evidence（证据；每条结论必须附一条，没有 Evidence 的只能写 UNVERIFIED）
- §3.5 TemplateMetadata（模板元数据）
- §3.6 TestResult（测试记录；9 项必填，缺一即为无效记录）

本模块只依赖标准库；不导入 pwntools / pyelftools / capstone，
所以 regress.py 这类纯标准库入口也能直接用它。
"""
from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from typing import Any, Literal, Optional

SCHEMA_VERSION = "1"

VerificationStatus = Literal[
    "unverified",    # 从未验证（默认）
    "local-pass",    # 本地（VM）运行通过
    "local-fail",    # 本地运行失败
    "remote-pass",   # 远程目标验证通过
    "remote-fail",   # 远程目标验证失败
    "skipped",       # 明确跳过（须写原因）
    "stale",         # 曾经通过，但代码/样本已改动，结论过期
]

Verdict = Literal["PASS", "FAIL", "SKIP", "UNVERIFIED"]


def new_verification(status: str = "unverified", verified_at: Optional[str] = None,
                     verified_by: Optional[str] = None,
                     verified_env: Optional[str] = None) -> dict:
    """建一个 verification 对象；默认 unverified（没有证据就不认）。"""
    return {"status": status, "verified_at": verified_at,
            "verified_by": verified_by, "verified_env": verified_env}


def to_jsonable(obj: Any) -> Any:
    """把 dataclass / tuple / set 转成 JSON 能直接写的东西。"""
    if dataclasses.is_dataclass(obj):
        return {k: to_jsonable(v) for k, v in dataclasses.asdict(obj).items()}
    if isinstance(obj, dict):
        return {k: to_jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set)):
        return [to_jsonable(v) for v in obj]
    return obj


# ---------------------------------------------------------------- §3.3 seccomp
@dataclass(frozen=True)
class SeccompVerdict:
    """seccomp 判定结果（ARCHITECTURE.md §3.3）。

    execve_blocked 是标题结论：True=execve 被禁，False=放行，
    None=无法判定（工具缺失 / 输出无法解析，原因见 reason）。
    判定规则（pwnkit.seccomp.verdict）：
    - default_action 取 dump 最后一行非空行的 return 动作（autoexp 旧规则）；
    - 再加一层可靠的局部推断：dump 里 `if (A != X) goto N` 紧跟 `return KILL/ERRNO`
      时，X 就是被显式禁掉的；`if (A == X) goto N` 且第 N 行是 `return ALLOW`
      时，X 就是被显式放行的。这两条是 BPF 直线语义的直接结论，
      只影响 blocked_syscalls / affects_target 与 execve_blocked，
      不改变 default_action 本身。
    """
    execve_blocked: Optional[bool]
    default_action: Optional[str] = None      # ALLOW / ERRNO / KILL / ... / None
    default_allow: bool = False               # default_action == "ALLOW"
    allow_execve: bool = False                # 旧行扫描规则 + 显式放行推断
    blocked_syscalls: tuple = ()              # 目标 syscall 里被禁的（名字）
    explicitly_blocked: tuple = ()            # 局部推断出的显式禁掉集合
    explicitly_allowed: tuple = ()            # 局部推断出的显式放行集合
    affects_target: dict = field(default_factory=dict)  # {execve/open/read/write: 是否被禁}
    reason: str = ""                          # 无法判定时写原因
    raw_dump_ref: Optional[str] = None        # dump 来源：二进制路径或 None
    raw_lines: int = 0                        # dump 有效行数

    @property
    def blocked(self) -> Optional[bool]:
        """旧调用点的名字（autoexp seccomp_check / pwnflow seccomp_blocked）。"""
        return self.execve_blocked

    def to_dict(self) -> dict:
        return to_jsonable(self)


# ---------------------------------------------------------------- §3.1
@dataclass
class BinaryProfile:
    """二进制画像（ARCHITECTURE.md §3.1；JSON Schema 名 pwnworkbench.elf.v1）。"""
    schema_version: str = SCHEMA_VERSION
    binary: str = ""            # 文件名，./<name> 形式，不含目录
    sha256: str = ""
    arch: str = ""              # pwntools 的 ELF.arch 口径：amd64 / i386 / ...
    bits: int = 0
    endian: str = "little"
    entrypoint: int = 0         # e_entry
    is_pie: bool = False        # e_type == ET_DYN
    security: dict = field(default_factory=lambda: {
        "pie": False, "canary": False, "nx": False, "relro": None})
    functions: list = field(default_factory=list)   # 符号表函数名排序，上限 512
    plt: list = field(default_factory=list)         # 名字数组，不是名→地址对象
    got: list = field(default_factory=list)
    dangerous_functions: list = field(default_factory=list)
    buildid: Optional[str] = None                   # 完整 40 位 hex；取不到为 None
    interpreter: Optional[str] = None              # PT_INTERP 路径
    needed: list = field(default_factory=list)      # DT_NEEDED 列表
    verification: dict = field(default_factory=new_verification)

    def to_dict(self) -> dict:
        return to_jsonable(self)


# ---------------------------------------------------------------- §3.2
@dataclass
class EnvironmentProfile:
    """环境画像（ARCHITECTURE.md §3.2）；每次运行记录都附一份。"""
    schema_version: str = SCHEMA_VERSION
    host: dict = field(default_factory=dict)        # {os, os_version, arch, python, python_version}
    tools: dict = field(default_factory=dict)       # {pwntools, gdb, patchelf, one_gadget, seccomp-tools, capstone}
    libc_db: dict = field(default_factory=dict)     # {offsets_entries, pairs_entries, offsets_schema_version, db_path}
    private_library: dict = field(default_factory=dict)  # {present: bool, roots: []}；禁止硬编码
    network: dict = field(default_factory=lambda: {
        "libc_rip_reachable": False, "allow_download": False})
    verification: dict = field(default_factory=new_verification)

    def to_dict(self) -> dict:
        return to_jsonable(self)


# ---------------------------------------------------------------- §3.4
@dataclass
class Evidence:
    """证据（ARCHITECTURE.md §3.4）；每条结论必须附一条。"""
    content: str = ""           # 结论本身（一句话）
    source: str = ""            # 来源：文件路径 + 行号，或命令，或 URL
    method: str = ""            # readelf / objdump / run / libc.rip / code-read / grep 等
    environment: Any = "unknown"  # EnvironmentProfile 或字符串；不明写 "unknown"
    verification: dict = field(default_factory=new_verification)
    logs: dict = field(default_factory=lambda: {
        "command": None, "exit_code": None, "output_ref": None, "duration_s": None})

    def to_dict(self) -> dict:
        return to_jsonable(self)


# ---------------------------------------------------------------- §3.5
@dataclass
class TemplateMetadata:
    """模板元数据（ARCHITECTURE.md §3.5）；注册表由代码生成，不手写。"""
    mode: str = ""              # --mode choices 里的 23 个模式之一
    template: str = ""          # 对应的 *_TEMPLATE 常量名
    arch: list = field(default_factory=list)   # ["amd64"] / ["i386"] / ["amd64","i386"]
    requires: dict = field(default_factory=dict)  # {win_symbol?, libc?, gadget?, seccomp?, one_gadget?}
    in_auto: bool = False       # 是否在 --mode auto 分发里（false 须写原因）
    in_pwnflow: bool = False    # 是否在 pwnflow 18 候选里
    check_marker: str = "[CHECK-OK]"
    verdict_rule: str = ""      # 如 uid=\d+、flag{…}、__PWNED__；裸 uid= 子串在此标记待修（P2-1）
    applicable_glibc: Optional[dict] = None    # {min, max}；堆技巧必填，栈题可空
    patch_links: list = field(default_factory=list)
    ctf_examples: list = field(default_factory=list)
    verification: dict = field(default_factory=new_verification)

    def to_dict(self) -> dict:
        return to_jsonable(self)


# ---------------------------------------------------------------- §3.6
@dataclass
class TestResult:
    """测试记录（ARCHITECTURE.md §3.6）；9 项必填，缺一即为无效记录。

    9 项：sample / sample_sha256 / environment / command / expected /
    actual / exit_code / duration_s / verdict。SKIP 必须写 skip_reason。
    """
    sample: str = ""                        # 样本名，如 tests/binaries/libc_test
    sample_sha256: Optional[str] = None     # 样本文件 SHA-256；远程题写 "remote:<host>:<port>"
    environment: Any = None                 # EnvironmentProfile
    command: str = ""                       # 完整可复现命令（含全部参数）
    expected: str = ""                      # 预期：标记、退出码或输出
    actual: str = ""                        # 实际：观测到的标记、退出码或输出摘要
    exit_code: Optional[int] = None         # 实际退出码；未运行为 None
    duration_s: Optional[float] = None      # 耗时（秒）；未运行为 None
    verdict: str = "UNVERIFIED"             # PASS / FAIL / SKIP / UNVERIFIED
    skip_reason: str = ""                   # SKIP 时必填
    tries: dict = field(default_factory=dict)  # {attempted, budget}；默认空
    evidence: list = field(default_factory=list)  # 至少一条（日志文件引用）

    def to_dict(self) -> dict:
        return to_jsonable(self)


# ---------------------------------------------------------------- §3.3
@dataclass
class AnalysisResult:
    """分析结果（ARCHITECTURE.md §3.3）；pwnflow 流水线 + autoexp recon 的结构化输出。"""
    schema_version: str = SCHEMA_VERSION
    target: Any = None                      # BinaryProfile（内嵌）
    environment: Any = None                 # EnvironmentProfile（内嵌）
    recon: dict = field(default_factory=dict)   # {protections, dangerous_functions, win_symbols, plt, got}
    seccomp: Optional[SeccompVerdict] = None
    gadgets: dict = field(default_factory=dict)  # {inventory: [...], skipped: [...]}
    candidates: list = field(default_factory=list)  # [{mode, rank, args, status, skip_reason?}]
    attempts: list = field(default_factory=list)    # TestResult[]
    evidence: list = field(default_factory=list)    # Evidence[]
    summary: dict = field(default_factory=dict)     # {verdict, best_mode, rerun_command}

    def to_dict(self) -> dict:
        return to_jsonable(self)


# ---------------------------------------------------------------- JSON Schema
# 最小可用版：类型 + 必填；供 report.py 校验与外部工具消费。
BINARY_PROFILE_SCHEMA = {
    "$schema": "http://json-schema.org/draft-07/schema#",
    "title": "pwnworkbench.elf.v1",
    "type": "object",
    "required": ["schema_version", "binary", "sha256", "arch", "bits", "endian",
                 "entrypoint", "is_pie", "security", "functions", "plt", "got",
                 "dangerous_functions", "verification"],
    "properties": {
        "schema_version": {"type": "string"},
        "binary": {"type": "string"},
        "sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
        "arch": {"type": "string"},
        "bits": {"type": "integer", "enum": [32, 64]},
        "endian": {"type": "string", "enum": ["little", "big"]},
        "entrypoint": {"type": "integer"},
        "is_pie": {"type": "boolean"},
        "security": {"type": "object",
                     "required": ["pie", "canary", "nx", "relro"]},
        "functions": {"type": "array", "items": {"type": "string"}, "maxItems": 512},
        "plt": {"type": "array", "items": {"type": "string"}, "maxItems": 512},
        "got": {"type": "array", "items": {"type": "string"}, "maxItems": 512},
        "dangerous_functions": {"type": "array", "items": {"type": "string"}},
        "buildid": {"type": ["string", "null"], "pattern": "^[0-9a-f]{40}$"},
        "interpreter": {"type": ["string", "null"]},
        "needed": {"type": "array", "items": {"type": "string"}},
        "verification": {"type": "object", "required": ["status"]},
    },
}

ENVIRONMENT_PROFILE_SCHEMA = {
    "$schema": "http://json-schema.org/draft-07/schema#",
    "title": "pwnkit.environment.v1",
    "type": "object",
    "required": ["schema_version", "host", "tools", "libc_db", "network"],
    "properties": {
        "schema_version": {"type": "string"},
        "host": {"type": "object"},
        "tools": {"type": "object"},
        "libc_db": {"type": "object"},
        "private_library": {"type": "object"},
        "network": {"type": "object"},
        "verification": {"type": "object", "required": ["status"]},
    },
}

EVIDENCE_SCHEMA = {
    "$schema": "http://json-schema.org/draft-07/schema#",
    "title": "pwnkit.evidence.v1",
    "type": "object",
    "required": ["content", "source", "method", "environment", "verification", "logs"],
    "properties": {
        "content": {"type": "string"},
        "source": {"type": "string"},
        "method": {"type": "string"},
        "environment": {},
        "verification": {"type": "object", "required": ["status"]},
        "logs": {"type": "object"},
    },
}

TEMPLATE_METADATA_SCHEMA = {
    "$schema": "http://json-schema.org/draft-07/schema#",
    "title": "pwnkit.template.v1",
    "type": "object",
    "required": ["mode", "template", "arch", "requires", "in_auto", "in_pwnflow",
                 "check_marker", "verdict_rule", "verification"],
    "properties": {
        "mode": {"type": "string"},
        "template": {"type": "string"},
        "arch": {"type": "array", "items": {"type": "string"}},
        "requires": {"type": "object"},
        "in_auto": {"type": "boolean"},
        "in_pwnflow": {"type": "boolean"},
        "check_marker": {"type": "string"},
        "verdict_rule": {"type": "string"},
        "applicable_glibc": {"type": ["object", "null"]},
        "patch_links": {"type": "array", "items": {"type": "string"}},
        "ctf_examples": {"type": "array", "items": {"type": "string"}},
        "verification": {"type": "object", "required": ["status"]},
    },
}

TEST_RESULT_SCHEMA = {
    "$schema": "http://json-schema.org/draft-07/schema#",
    "title": "pwnkit.testresult.v1",
    "type": "object",
    "required": ["sample", "sample_sha256", "environment", "command", "expected",
                 "actual", "exit_code", "duration_s", "verdict", "evidence"],
    "properties": {
        "sample": {"type": "string"},
        "sample_sha256": {"type": ["string", "null"]},
        "environment": {"type": "object"},
        "command": {"type": "string"},
        "expected": {"type": "string"},
        "actual": {"type": "string"},
        "exit_code": {"type": ["integer", "null"]},
        "duration_s": {"type": ["number", "null"]},
        "verdict": {"type": "string", "enum": ["PASS", "FAIL", "SKIP", "UNVERIFIED"]},
        "skip_reason": {"type": "string"},
        "tries": {"type": "object"},
        "evidence": {"type": "array"},
    },
}

ANALYSIS_RESULT_SCHEMA = {
    "$schema": "http://json-schema.org/draft-07/schema#",
    "title": "pwnkit.analysis.v1",
    "type": "object",
    "required": ["schema_version", "target", "environment", "recon", "candidates",
                 "attempts", "evidence", "summary"],
    "properties": {
        "schema_version": {"type": "string"},
        "target": {"type": "object"},
        "environment": {"type": "object"},
        "recon": {"type": "object"},
        "seccomp": {"type": ["object", "null"]},
        "gadgets": {"type": "object"},
        "candidates": {"type": "array"},
        "attempts": {"type": "array"},
        "evidence": {"type": "array"},
        "summary": {"type": "object"},
    },
}

SCHEMAS = {
    "BinaryProfile": BINARY_PROFILE_SCHEMA,
    "EnvironmentProfile": ENVIRONMENT_PROFILE_SCHEMA,
    "Evidence": EVIDENCE_SCHEMA,
    "TemplateMetadata": TEMPLATE_METADATA_SCHEMA,
    "TestResult": TEST_RESULT_SCHEMA,
    "AnalysisResult": ANALYSIS_RESULT_SCHEMA,
}
