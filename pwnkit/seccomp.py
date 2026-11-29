"""pwnkit.seccomp — 唯一的 seccomp 判定实现（修 P1-17 漂移）。

此前 autoexp.py 的 seccomp_check() 与 pwnflow.py 的 seccomp_blocked()
各写了一份，且默认动作的取法已经漂移：
- autoexp：取 dump 的最后一行非空行，含 return + ALLOW 才算默认放行，
  注释还明确写了不要取"最后一个含 return 的行"；
- pwnflow：取最后一个含 return 的行——正是 autoexp 否定的做法。
同一份 dump，两处可能给出相反结论。现在只留这一份实现，两处都调它。

判定规则（以 autoexp 的实现为准）：
- default_action：dump 最后一行非空行的 return 动作；
  只有它是 ALLOW 时 default_allow 才为真。
- allow_execve：旧行扫描规则（某行同时含 ALLOW 与 execve/0x3b）
  加上下面这层局部推断。

局部推断（本模块新增、ARCHITECTURE.md §2.4 要求的
"禁用的 syscall 集合与是否影响目标 syscall"）：
seccomp-tools dump 的行是按程序顺序排的 BPF 直线代码，所以下面两条
是直接结论，不是启发式猜测：
- `if (A != X) goto N` 紧跟 `return KILL/ERRNO/TRAP` 时，X 被显式禁掉
  （条件为假当且仅当 A==X，下一行就是 X 的归宿）；
- `if (A != X) goto N` 紧跟 `return ALLOW` 时，X 被显式放行；
- `if (A == X) goto N` 且第 N 行是 `return ALLOW` 时，X 被显式放行；
- `if (A == X) goto N` 且第 N 行是 `return KILL/ERRNO/TRAP` 时，X 被显式禁掉。
execve_blocked = X 被显式禁掉，或旧公式 (not allow_execve) and (not default_allow)。
这只在旧公式答错时才改变结论：典型是"默认 ALLOW + 显式禁 execve"
的 deny-list 过滤器（如 twctf-2016-diary），旧公式会误判 execve 放行，
新规则判被禁——这正是 ORW 候选该进场的情况。

已知局限（不在本期修，见 REPORT）：本判定是"最后一行 + 局部推断"，
不是完整 BPF 可达性分析。默认 ALLOW 的 deny-list 过滤器里，
没有被局部推断覆盖的 syscall 仍按默认放行处理；要彻底修，
需要阶段 4 的 BPF 求值器。测试样本 twctf-2016-diary 即为此留了记录。
"""
from __future__ import annotations

import re
import subprocess

from pwnkit.models import SeccompVerdict

TARGET_SYSCALLS = ("execve", "open", "read", "write")

# dump 的 K 字段里 syscall 号的写法（8 位 hex）；名字优先，数字只在
# 能确定架构时才认（同一数字在 amd64/i386 下可能是不同调用）。
_SYSCALL_NUMBERS_AMD64 = {
    "0x0000003b": "execve", "0x00000002": "open",
    "0x00000000": "read", "0x00000001": "write",
}
_SYSCALL_NUMBERS_I386 = {
    "0x0000000b": "execve", "0x00000005": "open",
    "0x00000003": "read", "0x00000004": "write",
}
_ALLOW = "ALLOW"
_DENY_ACTIONS = ("KILL", "KILL_PROCESS", "KILL_THREAD", "ERRNO", "TRAP")

_RE_RETURN = re.compile(r"return\s+([A-Z_]+)")
_RE_LINENO = re.compile(r"^\s*(\d+):")
_RE_COND = re.compile(r"if \(A (==|!=) (\S+)\) goto (\d+)")


def _return_action(line: str):
    """取 `return XXX` 里的动作名；没有 return 时返回 None。"""
    m = _RE_RETURN.search(line)
    return m.group(1) if m else None


def _normalize_token(token: str, arch: str):
    """把 `if (A ...)` 里的名字/数字归一化成目标 syscall 名；不认识返回 None。"""
    if token in TARGET_SYSCALLS:
        return token
    if arch == "amd64":
        return _SYSCALL_NUMBERS_AMD64.get(token.lower())
    if arch == "i386":
        return _SYSCALL_NUMBERS_I386.get(token.lower())
    return None


def _detect_arch(text: str) -> str:
    """从 dump 里的 arch 检查行判断架构；判断不出返回 ''。"""
    if "ARCH_X86_64" in text or "0xc000003e" in text:
        return "amd64"
    if "ARCH_I386" in text or "0x40000003" in text:
        return "i386"
    return ""


def verdict(dump_text: str, raw_dump_ref=None) -> SeccompVerdict:
    """对一份 seccomp-tools dump 文本做判定（纯函数，不跑子进程）。"""
    text = dump_text or ""
    lines = [l for l in text.splitlines() if l.strip()]
    if "sys_number" not in text and "seccomp" not in text.lower():
        return SeccompVerdict(
            execve_blocked=None, reason="输出不含 seccomp dump 特征（无 sys_number 标记）",
            raw_dump_ref=raw_dump_ref, raw_lines=len(lines))
    # 行号 → 行文本（供 `goto N` 跳转目标查找）
    by_no = {}
    for l in lines:
        m = _RE_LINENO.match(l)
        if m:
            by_no[int(m.group(1))] = l
    return_lines = [l for l in lines if _return_action(l)]
    if not return_lines:
        return SeccompVerdict(
            execve_blocked=None, reason="dump 中没有任何 return 行，无法判定",
            raw_dump_ref=raw_dump_ref, raw_lines=len(lines))

    # 默认动作：最后一行非空行（autoexp 旧规则，一字不改）
    last_line = lines[-1]
    default_action = _return_action(last_line)
    default_allow = default_action == _ALLOW

    arch = _detect_arch(text)

    # 旧行扫描规则：某行同时含 ALLOW 与 execve/0x3b
    allow_execve = any(
        "ALLOW" in l and ("execve" in l or "0x0000003b" in l)
        for l in lines)

    # 局部推断：显式禁掉 / 显式放行
    explicitly_blocked = set()
    explicitly_allowed = set()
    for l in lines:
        m = _RE_COND.search(l)
        if not m:
            continue
        op, token, target_no = m.group(1), m.group(2), int(m.group(3))
        name = _normalize_token(token, arch)
        if name is None:
            continue
        lm = _RE_LINENO.match(l)
        next_line = by_no.get(int(lm.group(1)) + 1) if lm else None
        next_action = _return_action(next_line) if next_line else None
        target_line = by_no.get(target_no)
        target_action = _return_action(target_line) if target_line else None
        if op == "!=":
            # 条件为假 <=> A==X，下一行就是 X 的归宿
            if next_action in _DENY_ACTIONS:
                explicitly_blocked.add(name)
            elif next_action == _ALLOW:
                explicitly_allowed.add(name)
            # 跳转目标行是非 X 的归宿，对 X 无结论
        else:  # op == "=="
            # 跳转目标行就是 X 的归宿；下一行是非 X 的归宿
            if target_action in _DENY_ACTIONS:
                explicitly_blocked.add(name)
            elif target_action == _ALLOW:
                explicitly_allowed.add(name)
    if "execve" in explicitly_allowed:
        allow_execve = True

    # 目标 syscall 逐个判定：显式结论优先，否则看默认动作
    affects = {}
    for t in TARGET_SYSCALLS:
        if t in explicitly_blocked:
            affects[t] = True
        elif t in explicitly_allowed:
            affects[t] = False
        else:
            affects[t] = not default_allow
    blocked_syscalls = tuple(t for t in TARGET_SYSCALLS if affects[t])

    # 标题结论：显式禁掉优先，否则沿用旧公式
    legacy_blocked = (not allow_execve) and (not default_allow)
    execve_blocked = True if "execve" in explicitly_blocked else legacy_blocked

    return SeccompVerdict(
        execve_blocked=execve_blocked,
        default_action=default_action,
        default_allow=default_allow,
        allow_execve=allow_execve,
        blocked_syscalls=blocked_syscalls,
        explicitly_blocked=tuple(sorted(explicitly_blocked)),
        explicitly_allowed=tuple(sorted(explicitly_allowed)),
        affects_target=affects,
        raw_dump_ref=raw_dump_ref,
        raw_lines=len(lines),
    )


def check_binary(binary: str, timeout: int = 15) -> SeccompVerdict:
    """对一个二进制跑 `seccomp-tools dump` 并判定。

    工具缺失 / 超时 / 输出无法解析时返回 execve_blocked=None 的 verdict，
    调用方按 None 处理（未知），不要当成"放行"或"被禁"。
    """
    try:
        r = subprocess.run(["seccomp-tools", "dump", binary],
                           capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        return SeccompVerdict(execve_blocked=None, reason="未安装 seccomp-tools",
                              raw_dump_ref=binary)
    except Exception as e:  # 超时等
        return SeccompVerdict(execve_blocked=None, reason=f"seccomp-tools 没跑起来：{e}",
                              raw_dump_ref=binary)
    return verdict(r.stdout + r.stderr, raw_dump_ref=binary)
