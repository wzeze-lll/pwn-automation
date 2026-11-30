#!/usr/bin/env python3
"""pwnkit.elfio 回归测试（标准库 unittest，可直接跑）。

用法：
  python3 pwnkit/tests/test_elfio.py [ELF 目录，默认仓库 tests/binaries]
  PWNKIT_TEST_ELF_DIR=/tmp/stage1-elfs python3 -m unittest discover -s pwnkit/tests -p "test_elfio.py" -v

oracle 是系统 readelf：对每个 ELF，把 elfio.profile() 的每个字段与
readelf -h/-l/-d/-n/-s/-r 的解析结果逐项比对（审计 §4.4 的 readelf 表）。
本机没有 pwntools/capstone：elfio 的解析走 /tmp 的 pyelftools 副本
（PYTHONPATH 指向解压后的 pyelftools-0.33，仅测试用，不安装）；
disassembler() 用注入的假 capstone 模块验证构造参数。
未装 pyelftools 时 elfio 相关测试自动跳过（只测 seccomp / models / report 部分）。
"""
import hashlib
import os
import re
import subprocess
import sys
import types
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, REPO)

from pwnkit import elfio  # noqa: E402

try:
    import elftools  # noqa: F401
    _HAS_ELFTOOLS = True
except ImportError:
    _HAS_ELFTOOLS = False

_SKIP_NO_ELFTOOLS = "pyelftools 未安装，跳过 elfio 测试（在 VM 里装 pwntools 后再跑）"

ELF_DIR = os.environ.get("PWNKIT_TEST_ELF_DIR")
if not ELF_DIR and len(sys.argv) > 1 and os.path.isdir(sys.argv[1]):
    ELF_DIR = sys.argv[1]
ELF_DIR = ELF_DIR or os.path.join(REPO, "tests", "binaries")
ELF_NAMES = ["bof", "libc_test", "fmt_test", "pie_read", "pie_addr", "pie_read2",
             "pie_test", "orw_test", "axb_fmt64", "axb_fmt32_noalarm"]


def _readelf(path, *args):
    r = subprocess.run(["readelf", *args, path], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"readelf {' '.join(args)} {path} 失败：{r.stderr[:200]}")
    return r.stdout


def _oracle(path):
    """用 readelf 解析出期望的 BinaryProfile 字段。"""
    o = {}
    h = _readelf(path, "-h")
    o["bits"] = 64 if "Class:                             ELF64" in h else 32
    o["endian"] = "little" if "little endian" in h else "big"
    o["is_pie"] = "Type:                              DYN " in h
    o["entrypoint"] = int(re.search(r"Entry point address:\s+(0x[0-9a-f]+)", h).group(1), 16)
    o["arch"] = "amd64" if o["bits"] == 64 else "i386"

    prog = _readelf(path, "-W", "-l")
    m = re.search(r"GNU_STACK\s+\S+ \S+ \S+ \S+ \S+ (\S+)", prog)
    o["nx"] = "X" not in (m.group(1) if m else "")
    o["has_relro"] = "GNU_RELRO" in prog
    interp = re.search(r"Requesting program interpreter: ([^\]]+)\]", prog)
    o["interpreter"] = interp.group(1) if interp else None

    dyn = _readelf(path, "-W", "-d")
    o["needed"] = sorted(re.findall(r"\(NEEDED\)\s+Shared library: \[([^\]]+)\]", dyn))
    o["bind_now"] = "BIND_NOW" in dyn or "NOW PIE" in dyn
    o["relro"] = "Full" if (o["has_relro"] and o["bind_now"]) else (
        "Partial" if o["has_relro"] else None)

    n = _readelf(path, "-W", "-n")
    m = re.search(r"Build ID: ([0-9a-f]{40})", n)
    o["buildid"] = m.group(1) if m else None

    syms = _readelf(path, "-W", "-s")
    funcs = set()
    o["canary"] = False
    for line in syms.splitlines():
        parts = line.split()
        if len(parts) >= 8 and parts[3] == "FUNC":
            name = parts[7].split("@")[0]
            if name:
                funcs.add(name)
        if "__stack_chk_fail" in line:
            o["canary"] = True
    o["functions"] = sorted(funcs)

    rel = _readelf(path, "-W", "-r")
    plt, got = set(), set()
    section = None
    for line in rel.splitlines():
        m = re.match(r"Relocation section '([^']+)'", line)
        if m:
            section = m.group(1)
            continue
        parts = line.split()
        if section and len(parts) >= 5 and parts[2].startswith("R_"):
            name = parts[4].split("@")[0]
            if not name or name.startswith("0x"):
                continue
            if section in (".rel.plt", ".rela.plt"):
                plt.add(name)
                got.add(name)
            elif section in (".rel.dyn", ".rela.dyn"):
                got.add(name)
    o["plt"] = sorted(plt)
    o["got"] = sorted(got)

    with open(path, "rb") as f:
        o["sha256"] = hashlib.sha256(f.read()).hexdigest()
    return o


@unittest.skipIf(not _HAS_ELFTOOLS, _SKIP_NO_ELFTOOLS)
class TestProfileMatchesReadelf(unittest.TestCase):
    def test_all_elfs(self):
        missing = [n for n in ELF_NAMES if not os.path.isfile(os.path.join(ELF_DIR, n))]
        self.assertFalse(missing, f"测试 ELF 缺失：{missing}（目录 {ELF_DIR}）")
        for name in ELF_NAMES:
            with self.subTest(elf=name):
                path = os.path.join(ELF_DIR, name)
                p = elfio.profile(path)
                o = _oracle(path)
                self.assertEqual(p.binary, "./" + name)
                self.assertEqual(p.sha256, o["sha256"])
                self.assertEqual(p.arch, o["arch"])
                self.assertEqual(p.bits, o["bits"])
                self.assertEqual(p.endian, o["endian"])
                self.assertEqual(p.entrypoint, o["entrypoint"])
                self.assertEqual(p.is_pie, o["is_pie"])
                self.assertEqual(p.security["pie"], o["is_pie"])
                self.assertEqual(p.security["canary"], o["canary"])
                self.assertEqual(p.security["nx"], o["nx"])
                self.assertEqual(p.security["relro"], o["relro"])
                self.assertEqual(p.functions, o["functions"])
                self.assertEqual(p.plt, o["plt"])
                self.assertEqual(p.got, o["got"])
                self.assertEqual(p.buildid, o["buildid"])
                self.assertEqual(p.interpreter, o["interpreter"])
                self.assertEqual(p.needed, o["needed"])
                expected_dangerous = [x for x in elfio.DANGEROUS_FUNCTIONS if x in o["plt"]]
                self.assertEqual(p.dangerous_functions, expected_dangerous)


@unittest.skipIf(not _HAS_ELFTOOLS, _SKIP_NO_ELFTOOLS)
class TestArchTriplet(unittest.TestCase):
    def test_triplet(self):
        self.assertEqual(elfio.arch_triplet(os.path.join(ELF_DIR, "bof")),
                         ("amd64", 64, "little"))
        self.assertEqual(elfio.arch_triplet(os.path.join(ELF_DIR, "axb_fmt32_noalarm")),
                         ("i386", 32, "little"))
        self.assertEqual(elfio.arch_triplet(os.path.join(ELF_DIR, "pie_read")),
                         ("amd64", 64, "little"))


class TestDisassembler(unittest.TestCase):
    @unittest.skipIf(not _HAS_ELFTOOLS, _SKIP_NO_ELFTOOLS)
    def test_builds_fresh_cs_per_elf(self):
        """用假 capstone 验证：每次按 ELF 头现建 Cs，不复用全局默认。"""
        calls = []

        class FakeCs:
            def __init__(self, arch, mode):
                self.arch = arch
                self.mode = mode
                calls.append((arch, mode))

        fake = types.ModuleType("capstone")
        fake.Cs = FakeCs
        fake.CS_ARCH_X86 = 3
        fake.CS_MODE_32 = 4
        fake.CS_MODE_64 = 8
        fake.CS_MODE_LITTLE_ENDIAN = 0
        sys.modules["capstone"] = fake
        try:
            d64 = elfio.disassembler(os.path.join(ELF_DIR, "bof"))
            d32 = elfio.disassembler(os.path.join(ELF_DIR, "axb_fmt32_noalarm"))
            # 两次调用建了两个不同的对象，参数按 ELF 头走
            self.assertIsNot(d64, d32)
            self.assertEqual(calls[0], (3, 8))   # amd64: CS_MODE_64
            self.assertEqual(calls[1], (3, 4))   # i386: CS_MODE_32
        finally:
            del sys.modules["capstone"]

    def test_missing_capstone_gives_clear_error(self):
        if "capstone" in sys.modules:
            self.skipTest("本机已有 capstone，跳过缺失分支")
        try:
            import capstone  # noqa: F401
            self.skipTest("本机已有 capstone，跳过缺失分支")
        except ImportError:
            pass
        with self.assertRaises(ImportError):
            elfio.disassembler(os.path.join(ELF_DIR, "bof"))


if __name__ == "__main__":
    # unittest 会把 argv[1] 当成测试名；先去掉 ELF 目录参数
    if len(sys.argv) > 1 and os.path.isdir(sys.argv[1]):
        sys.argv.pop(1)
    unittest.main()
