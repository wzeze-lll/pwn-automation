"""pwnkit.elfio — 解析层唯一事实来源：pyelftools 薄封装（只读，不写回）。

输入：ELF 文件路径；输出：BinaryProfile（ARCHITECTURE.md §3.1）。
pyelftools 已是 pwntools 的依赖（pwntools 的 ELF 类本身就是它的子类：
`class ELF(ELFFile)`），所以解析层收敛到它上面不需要新增任何依赖。
只读：本模块永远不改写 ELF；需要写回的操作（patchelf）不在此地。

联动规则（SROP 类 bug 的制度性修复，R1 结论）：
- 解析层只用 pyelftools；pwntools ELF 只在需要 ROP/利用的路径上使用。
- 任何需要按目标架构汇编 / 反汇编的代码，必须先按 ELF 头建好架构对象，
  再调用——对应 pwntools 的写法是 `context.binary = ELF(<path>)` 一次、
  在所有 asm/disasm 调用之前；禁止在全局默认 context（i386）下直接 asm。
  autoexp.py:3915 的 SROP 调用点就是这么坏的：`asm("pop rax; syscall; ret")`
  在 i386 默认 context 下拼字节，在 amd64 目标上永远搜不到，已改为
  `ROP.find_gadget(['pop rax', 'syscall', 'ret'])` 语义搜索。
- disassembler(path) 每次按 ELF 头现建一个 Capstone 对象，永不复用全局默认。

用法：
  python3 -m pwnkit.elfio <binary>            # 打印 BinaryProfile JSON
  from pwnkit.elfio import profile, arch_triplet, disassembler
"""
from __future__ import annotations

import hashlib
import json
import os
import sys

from pwnkit.models import BinaryProfile, new_verification

# PLT 里命中即算"危险函数"（autoexp recon 的口径 + system；见 §3.1）
DANGEROUS_FUNCTIONS = (
    "gets", "read", "scanf", "__isoc99_scanf", "printf", "strcpy", "system",
)
MAX_SYMBOLS = 512  # functions / plt / got 的上限（修 P2-13：无上限问题）

# e_machine → pwntools 口径 arch
_MACHINE_TO_ARCH = {
    "EM_X86_64": "amd64",
    "EM_386": "i386",
    "EM_AARCH64": "aarch64",
    "EM_ARM": "arm",
    "EM_RISCV": "riscv64",
}


def _load(path):
    """打开 ELF，返回 (ELFFile, file-object)；调用方负责关文件。"""
    from elftools.elf.elffile import ELFFile
    f = open(path, "rb")
    try:
        return ELFFile(f), f
    except Exception:
        f.close()
        raise


def arch_triplet(path: str):
    """返回 (arch, bits, endian)，arch 取 pwntools 的 ELF.arch 口径。"""
    elf, f = _load(path)
    try:
        machine = elf["e_machine"]
        arch = _MACHINE_TO_ARCH.get(machine, machine.replace("EM_", "").lower())
        bits = 64 if elf.elfclass == 64 else 32
        endian = "little" if elf.little_endian else "big"
        return arch, bits, endian
    finally:
        f.close()


def disassembler(path: str):
    """按 ELF 头现建一个 Capstone 反汇编器（每次新建，不复用全局默认）。

    capstone 未装时抛 ImportError 并说明安装方式（它是 pwntools 的依赖，
    VM 里已有；本机无 pwntools 的环境下本函数不可用，属 UNVERIFIED）。
    """
    try:
        from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64, CS_MODE_LITTLE_ENDIAN
    except ImportError as e:
        raise ImportError(
            "capstone 未安装：它是 pwntools 的依赖，VM 里已有；"
            "本机可用 pip install capstone") from e
    arch, bits, endian = arch_triplet(path)
    if arch == "amd64":
        return Cs(CS_ARCH_X86, CS_MODE_64 | CS_MODE_LITTLE_ENDIAN)
    if arch == "i386":
        return Cs(CS_ARCH_X86, CS_MODE_32 | CS_MODE_LITTLE_ENDIAN)
    raise ValueError(f"disassembler 暂不支持 {arch}（{path}），只支持 amd64/i386")


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def profile(path: str) -> BinaryProfile:
    """解析一个 ELF，返回 BinaryProfile（§3.1 的全部字段）。"""
    from elftools.elf.constants import P_FLAGS

    elf, f = _load(path)
    try:
        machine = elf["e_machine"]
        arch = _MACHINE_TO_ARCH.get(machine, machine.replace("EM_", "").lower())
        bits = 64 if elf.elfclass == 64 else 32
        endian = "little" if elf.little_endian else "big"
        entrypoint = elf["e_entry"]
        is_pie = elf["e_type"] == "ET_DYN"

        interpreter = None
        needed = []
        has_relro = False
        nx = False  # PT_GNU_STACK 无 PF_X 即 NX 开
        for seg in elf.iter_segments():
            p_type = seg["p_type"]
            if p_type == "PT_INTERP":
                interpreter = seg.data().rstrip(b"\x00").decode(errors="replace")
            elif p_type == "PT_GNU_STACK":
                nx = not bool(seg["p_flags"] & P_FLAGS.PF_X)
            elif p_type == "PT_GNU_RELRO":
                has_relro = True
        bind_now = False
        dynsec = elf.get_section_by_name(".dynamic")
        if dynsec is not None:
            for tag in dynsec.iter_tags():
                if tag.entry.d_tag == "DT_NEEDED":
                    needed.append(tag.needed)
                elif tag.entry.d_tag == "DT_FLAGS":
                    if tag.entry.d_val & 0x8:  # DF_BIND_NOW
                        bind_now = True
                elif tag.entry.d_tag == "DT_FLAGS_1":
                    if tag.entry.d_val & 0x1:  # DF_1_NOW
                        bind_now = True
        relro = "Full" if (has_relro and bind_now) else ("Partial" if has_relro else None)

        functions = set()
        canary = False
        for sec in elf.iter_sections():
            if sec["sh_type"] not in ("SHT_SYMTAB", "SHT_DYNSYM"):
                continue
            for sym in sec.iter_symbols():
                # pyelftools 会把动态符号的版本缀在名字后（如 gets@GLIBC_2.2.5）；
                # 画像里只留裸名（与 readelf -s 去版本后的口径一致）
                name = sym.name.split("@")[0]
                if not name:
                    continue
                if name == "__stack_chk_fail":
                    canary = True
                if sym["st_info"]["type"] == "STT_FUNC":
                    functions.add(name)

        plt_names = set()
        got_names = set()
        for sec in elf.iter_sections():
            if sec["sh_type"] not in ("SHT_REL", "SHT_RELA"):
                continue
            symtab = elf.get_section(sec["sh_link"])
            for rel in sec.iter_relocations():
                sym = symtab.get_symbol(rel["r_info_sym"])
                name = (sym.name if sym is not None else "").split("@")[0]
                if not name:
                    continue
                if sec.name in (".rel.plt", ".rela.plt"):
                    plt_names.add(name)
                    got_names.add(name)
                elif sec.name in (".rel.dyn", ".rela.dyn"):
                    got_names.add(name)

        buildid = None
        note_sec = elf.get_section_by_name(".note.gnu.build-id")
        if note_sec is not None:
            for note in note_sec.iter_notes():
                if note["n_type"] == "NT_GNU_BUILD_ID":
                    desc = note["n_desc"]
                    # pyelftools 0.33 起 n_desc 可能是已解码的 hex 字符串
                    buildid = desc.hex() if isinstance(desc, (bytes, bytearray)) else str(desc)
                    break

        plt = sorted(plt_names)[:MAX_SYMBOLS]
        got = sorted(got_names)[:MAX_SYMBOLS]
        dangerous = [x for x in DANGEROUS_FUNCTIONS if x in plt_names]
        return BinaryProfile(
            binary="./" + os.path.basename(path),
            sha256=_sha256(path),
            arch=arch,
            bits=bits,
            endian=endian,
            entrypoint=entrypoint,
            is_pie=is_pie,
            security={"pie": is_pie, "canary": canary, "nx": nx, "relro": relro},
            functions=sorted(functions)[:MAX_SYMBOLS],
            plt=plt,
            got=got,
            dangerous_functions=dangerous,
            buildid=buildid,
            interpreter=interpreter,
            needed=sorted(needed),
            verification=new_verification(verified_by="elfio"),
        )
    finally:
        f.close()


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description="解析 ELF，输出 BinaryProfile JSON")
    ap.add_argument("binary")
    a = ap.parse_args(argv)
    if not os.path.isfile(a.binary):
        print(f"没有这个文件：{a.binary}", file=sys.stderr)
        return 2
    print(json.dumps(profile(a.binary).to_dict(), indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
