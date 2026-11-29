#!/usr/bin/env python3
"""libc 版本偏移速查 / 泄漏指纹。

数据库：同目录 libc-offsets.json（libc.rip 抓取 + 本地文件）。
只依赖标准库，可用 /usr/bin/python3 直接跑。

用法：
  libc_ver.py list [--arch amd64|i386] [--json]
  libc_ver.py show 9.9 | 2.27 | 2.31-0ubuntu9.9
  libc_ver.py find --leak 0x7f9e58784420 [--sym puts] [--arch amd64]
  libc_ver.py diff --id libc6_2.31-0ubuntu9.9_amd64
  libc_ver.py pair --symbol read --low 0x850          # 查本地 libc/ld 配对库
  libc_ver.py pair --symbol read --leak 0x7b553c314850  # 按泄漏地址反查并算 base
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(HERE, "libc-offsets.json")
KEYS = ("puts", "system", "binsh", "read")


def load():
    with open(DB, encoding="utf-8") as f:
        return json.load(f)["entries"]


def val(entry, key):
    """取偏移；缺 key 时返回 None（调用方跳过该条目，不抛 KeyError，NIT-5）。"""
    v = entry.get(key)
    return int(v, 16) if v is not None else None


def fmt(entry, keys=("puts", "system", "binsh", "read")):
    parts = [f"{k}={entry[k]}" for k in keys if k in entry]
    return f"{entry['id']:44s} arch={entry.get('arch','?'):5s} " + " ".join(parts)


# 查找顺序：LIBC_PAIRDB 环境变量 → ~/tools 配对库 → 仓库自带
PAIRDB_DEFAULT = os.environ.get("LIBC_PAIRDB") or next(
    (p for p in (os.path.expanduser("~/tools/libc-pairs.json"),
                 os.path.join(HERE, "libc-pairs.json")) if os.path.exists(p)),
    os.path.join(HERE, "libc-pairs.json"))


def cmd_pair(args):
    sym = args.symbol
    path = args.db or PAIRDB_DEFAULT
    if not os.path.exists(path):
        print(f"没找到配对库 {path}；用 --db 指定", file=sys.stderr)
        return 1
    if args.leak:
        leak = int(args.leak, 0)
        low = leak & 0xFFF
    else:
        leak = None
        low = int(args.low, 0) & 0xFFF
    with open(path, encoding="utf-8") as f:
        entries = json.load(f).get("entries", [])
    hits = []
    excluded = []
    for e in entries:
        off = e.get("symbols", {}).get(sym)
        if off and (int(off, 16) & 0xFFF) == low:
            # P1-16：pair_ok=false 是隔离的坏数据，默认排除；
            # --include-quarantined 才放行（否则算出的 base 不能用）
            if e.get("pair_ok") is False and not args.include_quarantined:
                excluded.append(e)
            else:
                hits.append(e)
    print(f"symbol={sym} low12={low:#x} hits={len(hits)}  db={path}")
    if excluded:
        print(f"（另有 {len(excluded)} 条匹配但 pair_ok=false，已隔离；"
              f"用 --include-quarantined 查看）")
    for e in hits:
        off = int(e["symbols"][sym], 16)
        ld = (e.get("ld") or {}).get("path", "NO_LD")
        notes = ",".join(e.get("notes", [])) or "-"
        line = (f"{e.get('version')} {e['arch']} {e['bits']} off={e['symbols'][sym]} "
                f"pair_ok={e['pair_ok']} notes={notes}\n"
                f"  libc={e['path']}\n  ld={ld}")
        if leak is not None:
            line += f"\n  base={leak - off:#x}"
        print(line)
    return 0


def cmd_list(args):
    rows = [e for e in load() if not args.arch or e.get("arch") == args.arch]
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    for e in rows:
        print(fmt(e))
    return 0


def cmd_show(args):
    pat = args.pattern.lower()
    rows = [e for e in load() if pat in e["id"].lower()]
    if not rows:
        print(f"没有匹配 {args.pattern!r} 的条目", file=sys.stderr)
        return 1
    for e in rows:
        print(fmt(e))
        sp, sb, bs = val(e, "system"), val(e, "puts"), val(e, "binsh")
        if None in (sp, sb, bs):
            print("    （部分偏移缺失，差值略过）")
        else:
            print(f"    system-puts = {sp - sb:#x}"
                  f"   binsh-system = {bs - sp:#x}")
    return 0


def cmd_find(args):
    leak = int(args.leak, 0)
    sym = args.sym
    rows = [e for e in load() if not args.arch or e.get("arch") == args.arch]
    hits = []
    for e in rows:
        off = val(e, sym)
        if off is None:
            continue
        base = leak - off
        if base > 0x10000 and base & 0xFFF == 0:
            hits.append((e, base))
    if not hits:
        print(f"没有候选：leak={leak:#x} sym={sym} 在库里对不上（别盲试）", file=sys.stderr)
        return 1
    print(f"leak={leak:#x} sym={sym}  候选 {len(hits)} 个：")
    for e, base in hits:
        system, binsh = val(e, "system"), val(e, "binsh")
        extra = (f"  system={base + system:#x}  binsh={base + binsh:#x}"
                 if system is not None and binsh is not None else "  （部分偏移缺失）")
        print(f"  {e['id']:44s} base={base:#x}{extra}")
    if len(hits) > 1:
        print("  （多个候选，用第二个泄漏符号的差值再筛）")
    return 0


def cmd_diff(args):
    rows = [e for e in load() if args.id in e["id"]]
    if len(rows) != 1:
        print(f"匹配到 {len(rows)} 条，给更完整的 id", file=sys.stderr)
        return 1
    e = rows[0]
    print(fmt(e))
    for a, b in (("puts", "system"), ("system", "binsh"), ("puts", "read")):
        va, vb = val(e, a), val(e, b)
        if va is None or vb is None:
            print(f"  {b}-{a} = （缺 {a if va is None else b} 偏移）")
        else:
            print(f"  {b}-{a} = {vb - va:#x}")
    return 0


def main():
    ap = argparse.ArgumentParser(description="libc 版本偏移速查 / 泄漏指纹")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("list")
    p.add_argument("--arch", choices=("amd64", "i386"))
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_list)

    p = sub.add_parser("show")
    p.add_argument("pattern")
    p.set_defaults(func=cmd_show)

    p = sub.add_parser("find")
    p.add_argument("--leak", required=True)
    p.add_argument("--sym", default="puts")
    p.add_argument("--arch", choices=("amd64", "i386"))
    p.set_defaults(func=cmd_find)

    p = sub.add_parser("pair")
    p.add_argument("--symbol", default="puts")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--low", help="符号低 12 位，如 0x850")
    g.add_argument("--leak", help="泄漏地址，如 0x7b553c314850")
    p.add_argument("--db")
    p.add_argument("--include-quarantined", action="store_true",
                   help="同时显示 pair_ok=false 的隔离条目（默认排除，P1-16）")
    p.set_defaults(func=cmd_pair)

    p = sub.add_parser("diff")
    p.add_argument("--id", required=True)
    p.set_defaults(func=cmd_diff)

    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
