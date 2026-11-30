# pwn-automation

CTF Pwn 自动化工具链：**侦察 → 偏移 → 地址 → 原语 → 目标** 五阶段生成并验证 exploit 脚本。

核心不是"一键出 flag"，而是把每一步的判断都打印成证据，失败时用 gdb 取证并归因（offset / alignment / target-reached / no-crash），只把真实 `uid=`、flag、`__PWNED__` 记为通过。

> 仅用于 CTF 比赛、靶场和经授权的测试环境。

## 组成

| 文件 | 作用 |
|---|---|
| `autoexp.py` | 核心，约 4400 行。按模式生成 exploit 并本地 CHECK，支持 20+ 种栈 / fmt / canary 利用模式 |
| `pwnflow.py` | 组合流水线：IntelPwn 侦察（可选）→ 按保护/符号排候选 → autoexp 生成验证 → 失败换下一条 |
| `pwnkit/` | 共享包：唯一的 seccomp 判定、pyelftools 解析层、六个数据模型、结构化运行记录（见 `pwnkit/` 内各模块 docstring） |
| `remote_libc.py` | 同一连接 dump 多个 GOT，用符号差值 + 低 12 位匹配远程 libc，输出 `system` / `binsh` / `D` |
| `libc_ver.py` | libc 版本偏移速查、泄漏低 12 位反查构建、本地 libc/ld 配对查询 |
| `libc-offsets.json` / `libc-pairs.json` | 21 条构建的 `puts/system/binsh/read` 偏移 + 本地配对库 |
| `regress.py` / `regression-tests.json` | 回归 runner：改完工具后快速确认已验证题目没退化（清单指向私有题库，克隆后测试会标 SKIP） |
| `tests/binaries/` | 自编靶子（`libc_test`、`fmt_test`、`pie_read`、`orw_test` 等），用于复现部分已验证样例（清单见 [`tests/binaries/README.md`](tests/binaries/README.md)；一键自测：`python3 regress.py --selftest`） |

> **解析层约定**：ELF 的唯一事实来源是 pyelftools（`pwnkit/elfio.py`）。任何加载 ELF 的地方必须走 `context.binary = ELF(...)` 联动（arch/bits/endian 全局跟随），禁止依赖 pwntools 默认 context（默认 arch 是 i386）拼汇编或搜 gadget——SROP 的 `asm("pop rax; syscall; ret")` 在 amd64 下直接失败，就是这个原因。

## 环境要求

- Linux x86_64（开发/验证环境为 Ubuntu 22.04；Mac 不能直接执行 ELF 靶子）
- Python 3.10+
- [pwntools](https://github.com/Gallopsled/pwntools)
- gdb + [pwndbg](https://github.com/pwndbg/pwndbg)（阶段 2 的 cyclic 实测和失败取证要用）
- 可选：`seccomp-tools`（recon 自动检测沙箱）、`patchelf`（切换题目 loader/libc）、`one_gadget`
- 可选：[IntelPwn](https://github.com/guaidao2/intelpwn)（`pwnflow` 的侦察后端，**未包含在本仓库**）

最小安装：

```bash
python3 -m venv ~/.venv-pwn
. ~/.venv-pwn/bin/activate
pip install -r requirements.txt
```

自测（在 VM 里跑，已装 pwntools 后）：

```bash
python3 -m unittest discover -s pwnkit/tests
```

未装 pyelftools 的机器上，elfio 相关测试会自动跳过。

## 快速开始

```bash
# 自动用 gdb + cyclic 测偏移，生成脚本并本地验证
python3 autoexp.py ./challenge --auto-pad --run

# 带 libc：泄漏 puts 后算基址，两阶段 ret2libc
python3 autoexp.py ./challenge --mode ret2libc --auto-pad --libc ./libc.so.6 --run

# 指定 libc 版本（从 libc-offsets.json 选，并自动找本机匹配文件）
python3 autoexp.py ./challenge --mode ret2libc --libc-ver 2.31-0ubuntu9.9 --run

# 流水线：自动排候选路线
python3 pwnflow.py ./challenge --libc ./libc.so.6
python3 pwnflow.py ./challenge --padding 72 --no-intelpwn
```

生成的脚本支持：

```bash
python3 exp.py ./challenge                 # 本地交互
CHECK=1 python3 exp.py ./challenge         # 只验证
ALIGN=1 HOST=ip PORT=port python3 exp.py   # 远程
BIN=./challenge LIBC=./libc.so.6 python3 exp.py
```

远程 libc 指纹：

```bash
python3 remote_libc.py ./challenge --host node4.buuoj.cn --port 12345 \
  --prompt "Please tell me:" --idx 9 --pad 5   # 具体参数见 --help
python3 libc_ver.py find --leak 0x7f9e58784420
python3 libc_ver.py show 2.31-0ubuntu9.9
```

完整参数、各模式前提和踩坑记录见 [`README-autoexp.md`](README-autoexp.md)，远程指纹见 [`README-remote-libc.md`](README-remote-libc.md)，回归集见 [`README-regression.md`](README-regression.md)。

## 支持的模式

栈：`ret2win`、`ret2libc`（amd64 + i386 cdecl）、`ret2one_gadget`（amd64，需 `one_gadget`，不在 `--mode auto` 里）、`ret2csu`、`srop`、`seccomp-orw`、`strlen-append`、`pie-partial`、`pie-leak-fmt`

Canary：`canary-fmt`、`canary-s-pie`、`canary-got`、`fork-canary`、`canary-ret2libc`

格式化字符串：`fmtstr`、`fmt-libc32`、`fmt-write`、`fmt-two-stage`、`fmt-menu`、`fmt-bytewise`、`fmt-one-shot`、`fmt-login`、`fmt-leak-win`

每个模式的适用条件见 `README-autoexp.md` 的模式表。

## 验证记录

- **回归集 29/29，连续 3 轮通过**（2026-11-18），覆盖 64 位栈、SROP、dlresolve、canary、SSP、ret2libc/ret2syscall
- 真实题目拿到 `uid=` / flag 的样例：`inndy_echo`、`bjdctf_2020_babyrop`、`wustctf2020_getshell`、`rootersctf_2019_srop`、`easyfmt`、`jarvisoj_level0`、`jarvisoj_fm`、`actf_2019_onerepeater`、`hitcontraining_playfmt`、`SWPUCTF_2019_login`、`mrctf2020_easyrop`、`pwn118`、`pwn119`、`bjdctf_2020_babyrop2`、`axb_2019_fmt32`、`axb_2019_brop64` 等
- `axb_2019_fmt32` 在远程实例上也取到过 flag（含 32 位 DASCTF 构建差异的处理）

## 已知边界

- **堆题不生成**（只做栈 / fmt / canary）
- `ret2csu` 只识别标准 `__libc_csu_init` 的 r12–r15 映射
- `ret2libc` 的泄漏函数默认 puts（可用参数改），要求 `pop rdi; ret` 或 i386 cdecl 链
- 菜单多阶段、动态 RNG、栈迁移（pivot）、BROP、复杂堆仍需人工
- `fmt-bytewise` / `fmt-one-shot` / `fmt-login` 等模板绑定具体题目的栈布局，换题必须重测下标
- PIE 部分覆写只对 `read` 型输入可靠（`gets` 会补 `\x00`）
- `regression-tests.json` 里的路径来自作者的题库布局（`/mnt/work/...`），换机器需要改 manifest

## 目录

```
.
├── autoexp.py                 # 核心生成器
├── pwnflow.py                 # 流水线
├── pwnkit/                    # 共享包：seccomp / elfio / models / report
├── remote_libc.py             # 远程 libc 指纹
├── libc_ver.py                # libc 版本速查
├── libc-offsets.json
├── libc-pairs.json
├── regress.py                 # 回归 runner
├── regression-tests.json      # 29 项回归清单
├── requirements.txt
├── README-autoexp.md          # 全参数说明 + 模式表 + 踩坑
├── README-remote-libc.md
├── README-regression.md
├── LICENSE                    # MIT
└── tests/binaries/            # 自编靶子
```

## 许可证

[MIT](LICENSE)

## 参考

- [guaidao2/intelpwn](https://github.com/guaidao2/intelpwn) — 静态侦察（本仓库不包含，按需单独安装）
- [pwntools](https://github.com/Gallopsled/pwntools)
- [pwndbg](https://github.com/pwndbg/pwndbg)
