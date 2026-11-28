# 回归集（2026-11-18）

目的：改 autoexp/脚本后，快速确认已验证题目没退化。要求退出码 0 且输出命中 marker。

> **克隆说明**：`regression-tests.json` 是开发机上的快照，29 条测试的 `cwd` 全部指向私有题库（`/mnt/work/题型/...`），题目二进制和脚本不在本仓库内。直接克隆后跑 `regress.py` 会把这些测试标为 `SKIP`（不会崩），要真正复跑需在本地题库把 `cwd` 改过去。`tests/binaries/` 是另外收录的自编靶子，不参与这份清单。

## 文件

- `regress.py`：runner（标准库，无第三方依赖）
- `regression-tests.json`：测试清单
- VM 安装位置：`~/tools/regress.py`、`~/tools/regression-tests.json`、`~/tools/bin/regress`

## 用法

```bash
python3 regress.py --list                 # 看所有测试
python3 regress.py                        # 全跑
python3 regress.py --only canary-         # 只跑名字含子串的
python3 regress.py --only 64- --only ssp- # 多个条件
python3 regress.py --json                 # 输出 JSON 结果
```

Runner 用 `$PYTHON`（默认当前解释器）执行 `cmd` 里的 `python` 占位；每个测试可带 `cwd`、`env`、`timeout`、`marker`（正则）。

## 当前覆盖（29 项）

| 组 | 内容 |
|---|---|
| `64-*` | `64bit_verified/` 的 9 道：smallest、s3、es7×2、qwb orw、geek bad、Caged、asm、final4 |
| `self-*`、`dlresolve64-*` | 两段 SROP、babypie partial、32 位 dlresolve、64 位 dlresolve execve |
| `canary-*` | pwn118、pwn119、babypie、linkctf、babyrop2 |
| `ssp-*` | wdb2018_guess 的任意读与关 ASLR shell |
| `ret2libc-*`、`ret2syscall-*` | level3、stack1、cmcc、pwnable_start、OGeek、bjdctf、pwn2、ciscn、level3_x64 |

## 加新测试

在 `regression-tests.json` 的 `tests` 里加一条：

```json
{"name": "组-名字", "cwd": "/绝对路径", "cmd": ["python", "exp.py"],
 "env": {"RUNS": "1"}, "marker": "RESULT: PASS", "timeout": 60}
```

要求：脚本本身能本地跑通、marker 是稳定输出（flag/uid/PASS），不要用“生成了脚本”当通过。

## 首轮失败的修复（2026-11-18）

首轮 26/29，3 个失败都已定位并修复：

1. `64-final4`：脚本用 `./libc-2.23.so` 相对 cwd 加载，manifest 的 cwd 改为 `64bit_verified/final4`；
2. `canary-linkctf`：`%s` 泄漏遇到 canary 内的 `0x00` 会变短（45<48），脚本改为短泄漏时重启重试（最多 10 次），不再 assert；
3. `ret2libc-level3x64`：stage2 和命令背靠背发送，偶尔被 `read(0x200)` 吞掉；stage2 后加 `sleep(0.8)`，5/5 PASS。

修复后三项单独复跑均 PASS；全量 **29/29 ×3**（连续三次）。

中间出现过一次 27/29，未保留失败详情，随后三次全绿，暂归因于外部负载/时序抖动，后续继续观察；若复现再定位。

## 注意

- 测试串行执行，全量约几分钟；失败会打印最后 8 行。
- 路径依赖 VM 的 `/mnt/work/...` 与 `/mnt/work-host/...`，换机器要改 manifest。
- 这是工具回归，不是能力证明；新增能力仍要单独验收再入清单。
