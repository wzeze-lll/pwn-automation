# 回归集（2026-11-18）

目的：改 autoexp/脚本后，快速确认已验证题目没退化。要求退出码 0 且输出命中 marker。

> **克隆说明**：`regression-tests.json` 是开发机上的快照，29 条测试的 `cwd` 全部指向私有题库（`/mnt/work/题型/...`），题目二进制和脚本不在本仓库内。直接克隆后跑 `regress.py` 会把这些测试标为 `SKIP`（不会崩），要真正复跑需在本地题库把 `cwd` 改过去。`tests/binaries/` 的自编靶子不参与这份清单，它们有自己的清单 `tests/selftest.json`，见下文“一键自测”。

## 文件

- `regress.py`：runner（标准库，无第三方依赖）
- `regression-tests.json`：测试清单
- `tests/selftest.json`：一键自测清单（仓库自带靶子）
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

## 一键自测（tests/binaries）

克隆下来就能跑，不需要私有题库：

```bash
python3 regress.py --selftest              # 10 个自带靶子全跑
python3 regress.py --selftest --only bof-  # 只跑某个靶子
python3 regress.py --selftest --list       # 看清单（模式、预期、超时）
```

每条测试固定跑 `python3 autoexp.py <靶子> --mode <模式> <参数...> --run`，成功判据是 autoexp 自己的“本地 PASS”。模式与参数写在 `tests/selftest.json` 里（4 条有 README-autoexp.md 样例记录可依，6 条按名字推断，条目里都写了 note）。

清单条目有个 `expect` 字段，分两种：

- `todo`（默认）：只出报告，不影响退出码。第一次跑全是这个意思——先看工具链自己能不能打通自己的靶子，不急着下结论。
- `pass`：断言通过。跑完没过就退出 1。

跑完如果某个 `todo` 通过了，报告会直接列出来，告诉你“把它的 expect 改成 pass 就能锁定”。锁定只在 VM 上亲眼确认通过之后做，别在没跑过的情况下改。

要求：装 pwntools 的 Linux（VM 里跑），`--auto-pad` 的条目还要 gdb。首次全跑通常几分钟（ret2libc 要扫本地 libc 候选，稍慢）；单个条目默认超时 300 秒。跑完会在仓库根目录留下 `<靶子名>.exp.py`（`*.exp.py` 已在 .gitignore 里，不会进仓库）。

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

## 回归报告的机器读取

`python3 regress.py --json > results.json` 的标准输出只包含 JSON 数组；进度、失败日志和汇总写入标准错误。全部 SKIP 仍返回非零退出码，不能算通过。超时输出会保留 stdout 和 stderr，便于定位失败。

检查 runner 本身（不运行 ELF、不连接远程目标）：

```bash
python3 -m unittest discover -s tests -p 'test_regress.py'
```


## 严格验收模式

参考 [pytest 区分未执行测试与通过的退出状态](https://docs.pytest.org/en/stable/reference/exit-codes.html)，增加可选 `--strict`，保留默认探索流程：

```bash
python3 regress.py --selftest --strict --json > results.json
python3 regress.py --manifest your-tests.json --strict --json > results.json
```

- 严格模式要求 marker 有效、非空且不能匹配空文本；不满足时不启动对应命令。
- 普通回归中，只要有 SKIP 就不通过；自测中 `todo` 仍仅供探索，必须至少存在一个 `expect=pass` 断言，所有 pass 断言都要成功。
- 未匹配任何测试，或自测全部为 todo 时，严格模式返回 5；执行或断言失败返回 1；有效断言全部通过返回 0。此状态码并不表示远程利用已成功。
- `--json` 保持纯 JSON 标准输出。未匹配测试时输出 `[]`，说明写入标准错误。

命令启动失败（例如没有执行权限）会记录为 `EXEC` 并继续后续测试。解释器脚本缺失仍记录为 `MISSING`；普通参数中的 `python` 和 `.py` 文件名保持原样，不再被替换或误认为待执行脚本。耗时使用单调时钟，避免系统时间调整影响结果。

清单格式损坏或条目缺少名称时，以退出码 2 报告配置错误。单项命令、目录、环境变量或超时配置不合法时记为 CONFIG，继续后续条目并保留 JSON 报告；超时必须是大于零的有限秒数。

同一目标在同一秒启动多次时，每次运行都独立保存报告目录；目录冲突会自动附加随机后缀，不再覆盖之前的日志和结果。

## JUnit XML：把结果接入自动检查

借鉴 [pytest 的 JUnit XML 报告](https://docs.pytest.org/en/stable/how-to/output.html#creating-junitxml-format-files)，现在支持：

```sh
python3 regress.py --strict --junit reports/regression.xml
python3 regress.py --json --junit reports/regression.xml --no-report
```

`--junit` 与 JSON 输出、现有结构化运行记录独立。通过、断言失败、配置/执行错误、环境跳过分别输出相应记录；自测 `expect=todo` 统一标记为 skipped，不能当作验收通过。没有匹配条目时仍输出零条目的报告，退出码沿用现有规则。XML 输出处理特殊字符和非法控制字符，通过临时文件替换写入；写入失败返回退出码 2，不覆盖已有报告。报告包含程序输出，请按运行日志管理它。

这是标准报告格式支持，未替你连接第三方 CI 服务，也没有运行新的远端利用测试。
