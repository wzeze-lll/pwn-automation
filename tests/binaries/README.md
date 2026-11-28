# tests/binaries — 自编靶子清单

本目录收录 11 个自编靶子（10 个 ELF + 1 个测试用 flag 文件），用于复现部分已验证样例。

> **状态：一键自测命令已就绪，预期结果尚未锁定。** `python3 regress.py --selftest` 会对 10 个 ELF 各跑一遍 autoexp（清单在 `tests/selftest.json`），但所有条目的 `expect` 目前都是 `todo`——只出报告，不判 PASS。VM 上确认通过后，再把条目的 expect 改成 `pass` 锁定。本文件只记录靶子的静态属性（readelf 实测）与按名字推断的对应模式，不含任何 PASS 结论。

> 本清单**不参与** regress 的 29 项：regress 的 `cwd` 全指私有题库（`/mnt/work/题型/...`），题目二进制和脚本不在本仓库内。自测是同一 runner 的另一个模式（`--selftest`），用的是仓库自带靶子。

| 靶子 | 属性（readelf 实测） | 推断对应模式 |
|---|---|---|
| `axb_fmt32_noalarm` | ELF32 EXEC，非 PIE，NX 开，RELRO Partial，无 canary，符号有 main | fmt（32 位，fmt-libc32） |
| `axb_fmt64` | ELF64 EXEC，非 PIE，NX 开，RELRO Partial，无 canary，符号有 main | fmt（fmtstr） |
| `bof` | ELF64 EXEC，非 PIE，NX 开，RELRO Partial，无 canary，符号有 main、system、win | ret2win |
| `fmt_test` | ELF64 EXEC，非 PIE，NX 开，RELRO Partial，无 canary，符号有 main、system | fmt（fmtstr） |
| `libc_test` | ELF64 EXEC，非 PIE，NX 开，RELRO Partial，无 canary，符号有 main、vuln | ret2libc |
| `orw_test` | ELF64 EXEC，非 PIE，NX 开，RELRO Partial，无 canary，符号有 main、vuln | seccomp-orw |
| `pie_addr` | ELF64 DYN，PIE，NX 开，RELRO Full，无 canary，符号有 main、system、win | pie-partial / pie-leak-fmt |
| `pie_read` | ELF64 DYN，PIE，NX 开，RELRO Full，无 canary，符号有 main、system、vuln、win | pie-partial / pie-leak-fmt |
| `pie_read2` | ELF64 DYN，PIE，NX 开，RELRO Full，无 canary，符号有 main、system、vuln、win | pie-partial / pie-leak-fmt |
| `pie_test` | ELF64 DYN，PIE，NX 开，RELRO Full，无 canary，符号有 main、system、vuln、win | pie-partial / pie-leak-fmt |
| `flag` | 14 字节文本文件，内容 `flag{ORW_TEST}`，是测试用占位 flag | —（测试用占位 flag 文件） |

说明：

- 各靶子与 README-autoexp.md“已验证样例”的对应关系只按名字推断、未逐个复核；同名样例的 PASS 记录见 README-autoexp.md，不代表本目录的靶子已复跑通过。
- 4 个 PIE 靶子（pie_addr、pie_read、pie_read2、pie_test）按名字都可能是 pie-partial 或 pie-leak-fmt；自测清单目前先按 pie-partial 跑，VM 跑完看结果再决定要不要换模式。
- `flag` 不是 ELF，是测试用占位文件，内容为测试值。
