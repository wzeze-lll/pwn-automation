"""pwnkit — pwn-automation 的共享包（阶段 1，方案 A 渐进收敛）。

模块：
- models.py   六个统一数据模型（dataclass + JSON Schema，见 ARCHITECTURE.md §3）
- seccomp.py  唯一的 seccomp 判定实现
- elfio.py    解析层唯一事实来源：pyelftools 薄封装（只读，不写回）
- report.py   运行记录：start_run/record/finish + 原子写 JSON

约定：所有模型都有 schema_version（"1"）与 verification 字段；
时间一律 UTC ISO 8601；路径一律仓库相对路径，或显式标注
"本机绝对路径（不可移植）"。没有 Evidence 的结论只能写 UNVERIFIED。
"""

__version__ = "1"
