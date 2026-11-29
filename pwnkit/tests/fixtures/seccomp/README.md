# seccomp 回归样本：来源说明

本目录的样本分两类，**不得混淆**：

## 真实样本（published，逐字引用）

- `twctf-2016-diary.txt`：`seccomp-tools dump spec/binary/twctf-2016-diary`
  的输出，逐字引自 seccomp-tools README（dump 一节，
  https://github.com/david942j/seccomp-tools，2026-11-29 读取）。
  形状：deny-list（open/openat/execve/clone/fork/vfork/creat/execveat
  显式 KILL），默认 ALLOW。
- `libseccomp-asm.txt`：同一 README 的 asm 一节里 `seccomp-tools asm
  spec/data/libseccomp.asm` 后 disasm 的输出，逐字引用。
  形状：allow-list（write/close/dup/exit 放行），其余 ERRNO(5)，
  最后一行是 arch/x32 守卫的 `return KILL`。
- `defcon-2020-bdooos.txt`：seccomp-tools 测试夹具
  `spec/disasm/disasm_spec.rb` 的 `'aarch64'` 例，对
  `spec/data/DEF-CON-2020-bdooos.bpf` 的期望 disasm 输出，逐字引用
  （https://github.com/david942j/seccomp-tools，2026-11-29 读取）。
  该 `.bpf` 是 DEF CON 2020 题目 bdooos 的真实过滤器；本文本是工具
  对它的 disasm 渲染（与 `libseccomp-asm.txt` 同类——也是 disasm
  输出，不是 live `dump` 命令的逐字终端记录；README 本身只刊登了
  一份 dump 文本，即 twctf-2016-diary，已在用）。
  形状：allow-list（ioctl/read/write/ppoll/exit_group/futex/
  sigaltstack/rt_sigaction/rt_sigreturn/sendto/recvfrom/setsockopt/
  munmap 共 14 个调用放行），其余 `KILL_PROCESS`，最后一行是
  arch 守卫失败的 `return KILL`。

## 构造样本（手工构造，明确标注，绝不冒充真实样本）

- `denylist-with-banner.txt`：**构造**。过滤器部分按 twctf-2016-diary
  的 deny-list 形状缩写（execve/open/openat 显式 KILL，默认 ALLOW），
  末尾多了一行 `Welcome to the pwn challenge!`——模拟目标程序自身的
  输出：`seccomp-tools dump` 会实际运行目标，目标的 stdout 与工具的
  输出共享同一个管道，装完 seccomp 后打印的 banner 会落在 dump 表之后。
  本样本锁定的是旧两份实现的分歧点：autoexp 规则取"最后一行非空行"
  （banner，无 return → 默认不放行 → blocked=True），旧 pwnflow 规则取
  "最后一行含 return 的行"（`return ALLOW` → blocked=False）。
   ground truth 是 execve 被 KILL，blocked=True 是正确答案。
- `no-filter.txt`：**构造**。模拟目标没有安装 seccomp 时的输出
  （无 sys_number、无 return 行），判定应为 None（未知）。

## 判定预期（按 pwnkit.seccomp.verdict 的规则）

| 样本 | default_action | execve_blocked | 备注 |
|---|---|---|---|
| twctf-2016-diary | ALLOW | True（显式 KILL） | 旧公式会误判 False；显式推断修掉了它 |
| libseccomp-asm | KILL | True | 白名单，execve 不在放行集 |
| defcon-2020-bdooos | KILL | True | aarch64 白名单，execve 不在放行集 |
| denylist-with-banner | None（尾行非 return） | True | 分歧样本；旧 pwnflow 规则会判 False |
| no-filter | None | None（无法判定） | reason 非空 |
