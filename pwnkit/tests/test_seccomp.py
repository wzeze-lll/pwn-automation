#!/usr/bin/env python3
"""pwnkit.seccomp 回归测试（标准库 unittest，可直接跑）。

用法：
  python3 -m unittest discover -s pwnkit/tests -p "test_*.py" -v
  python3 pwnkit/tests/test_seccomp.py

样本来源见 fixtures/seccomp/README.md：twctf-2016-diary 与 libseccomp-asm
是 seccomp-tools README 的逐字引用；defcon-2020-bdooos 是 seccomp-tools
测试夹具（disasm_spec.rb 'aarch64' 例）对真实 DEF CON 2020 过滤器的
期望输出逐字引用；denylist-with-banner 与 no-filter
是明确标注的构造样本，不冒充真实样本。
"""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, REPO)

from pwnkit.seccomp import verdict  # noqa: E402

FIX = os.path.join(HERE, "fixtures", "seccomp")


def _load(name):
    with open(os.path.join(FIX, name), encoding="utf-8") as f:
        return f.read()


class TestVerdictRealSamples(unittest.TestCase):
    def test_twctf_2016_diary(self):
        """真实样本：deny-list + 默认 ALLOW；execve 被显式 KILL。"""
        v = verdict(_load("twctf-2016-diary.txt"))
        self.assertEqual(v.default_action, "ALLOW")
        self.assertTrue(v.default_allow)
        # 旧公式 (not allow_execve) and (not default_allow) 会误判 False；
        # 显式推断（if (A != execve) + 下一行 return KILL）修掉了它
        self.assertTrue(v.execve_blocked)
        self.assertIn("execve", v.explicitly_blocked)
        self.assertIn("open", v.explicitly_blocked)
        self.assertTrue(v.affects_target["execve"])
        self.assertTrue(v.affects_target["open"])
        self.assertFalse(v.affects_target["read"])
        self.assertFalse(v.affects_target["write"])
        self.assertEqual(set(v.blocked_syscalls), {"execve", "open"})

    def test_libseccomp_asm(self):
        """真实样本：allow-list + 默认 ERRNO/KILL；execve 不在放行集。"""
        v = verdict(_load("libseccomp-asm.txt"))
        self.assertEqual(v.default_action, "KILL")
        self.assertFalse(v.default_allow)
        self.assertTrue(v.execve_blocked)
        self.assertIn("write", v.explicitly_allowed)
        self.assertTrue(v.affects_target["execve"])
        self.assertTrue(v.affects_target["read"])
        self.assertTrue(v.affects_target["open"])
        self.assertFalse(v.affects_target["write"])
        self.assertEqual(set(v.blocked_syscalls), {"execve", "open", "read"})

    def test_defcon_2020_bdooos(self):
        """真实样本：aarch64 白名单 + 默认 KILL；execve 不在放行集。"""
        v = verdict(_load("defcon-2020-bdooos.txt"))
        self.assertEqual(v.default_action, "KILL")
        self.assertFalse(v.default_allow)
        self.assertTrue(v.execve_blocked)
        self.assertEqual(set(v.explicitly_allowed), {"read", "write"})
        self.assertEqual(set(v.explicitly_blocked), set())
        self.assertTrue(v.affects_target["execve"])
        self.assertTrue(v.affects_target["open"])
        self.assertFalse(v.affects_target["read"])
        self.assertFalse(v.affects_target["write"])
        self.assertEqual(set(v.blocked_syscalls), {"execve", "open"})


class TestVerdictDiscriminatingSample(unittest.TestCase):
    def test_denylist_with_banner(self):
        """构造的分歧样本：dump 表尾多一行目标程序的 banner 输出。

        autoexp 规则（最后一行非空行）→ 尾行无 return → 默认不放行；
        旧 pwnflow 规则（最后一行含 return 的行）→ `return ALLOW` → 放行。
        共享实现必须按 autoexp 规则判 blocked=True（且与 ground truth 一致：
        execve 被显式 KILL）。
        """
        v = verdict(_load("denylist-with-banner.txt"))
        self.assertIsNone(v.default_action)  # 尾行不是 return 行
        self.assertFalse(v.default_allow)
        self.assertTrue(v.execve_blocked)
        self.assertIn("execve", v.explicitly_blocked)
        # 旧 pwnflow 规则的答案是 False；这里锁死新规则的答案
        self.assertNotEqual(v.execve_blocked, False)


class TestVerdictUnparseable(unittest.TestCase):
    def test_no_filter(self):
        v = verdict(_load("no-filter.txt"))
        self.assertIsNone(v.execve_blocked)
        self.assertTrue(v.reason)

    def test_empty(self):
        v = verdict("")
        self.assertIsNone(v.execve_blocked)
        self.assertTrue(v.reason)

    def test_garbage(self):
        v = verdict("hello world\n")
        self.assertIsNone(v.execve_blocked)


class TestVerdictJsonRoundTrip(unittest.TestCase):
    def test_to_dict_is_jsonable(self):
        import json
        v = verdict(_load("libseccomp-asm.txt"))
        json.dumps(v.to_dict())  # 不抛即通过


if __name__ == "__main__":
    unittest.main()
