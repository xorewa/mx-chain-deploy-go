"""Offline tests of the OP01 attempt journal mount; no node, operator run or network."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from launch_startup_view import OP01_ATTEMPTS, namespace_argv, op01_attempt_journal

HERE = Path(__file__).resolve().parent
OP01 = {"members": {"p7/op01-runner.py": {"sha256": "0" * 64, "bytes": 1}}}


class AttemptJournalTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.assembly = Path(temp.name) / "assembly"
        (self.assembly / "package").mkdir(parents=True)
        self.journal = self.assembly / OP01_ATTEMPTS

    def test_only_an_op01_package_gets_a_journal(self):
        self.assertEqual(op01_attempt_journal({"members": {}}, self.assembly), [])
        self.assertFalse(self.journal.exists())

    def test_journal_is_provisioned_beside_the_package_and_mounted_writable(self):
        binds = op01_attempt_journal(OP01, self.assembly)
        self.assertEqual(binds, ["--bind", str(self.journal), str(self.journal)])
        self.assertTrue(self.journal.is_dir())
        self.assertEqual(self.journal.stat().st_mode & 0o777, 0o700)
        # A second, still unused launch view gets the same empty journal.
        self.assertEqual(op01_attempt_journal(OP01, self.assembly), binds)

    def test_any_earlier_entry_or_unexpected_journal_refuses_the_launch(self):
        self.journal.mkdir()
        (self.journal / "01A.json").write_text("ambiguous")
        with self.assertRaisesRegex(SystemExit, "previous OP01 original may have been submitted"):
            op01_attempt_journal(OP01, self.assembly)
        (self.journal / "01A.json").unlink()
        self.journal.rmdir()
        self.journal.write_text("not a directory")
        with self.assertRaisesRegex(SystemExit, "not a directory"):
            op01_attempt_journal(OP01, self.assembly)
        self.journal.unlink()
        self.journal.symlink_to(self.assembly / "package")
        with self.assertRaisesRegex(SystemExit, "not a directory"):
            op01_attempt_journal(OP01, self.assembly)

    def layout(self, journal_binds):
        work = self.assembly.parent / "work"
        (work / "admission").mkdir(parents=True, exist_ok=True)
        return namespace_argv({"PATH": "/usr/bin:/bin"}, self.assembly / "package", work, [], [],
                              work / "admission", journal_binds, work / "plan.json")

    def test_journal_bind_follows_the_read_only_root(self):
        argv = self.layout(op01_attempt_journal(OP01, self.assembly))
        root = argv.index("--ro-bind")
        self.assertEqual(argv[root:root + 3], ["--ro-bind", "/", "/"])
        bind = [i for i in range(len(argv) - 2) if argv[i:i + 3] == ["--bind", str(self.journal), str(self.journal)]]
        self.assertEqual(len(bind), 1)
        self.assertGreater(bind[0], root)
        self.assertLess(bind[0], argv.index("--"))
        self.assertNotIn("--remount-ro", argv[bind[0]:argv.index("--")][:3])

    def test_runner_journal_is_writable_only_under_the_op01_layout(self):
        """The real mount layout, executed: R7 stopped on EROFS at this journal."""
        if shutil.which("bwrap") is None:
            self.skipTest("bubblewrap unavailable")
        probe = subprocess.run(["bwrap", "--ro-bind", "/", "/", "--", "/bin/true"], capture_output=True)
        if probe.returncode:
            self.skipTest("unprivileged namespaces unavailable: " + probe.stderr.decode(errors="replace"))
        # The layout mounts a fresh /tmp, so this one assembly must live outside it.
        outside = tempfile.TemporaryDirectory(dir=HERE, prefix=".journal-layout-")
        self.addCleanup(outside.cleanup)
        self.assembly = Path(outside.name) / "assembly"
        (self.assembly / "package").mkdir(parents=True)
        self.journal = self.assembly / OP01_ATTEMPTS
        runner = HERE / "package/p7-op01-runner.py"
        check = ("import importlib.util,sys;s=importlib.util.spec_from_file_location('r',sys.argv[1]);"
                 "m=importlib.util.module_from_spec(s);s.loader.exec_module(m);"
                 "print(m.attempt_journal(sys.argv[2]))")
        results = {}
        for name, binds in (("without", None), ("with", True)):
            if self.journal.exists():
                self.journal.rmdir()
            if binds:
                binds = op01_attempt_journal(OP01, self.assembly)
            else:
                self.journal.mkdir(mode=0o700)
                binds = []
            argv = self.layout(binds)
            argv = argv[:argv.index("--") + 1] + [sys.executable, "-I", "-B", "-c", check,
                                                  str(runner), str(self.assembly)]
            argv = [a for a in argv if a not in ("--clearenv",)]
            results[name] = subprocess.run(argv, capture_output=True, text=True, timeout=30)
        self.assertNotEqual(results["without"].returncode, 0)
        self.assertIn("OP01 attempt journal is not writable", results["without"].stderr)
        self.assertEqual(results["with"].returncode, 0, results["with"].stderr)
        self.assertEqual(results["with"].stdout.strip(), str(self.journal))
        self.assertEqual(list(self.journal.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
