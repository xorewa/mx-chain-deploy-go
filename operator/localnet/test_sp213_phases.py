"""Offline tests of the SP2-13 OP-05 and composed-fault session phases in the launcher plan; nothing is executed."""
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import os
import shutil
from unittest import mock

import launch_startup_view as lsv
from launch_startup_view import INNER, SP213_EXIT, SP213_PHASES, native_runtime_seconds, session_phases, sp213_step

MEMBERS = ("restart_procedure.py", "role_restart.py", "composed_fault.py")
SESSION = ["preflight", "gascheck", "start", "health", "status", "shutdown"]
DIAGNOSE = ["preflight", "gascheck", "start", "health", "status", "listeners", "termui", "sdkread", "platformread",
            "shutdown"]


class SessionPhaseTests(unittest.TestCase):
    def test_absent_unless_the_sealed_manifest_lists_them(self):
        ordinary = {"ordinary_runtime_sha256": "0" * 64}
        self.assertEqual(session_phases(ordinary, "session"), SESSION)
        self.assertEqual(session_phases(ordinary, "diagnose"), DIAGNOSE)
        self.assertEqual(session_phases({}, "session"), SESSION)

    def test_order_is_fixed_after_the_ordinary_phases(self):
        man = {"ordinary_runtime_sha256": "0" * 64, "sp2_13_procedures": ["op05"]}
        self.assertEqual(session_phases(man, "session"), SESSION[:-1] + ["op05", "shutdown", "sp213exit"])
        self.assertEqual(session_phases(man, "diagnose"), DIAGNOSE[:-1] + ["op05", "shutdown", "sp213exit"])
        self.assertEqual(SP213_PHASES, ("op05", "composed"))
        man = {"ordinary_runtime_sha256": "0" * 64, "sp2_13_procedures": ["composed"]}
        self.assertEqual(session_phases(man, "session"), SESSION[:-1] + ["composed", "shutdown", "sp213exit"])
        man = {"ordinary_runtime_sha256": "0" * 64, "sp2_13_procedures": ["composed", "op05"]}
        self.assertEqual(session_phases(man, "session"), SESSION[:-1] + ["op05", "composed", "shutdown", "sp213exit"])

    def test_malformed_or_unsealed_listing_is_refused(self):
        for listed in ([], ["op05", "op05"], ["op06"], ["op10"], ["op05", "op10"], "op05", None, ["composed"] * 2,
                       ["Composed"], "composed", ["composed", "op10"]):
            if listed is None:
                man = {"sp2_13_procedures": ["op05"]}          # without the sealed ordinary runtime
            else:
                man = {"ordinary_runtime_sha256": "0" * 64, "sp2_13_procedures": listed}
            with self.subTest(listed=listed), self.assertRaises(SystemExit):
                session_phases(man, "session")


class InnerOrderTests(unittest.TestCase):
    """Pre10 attempt-14 finding 1: the exit check runs after the native shutdown, also after a failed step, and
    never when nothing was started. INNER is run on a synthetic plan of /bin/true and /bin/false only."""

    def run_plan(self, outcomes):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            resolver = Path(lsv.__file__).with_name("public_manifest_paths.py")
            shutil.copyfile(resolver, out / resolver.name)
            argv = {True: ["/bin/true"], False: ["/bin/false"], None: [tmp + "/no-such-step"]}
            steps = [{"name": name, "argv": argv[ok], "cwd": tmp, "timeout": 5} for name, ok in outcomes]
            (out / "plan.json").write_text(json.dumps({"steps": steps, "out": tmp, "work": tmp,
                                                         "assembly": tmp, "public_path_resolver_sha256":
                                                         hashlib.sha256(resolver.read_bytes()).hexdigest(),
                                                         "operator_window": None}))
            subprocess.run([sys.executable, "-I", "-B", "-c", INNER, str(out / "plan.json")], capture_output=True)
            return [(r["name"], r["exit"]) for r in json.loads((out / "RESULT.json").read_text())["results"]]

    def test_exit_check_follows_shutdown_on_success_and_failure(self):
        names = ["preflight", "start", "health", "op05", "shutdown", SP213_EXIT]
        self.assertEqual(self.run_plan([(n, True) for n in names]), [(n, 0) for n in names])
        ran = self.run_plan([(n, n != "op05") for n in names])
        self.assertEqual(ran, [("preflight", 0), ("start", 0), ("health", 0), ("op05", 1), ("shutdown", 0),
                               (SP213_EXIT, 0)])
        self.assertEqual(self.run_plan([(n, n != "preflight") for n in names]), [("preflight", 1)])

    def test_an_unstartable_step_is_a_recorded_failure_and_shutdown_still_runs(self):
        names = ["preflight", "start", "health", "op05", "shutdown", SP213_EXIT]
        ran = self.run_plan([(n, None if n == "op05" else True) for n in names])
        self.assertEqual(ran, [("preflight", 0), ("start", 0), ("health", 0), ("op05", "unavailable: FileNotFoundError"),
                               ("shutdown", 0), (SP213_EXIT, 0)])


class StepTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.assembly = Path(self.tmp.name).resolve()
        for name in MEMBERS:
            (self.assembly / name).write_text("# synthetic " + name + "\n")
        (self.assembly / "package").mkdir()
        self.overrides = self.assembly / "package/local-overrides.sh"
        self.overrides.write_text("export LOCALNET_HEALTH_SECONDS=120\nexport LOCALNET_MAX_SECONDS=600\n")
        self.manifest = self.assembly / "manifest.json"
        self.manifest.write_text("{}")
        self.seal()

    def seal(self):
        inventory = self.assembly / "ordinary-runtime.sha256"
        inventory.write_text("".join(hashlib.sha256((self.assembly / n).read_bytes()).hexdigest() + "  " + n + "\n"
                                     for n in MEMBERS))
        self.man = {"ordinary_runtime_sha256": hashlib.sha256(inventory.read_bytes()).hexdigest(),
                    "operator_env": {"LOCAL_OVERRIDES": str(self.overrides)}}

    def test_step_runs_the_sealed_procedure_inside_the_runtime_limit(self):
        out = self.assembly / "work/out"
        step = sp213_step("op05", self.man, self.manifest, "d" * 64, out, "/usr/bin/python3")
        self.assertEqual(step, {"name": "op05", "cwd": str(self.assembly), "timeout": 600,
                                "argv": ["/usr/bin/python3", "-I", "-B", str(self.assembly / "restart_procedure.py"),
                                         "op05", str(self.assembly), "d" * 64, str(out / "op05")]})
        self.assertEqual(native_runtime_seconds(self.overrides), 600)

    def test_exit_step_checks_after_shutdown_with_its_own_bound(self):
        out = self.assembly / "work/out"
        step = sp213_step(SP213_EXIT, self.man, self.manifest, "d" * 64, out, "/usr/bin/python3")
        self.assertEqual(step, {"name": SP213_EXIT, "cwd": str(self.assembly), "timeout": 30,
                                "argv": ["/usr/bin/python3", "-I", "-B", str(self.assembly / "restart_procedure.py"),
                                         "exit", str(self.assembly), "d" * 64, str(out / SP213_EXIT)]})

    def test_composed_step_runs_the_sealed_composed_entry(self):
        out = self.assembly / "work/out"
        step = sp213_step("composed", self.man, self.manifest, "d" * 64, out, "/usr/bin/python3")
        self.assertEqual(step, {"name": "composed", "cwd": str(self.assembly), "timeout": 600,
                                "argv": ["/usr/bin/python3", "-I", "-B", str(self.assembly / "composed_fault.py"),
                                         "composed", str(self.assembly), "d" * 64, str(out / "composed")]})
        # composed_fault.py imports restart_procedure.py and role_restart.py: each must be the sealed copy.
        for name in MEMBERS:
            self.seal()
            (self.assembly / name).write_text("# changed\n")
            with self.subTest(name), self.assertRaises(SystemExit) as ctx:
                sp213_step("composed", self.man, self.manifest, "d" * 64, out, "/usr/bin/python3")
            self.assertIn(name + " is not the sealed copy", str(ctx.exception))
            (self.assembly / name).write_text("# synthetic " + name + "\n")
        # composed_fault.py absent from the inventory: refused.
        inventory = self.assembly / "ordinary-runtime.sha256"
        inventory.write_text("".join(hashlib.sha256((self.assembly / n).read_bytes()).hexdigest() + "  " + n + "\n"
                                     for n in ("restart_procedure.py", "role_restart.py")))
        self.man["ordinary_runtime_sha256"] = hashlib.sha256(inventory.read_bytes()).hexdigest()
        with self.assertRaises(SystemExit) as ctx:
            sp213_step("composed", self.man, self.manifest, "d" * 64, out, "/usr/bin/python3")
        self.assertIn("composed_fault.py is not the sealed copy", str(ctx.exception))

    def test_unsealed_procedure_or_limit_is_refused(self):
        for name in ("restart_procedure.py", "role_restart.py"):
            self.seal()
            (self.assembly / name).write_text("# changed\n")
            with self.subTest(name), self.assertRaises(SystemExit) as ctx:
                sp213_step("op05", self.man, self.manifest, "d" * 64, self.assembly, "/usr/bin/python3")
            self.assertIn(name + " is not the sealed copy", str(ctx.exception))
            (self.assembly / name).write_text("# synthetic " + name + "\n")
        self.seal()
        self.man["ordinary_runtime_sha256"] = "0" * 64
        with self.assertRaises(SystemExit):
            sp213_step("op05", self.man, self.manifest, "d" * 64, self.assembly, "/usr/bin/python3")
        # F34-04: the sealed inventory must be complete "<sha256>  <name>" records, each name once.
        for name, change in (("no final newline", lambda raw: raw[:-1]), ("empty", lambda raw: b""),
                             ("a name twice", lambda raw: raw + raw.split(b"\n")[0] + b"\n"),
                             ("short hash", lambda raw: raw[1:]), ("one space", lambda raw: raw.replace(b"  ", b" ", 1)),
                             ("blank line", lambda raw: raw + b"\n"), ("upper-case hash", lambda raw: raw.upper())):
            self.seal()
            inventory = self.assembly / "ordinary-runtime.sha256"
            raw = change(inventory.read_bytes())
            inventory.write_bytes(raw)
            self.man["ordinary_runtime_sha256"] = hashlib.sha256(raw).hexdigest()
            with self.subTest(name), self.assertRaisesRegex(SystemExit, "not complete sha256 records"):
                sp213_step("op05", self.man, self.manifest, "d" * 64, self.assembly, "/usr/bin/python3")
        self.seal()
        for text in ("", "export LOCALNET_MAX_SECONDS=601\n", "export LOCALNET_MAX_SECONDS=60\n" * 2):
            self.overrides.write_text(text)
            with self.subTest(text=text), self.assertRaises(SystemExit):
                native_runtime_seconds(self.overrides)


STAT = "%d (a) b) S %d " + " ".join(["0"] * 17) + " 77 " + " ".join(["0"] * 30) + "\n"


class StrictProcTests(unittest.TestCase):
    """F34-04: the launcher and its embedded probes read complete /proc records only."""

    def test_the_host_records_are_complete(self):
        for pid in (os.getpid(), os.getppid()):
            fields = lsv.proc_stat(Path("/proc/%d/stat" % pid).read_text(), pid)
            self.assertEqual(len(fields), 50)
            lsv.proc_cmdline(Path("/proc/%d/cmdline" % pid).read_bytes())
            lsv.proc_status(Path("/proc/%d/status" % pid).read_text())
        lsv.proc_mounts(Path("/proc/self/mountinfo").read_text())
        lsv.proc_id_map(Path("/proc/self/uid_map").read_text())
        for name in ("tcp", "tcp6", "udp", "udp6"):
            lsv.proc_net_rows(name, Path("/proc/net", name).read_text())

    def test_every_incomplete_record_refuses(self):
        full = STAT % (9, 1)
        self.assertEqual(lsv.proc_stat(full, 9)[1], "1")
        for text in (full[:-1], full[:50] + "\n", STAT % (8, 1), full.replace(") S", ")S"), full[:-1] + " 0\n",
                     full.replace(" 77 ", " 7x "), full.replace(") S", ") 5"), ""):
            with self.subTest(stat=text[-30:]), self.assertRaises(ValueError):
                lsv.proc_stat(text, 9)
        self.assertEqual(lsv.proc_cmdline(b"a\0b\0"), [b"a", b"b"])
        self.assertEqual(lsv.proc_cmdline(b""), [])
        with self.assertRaises(ValueError):
            lsv.proc_cmdline(b"a\0b")
        self.assertEqual(lsv.proc_id_map("0 1000 1\n"), [(0, 1000, 1)])
        for text in ("0 1000 1", "0 1000\n", "0 x 1\n", "\n", ""):
            with self.subTest(id_map=text), self.assertRaises(ValueError):
                lsv.proc_id_map(text)
        self.assertEqual(lsv.proc_status("Name:\tx\nUid:\t1\t1\t1\t1\n")["Uid"], "1\t1\t1\t1")
        for text in ("Name:\tx", "Name:\tx\nUid 1\n", "Name:\tx\nName:\ty\n", ""):
            with self.subTest(status=text), self.assertRaises(ValueError):
                lsv.proc_status(text)
        mount = "22 1 0:21 / /proc rw,nosuid shared:5 - proc proc rw\n"
        self.assertEqual(lsv.proc_mounts(mount)[0][4], "/proc")
        for text in (mount[:-1], "22 1 0:21 / /proc rw\n", mount.replace(" - ", " x "), ""):
            with self.subTest(mounts=text), self.assertRaises(ValueError):
                lsv.proc_mounts(text)
        head = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        row = "   0: 0100007F:2710 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1 1 0 100 0 0 10 0\n"
        self.assertEqual(len(lsv.proc_net_rows("tcp", head + row)), 1)
        for name, text in (("tcp", head + row[:-1]), ("tcp", row), ("tcp", head + row[:40] + "\n"), ("tcp6", head + row),
                           ("udp", head + row), ("tcp", "")):
            with self.subTest(net=name), self.assertRaises(ValueError):
                lsv.proc_net_rows(name, text)

    def test_embedded_probes_carry_the_strict_readers(self):
        for script in (lsv.LISTENERS, lsv.TERMUI_READ, lsv.CHECKER):
            self.assertTrue(script.startswith(lsv.STRICT_PROC))
            compile(script, "<probe>", "exec")
        self.assertNotIn("splitlines()[1:]", lsv.LISTENERS)

    def test_descends_only_through_complete_records(self):
        stats = {5: STAT % (5, 4), 4: STAT % (4, 3), 3: STAT % (3, 1)}
        real = Path.read_text
        def read(path, *args, **kwargs):
            parts = path.parts
            if parts[:2] == ("/", "proc") and parts[-1] == "stat":
                pid = int(parts[2])
                if pid not in stats:
                    raise FileNotFoundError(path)
                return stats[pid]
            return real(path, *args, **kwargs)
        with mock.patch.object(Path, "read_text", read):
            self.assertTrue(lsv.descends(5, 3))
            self.assertFalse(lsv.descends(5, 2))
            for broken in ((STAT % (4, 3))[:-1], (STAT % (4, 3))[:40] + "\n", STAT % (7, 3)):
                stats[4] = broken
                with self.subTest(broken=broken[-20:]):
                    self.assertFalse(lsv.descends(5, 3))

    def runs_termui(self):
        prefix = lsv.TERMUI_READ.split("for attempt in range(10):")[0]
        namespace = {}
        with mock.patch.object(sys, "argv", ["probe", "/sock", "127.0.0.1:10001"]):
            exec(prefix, namespace)
        return namespace["runs_termui"]

    def test_termui_pane_match_needs_one_complete_row_and_a_complete_command_line(self):
        runs = self.runs_termui()
        good = b"./termui\x00--address\x00127.0.0.1:10001\x00"
        def cmdline(raw):
            opener = mock.mock_open(read_data=raw)
            return mock.patch("builtins.open", opener)
        with cmdline(good):
            self.assertTrue(runs("timeout 123\n"))
            for listing in ("timeout 123", "timeout 123\ntimeout 124\n", "\ntimeout 123\n", "bash 123\n",
                            "timeout x\n", ""):
                with self.subTest(listing=listing):
                    self.assertFalse(runs(listing))
        for raw in (good[:-1], b"./termui\x00--address\x00127.0.0.1:1000"):
            with self.subTest(raw=raw), cmdline(raw):
                self.assertFalse(runs("timeout 123\n"))


if __name__ == "__main__":
    unittest.main()
