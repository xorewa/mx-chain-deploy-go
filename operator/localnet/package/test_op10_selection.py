"""Offline OP-10 selection and evidence checks; no session is launched."""
import copy
import importlib.machinery
import importlib.util
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import unittest
from unittest.mock import patch

import test_package as fixtures
import test_reassignment_receipt as receipt_fixtures
from test_native_vm_artifacts import fixture_artifacts
from test_public_receipts import fixture_receipts, populate_fixture_members

HERE = fixtures.HERE
sys.path.insert(0, str(HERE.parent))
import launch_startup_view as view


class OP10Tests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.PackageTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        f = self.fixture
        self.root, self.pkg, self.cfg = f.root, f.pkg, f.cfg
        fixture_artifacts(self.root / "fixture-modules", self.pkg / "native-vm")
        f.config_fixture()
        populate_fixture_members(self.pkg)
        for name in ("initial-programme.bin", "deployment-identity.bin"):
            (self.cfg / name).write_bytes(b"isolated fixture")
        for name in ("node/node", "node/termui", "seednode/seednode", "proxy/proxy", "filegen/filegen"):
            p = self.pkg / name
            p.parent.mkdir(exist_ok=True)
            p.write_bytes(b"fixture")
        src = self.root / "sources.json"
        src.write_text(json.dumps({x: {"commit": "a"*40, "tree": "b"*40} for x in ("node", "deploy", "proxy", "material")}))
        for name in ("monitor.py", "monitor.sh"):
            shutil.copy2(HERE / "templates" / name, self.root / name)
        (self.cfg / "nodesSetup.json").write_text(json.dumps({"startTime": 1500000001}))
        result = fixtures.run("make-profile.py", self.pkg, src)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.manifest = self.root / "manifest.json"

    def seal(self, mode=None, **extra):
        env = dict(os.environ, DRWA_SP2_13_PROCEDURES="op10", DRWA_SP2_13_OP05_PART="",
                   DRWA_ORDINARY_TRANSACTIONS="0", DRWA_LIFECYCLE_PROOF="0",
                   DRWA_NATIVE_HISTORY_BYTES="8388608", DRWA_NATIVE_HISTORY_ENTRIES="32768") | extra
        return subprocess.run([sys.executable, str(HERE / "seal-package.py"), str(self.root), str(self.root), *([mode] if mode else [])],
                              env=env, capture_output=True, text=True)

    def selected(self):
        result = self.seal()
        self.assertEqual(result.returncode, 0, result.stderr)
        raw = self.manifest.read_bytes()
        return json.loads(raw), hashlib.sha256(raw).hexdigest()

    def test_seal_selects_passive_receipt_without_other_bounds(self):
        man, digest = self.selected()
        self.assertEqual(man["sp2_13_procedures"], ["op10"])
        self.assertEqual(man["sp2_13_op10"]["status"], "REQUIRED_AT_LAUNCH")
        self.assertEqual(man["sp2_13_op10"]["observations"], [
            "Verify backups/history/identity against the accepted trust inputs before any use.",
            "Use only the supported and qualified restart/import/checkpoint/reassignment path.",
            "permanent membership, source/shard/nonce/accounting and holder decisions",
            "live replay/ACK state, restrictions/fences, active/pending release and profile semantics",
            "pricing/funding, pending effects and terminal commitments",
            "consistency across the selected node/VM/storage/configuration graph; backup checksum alone is insufficient",
            "supported fixed-topology reassignment and exact old/current/target authority and CEB generations",
            "no unapproved shard split/merge or arbitrary supply-origin relocation",
            "no recycled permanent slots, deleted effects, time-derived ACKs or manufactured empty position roots",
            "actual continuation and observer accuracy before affected service resumes",
            "three execution shards plus metachain, seednode, observers, proxy and TermUI visibility with raw evidence",
            "one loopback launch, no public network, no storage wipe or nonce reset",
        ])
        for key in ("sp2_13_bounds", "sp2_13_op05_roles", "sp2_13_composed_bounds", "ordinary_runtime_sha256"):
            self.assertNotIn(key, man)
        self.assertEqual(view.session_phases(man, "session"),
                         ["preflight", "gascheck", "start", "health", "status", "op10", "shutdown"])
        result = fixtures.run("seal-op10.tmpl", self.root, digest)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["status"], "STATIC-SELECTION-ONLY-UNADMITTED")
        # Execute only the pure public receipt checker against an offline fixture.
        _, _, rows = receipt_fixtures.ReceiptTests().inputs()
        health = self.root / "health.stdout"
        health.write_bytes(b"native health text\n" + b"\n".join(json.dumps(row).encode() for row in rows))
        step = view.op10_step(man, self.manifest, digest, self.root, sys.executable)
        self.assertEqual(step["timeout"], man["operator_argv"]["health"]["timeout_seconds"])
        result = subprocess.run(step["argv"], capture_output=True, cwd=step["cwd"])
        self.assertEqual(result.returncode, 0, result.stderr)
        parsed = json.loads(result.stdout)
        self.assertEqual(parsed["receipt"]["status"], "PASS")
        self.assertEqual(parsed["other_op10_observations"], "REQUIRED_AT_LAUNCH")
        self.assertEqual(parsed["required_observations"], man["sp2_13_op10"]["observations"])
        self.assertEqual(parsed["health_stdout_sha256"], hashlib.sha256(health.read_bytes()).hexdigest())
        health.write_text("{}\n")
        self.assertNotEqual(subprocess.run(step["argv"], capture_output=True).returncode, 0)
        health.write_bytes(b"\n".join(json.dumps(row).encode() for row in rows))
        # A changed member after plan construction is also refused by the
        # offline checker itself.
        path = self.root / "op10-receipt/reassignment_receipt.py"
        before = path.read_bytes()
        path.write_bytes(before + b"\n")
        self.assertNotEqual(subprocess.run(step["argv"], capture_output=True).returncode, 0)
        path.write_bytes(before)
        original = self.manifest.read_bytes()
        self.manifest.write_bytes(original + b" ")
        refused = subprocess.run(step["argv"], capture_output=True)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn(b"OP-10 refused: manifest digest differs", refused.stderr)
        self.manifest.write_bytes(original)

    def test_trust_observations_required_and_ordered_at_each_boundary(self):
        man, digest = self.selected()
        observations = man["sp2_13_op10"]["observations"]
        self.assertEqual(observations[:2], [
            "Verify backups/history/identity against the accepted trust inputs before any use.",
            "Use only the supported and qualified restart/import/checkpoint/reassignment path.",
        ])
        _, _, rows = receipt_fixtures.ReceiptTests().inputs()
        (self.root / "health.stdout").write_bytes(b"\n".join(json.dumps(row).encode() for row in rows))
        step = view.op10_step(man, self.manifest, digest, self.root, sys.executable)
        for label, altered, status in (
            ("missing trust verification", observations[1:], "REQUIRED_AT_LAUNCH"),
            ("missing supported path", observations[:1] + observations[2:], "REQUIRED_AT_LAUNCH"),
            ("trust verification after use", [observations[1], observations[0], *observations[2:]], "REQUIRED_AT_LAUNCH"),
            ("premature pass", observations, "PASS"),
        ):
            with self.subTest(label=label):
                changed = copy.deepcopy(man)
                changed["sp2_13_op10"]["observations"] = altered
                changed["sp2_13_op10"]["status"] = status
                raw = json.dumps(changed).encode()
                self.manifest.write_bytes(raw)
                changed_digest = hashlib.sha256(raw).hexdigest()
                with self.assertRaisesRegex(SystemExit, "OP-10 refused: required observations"):
                    view.session_phases(changed, "session")
                sealed = fixtures.run("seal-op10.tmpl", self.root, changed_digest)
                self.assertNotEqual(sealed.returncode, 0)
                self.assertIn(b"OP-10 refused: required observations", sealed.stderr)
                # A self-consistent digest alone must not make a changed
                # observation selection acceptable to the detached checker.
                argv = [changed_digest if arg == digest else arg for arg in step["argv"]]
                result = subprocess.run(argv, capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b"OP-10 refused: required observations differ", result.stderr)

    def test_staged_seal_preserves_unadmitted_status_and_exact_receipt(self):
        man, digest = self.selected()
        fixture_receipts(self.root, man)
        staged = fixtures.load("staged_window_op10", "staged-window.py")
        record = staged.seal_record(self.root)
        self.assertEqual(record["status"], "SEALED-ONLY-UNADMITTED")
        self.assertEqual(record["manifest_sha256"], digest)
        path = self.root / "op10-receipt/reassignment_receipt.py"
        original = path.read_bytes()
        path.write_bytes(original + b"\n")
        with self.assertRaises(SystemExit):
            staged.seal_record(self.root)
        path.write_bytes(original)
        self.assertEqual(staged.seal_record(self.root), record)

    def test_template_refuses_self_consistent_noncanonical_source_and_role_census(self):
        man, digest = self.selected()
        loader = importlib.machinery.SourceFileLoader("seal_op10_test", str(HERE / "seal-op10.tmpl"))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        template = importlib.util.module_from_spec(spec)
        loader.exec_module(template)
        with patch.object(template, "session_phases", return_value=["shutdown"]):
            with self.assertRaisesRegex(ValueError, "phase selection differs"):
                template.review(self.root, digest)
        p = self.root / "op10-receipt/reassignment_receipt.py"
        original = p.read_bytes()
        p.write_bytes(original + b"\n")
        altered = copy.deepcopy(man)
        altered["sp2_13_op10"]["receipt_sha256"] = hashlib.sha256(p.read_bytes()).hexdigest()
        raw = json.dumps(altered).encode()
        self.manifest.write_bytes(raw)
        self.assertNotEqual(fixtures.run("seal-op10.tmpl", self.root, hashlib.sha256(raw).hexdigest()).returncode, 0)
        p.write_bytes(original)
        altered = copy.deepcopy(man)
        altered["roles"].pop()
        raw = json.dumps(altered).encode()
        self.manifest.write_bytes(raw)
        self.assertNotEqual(fixtures.run("seal-op10.tmpl", self.root, hashlib.sha256(raw).hexdigest()).returncode, 0)

    def test_producer_refuses_noncanonical_monitor_before_sealing(self):
        p = self.root / "monitor.py"
        p.write_bytes(p.read_bytes() + b"\n")
        self.assertNotEqual(self.seal().returncode, 0)
        self.assertFalse(self.manifest.exists())

    def test_producer_refuses_unknown_and_other_runtime_selections(self):
        for extra in ({"DRWA_SP2_13_PROCEDURES": "op11"}, {"DRWA_SP2_13_OP05_PART": "1"},
                      {"DRWA_SP2_13_OP05_PART": " "}, {"DRWA_ORDINARY_TRANSACTIONS": "1"},
                      {"DRWA_LIFECYCLE_PROOF": "1"}):
            with self.subTest(extra=extra):
                self.assertNotEqual(self.seal(**extra).returncode, 0)
                self.assertFalse(self.manifest.exists())
        self.assertNotEqual(self.seal(mode="--d16-qualification").returncode, 0)
        self.assertFalse(self.manifest.exists())
        for name in ("ordinary-runtime.sha256", "lifecycle-runtime.sha256"):
            p = self.root / name
            p.write_text("fixture")
            self.assertNotEqual(self.seal().returncode, 0)
            self.assertFalse(self.manifest.exists())
            p.unlink()

    def test_seal_refuses_op10_d16_mode_with_specific_reason(self):
        result = self.seal(mode="--d16-qualification")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("OP-10 passive selection refuses", result.stderr)
        self.assertFalse(self.manifest.exists())

    def test_seal_refuses_dangling_runtime_inventory(self):
        for name in ("ordinary-runtime.sha256", "lifecycle-runtime.sha256"):
            with self.subTest(name=name):
                path = self.root / name
                path.symlink_to("missing-inventory")
                try:
                    self.assertTrue(path.is_symlink())
                    self.assertFalse(path.exists())
                    result = self.seal()
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("OP-10 passive selection refuses", result.stderr)
                    self.assertFalse(self.manifest.exists())
                finally:
                    path.unlink()

    def test_seal_refuses_changed_monitor_shell(self):
        path = self.root / "monitor.sh"
        path.write_bytes(path.read_bytes() + b"\n")
        result = self.seal()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("OP-10 monitor differs from selected source", result.stderr)
        self.assertFalse(self.manifest.exists())

    def test_launcher_refuses_mixed_op10_without_record(self):
        man, _ = self.selected()
        del man["sp2_13_op10"]
        for listed in (["op10", "op05"], ["composed", "op10"]):
            with self.subTest(listed=listed):
                changed = dict(man, sp2_13_procedures=listed)
                with self.assertRaisesRegex(SystemExit, "OP-10 refused: selection must be exclusive"):
                    view.op10_selection(changed)

    def test_launcher_refuses_extra_op10_record_key(self):
        man, _ = self.selected()
        changed = dict(man, sp2_13_op10=dict(man["sp2_13_op10"], extra="x"))
        with self.assertRaisesRegex(SystemExit, "OP-10 refused: required observations or receipt binding differ"):
            view.op10_selection(changed)

    def test_launcher_refuses_dangling_runtime_inventory(self):
        man, _ = self.selected()
        for name in ("ordinary-runtime.sha256", "lifecycle-runtime.sha256"):
            with self.subTest(name=name):
                path = self.root / name
                path.symlink_to("missing-inventory")
                try:
                    self.assertTrue(path.is_symlink())
                    self.assertFalse(path.exists())
                    with self.assertRaisesRegex(SystemExit, "OP-10 refused: other runtime inventory present"):
                        view.op10_receipt_members(man, self.root)
                finally:
                    path.unlink()
        self.assertEqual(view.op10_receipt_members(man, self.root), self.root / "op10-receipt")

    def test_launcher_refuses_mixed_unselected_or_incomplete_observations(self):
        man, _ = self.selected()
        for key in ("sp2_13_bounds", "sp2_13_op05_roles", "sp2_13_composed_bounds",
                    "ordinary_runtime_sha256", "lifecycle_runtime_sha256", "node_build_selection"):
            with self.subTest(key=key), self.assertRaises(SystemExit):
                view.session_phases(dict(man, **{key: {}}), "session")
        for listed in (["op10", "op05"], ["composed", "op10"], ["op10", "op10"], ["op11"], None):
            with self.subTest(listed=listed), self.assertRaises(SystemExit):
                view.session_phases(dict(man, sp2_13_procedures=listed), "session")
        for record in (None, {}, dict(man["sp2_13_op10"], status="PASS"),
                       dict(man["sp2_13_op10"], observations=[]),
                       dict(man["sp2_13_op10"], receipt_sha256="bad")):
            with self.subTest(record=record), self.assertRaises(SystemExit):
                view.session_phases(dict(man, sp2_13_op10=record), "session")
        with self.assertRaises(SystemExit):
            view.op10_receipt_members({}, self.root)

    def test_static_receipt_members_are_exact(self):
        man, digest = self.selected()
        for name in ("op10-receipt/reassignment_receipt.py", "op10-receipt/templates/monitor.py", "monitor.py", "monitor.sh"):
            p = self.root / name
            raw = p.read_bytes()
            p.write_bytes(raw + b"\n")
            with self.assertRaises(SystemExit):
                view.op10_receipt_members(man, self.root)
            self.assertNotEqual(fixtures.run("seal-op10.tmpl", self.root, digest).returncode, 0)
            p.write_bytes(raw)
        self.assertNotEqual(fixtures.run("seal-op10.tmpl", self.root, "0"*64).returncode, 0)
        for name in ("ordinary-runtime.sha256", "lifecycle-runtime.sha256"):
            p = self.root / name
            p.write_text("fixture")
            with self.assertRaises(SystemExit):
                view.op10_receipt_members(man, self.root)
            p.unlink()
        directory = self.root / "op10-receipt/templates"
        moved_dir = self.root / "other-templates"
        directory.rename(moved_dir)
        directory.symlink_to(moved_dir, target_is_directory=True)
        with self.assertRaises(SystemExit):
            view.op10_receipt_members(man, self.root)
        directory.unlink()
        moved_dir.rename(directory)
        p = self.root / "op10-receipt/reassignment_receipt.py"
        moved = self.root / "other.py"
        p.rename(moved)
        p.symlink_to(moved)
        with self.assertRaises(SystemExit):
            view.op10_receipt_members(man, self.root)


class PrepareOP10Tests(unittest.TestCase):
    def test_prepare_refuses_op10_d16_seventh_operand(self):
        base = {"PATH": "/usr/bin:/bin", "DRWA_SP2_13_PROCEDURES": "op10"}
        result = subprocess.run(["bash", str(HERE / "prepare.sh"), *["/nonexistent"]*6,
                                 "--d16-qualification"],
                                env=base, capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn("OP-10 passive selection refuses", result.stderr)

    def test_prepare_refuses_other_modes_before_operands(self):
        base = {"PATH": "/usr/bin:/bin", "DRWA_SP2_13_PROCEDURES": "op10"}
        for extra in ({"DRWA_ORDINARY_TRANSACTIONS": "1"}, {"DRWA_LIFECYCLE_PROOF": "1"},
                      {"DRWA_SP2_13_OP05_PART": "1"}):
            result = subprocess.run(["bash", str(HERE / "prepare.sh"), *["/nonexistent"]*6],
                                    env=base | extra, capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn("OP-10 passive selection refuses", result.stderr)
        result = subprocess.run(["bash", str(HERE / "prepare.sh"), *["/nonexistent"]*6],
                                env=base, capture_output=True, text=True)
        self.assertNotIn("SP2-13", result.stderr)
        self.assertNotIn("OP-10", result.stderr)
