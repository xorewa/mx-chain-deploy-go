"""Offline F5 selector boundary tests; private test bytes are inert fixtures."""
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
DATA = HERE / "testdata/op01-r1"
SCRIPT = HERE / "p7-op01-select-f5.py"
spec = importlib.util.spec_from_file_location("p7_op01_select_f5", SCRIPT)
selector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(selector)


class F5SelectorTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.material = root / "sealed-f5"
        self.material.mkdir(mode=0o700)
        for name, data in (
            ("programme2-public-manifest.json", (DATA / "f5-public-manifest.json").read_bytes()),
            ("programme2-material-seal.json", b"INERT TEST SEAL; NOT F5 MATERIAL"),
            ("programme2-private-material.json", b"INERT TEST BYTES; NOT F5 MATERIAL"),
        ):
            p = self.material / name
            p.write_bytes(data)
            p.chmod(0o600)
        self.verifier = root / "verifier"
        self.verifier.write_text("#!/bin/sh\nexit 0\n")
        self.verifier.chmod(0o700)
        self.selection = DATA / "r1-selection.json"
        self.g6 = root / "initial-programme.bin"
        self.profile = root / "drwa-synthetic-inputs.json"
        result = subprocess.run([sys.executable, "-B", str(HERE / "p7-op01-build-proposal.py"),
                                 str(DATA / "f5-public-manifest.json"),
                                 str(DATA / "round47-base-profile.json"), str(root / "candidate")],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.g6.write_bytes((root / "candidate/PROPOSED_CONFIG/node/config/initial-programme.bin").read_bytes())
        self.profile.write_bytes((root / "candidate/PROPOSED_CONFIG/node/config/drwa-synthetic-inputs.json").read_bytes())
        self.cfg = root / "package/node/config"
        self.p7 = root / "package/p7"
        self.cfg.mkdir(parents=True)
        self.p7.mkdir()

    def select(self):
        with patch.object(selector, "SEAL_SHA", hashlib.sha256(
                (self.material / "programme2-material-seal.json").read_bytes()).hexdigest()):
            return selector.select(self.material, self.verifier, self.selection,
                                   self.g6, self.profile, self.cfg, self.p7)

    def test_exact_selection_copies_public_members_only(self):
        self.select()
        self.assertEqual(hashlib.sha256((self.cfg / "initial-programme.bin").read_bytes()).hexdigest(), selector.G6_SHA)
        self.assertEqual(hashlib.sha256((self.p7 / "op01-f5-public-manifest.json").read_bytes()).hexdigest(), selector.PUBLIC_SHA)
        self.assertEqual(hashlib.sha256((self.p7 / "op01-f5-r1-selection.json").read_bytes()).hexdigest(), selector.SELECTION_SHA)
        self.assertFalse((self.cfg.parent.parent / "synthetic-authority-private.json").exists())
        self.assertFalse((self.p7 / "programme2-private-material.json").exists())
        with self.assertRaisesRegex(selector.SelectionError, "destination already exists"):
            self.select()

    def test_failed_in_place_verifier_refuses_before_writing(self):
        self.verifier.write_text("#!/bin/sh\nexit 1\n")
        with self.assertRaisesRegex(selector.SelectionError, "in-place seal verification refused"):
            self.select()
        self.assertFalse((self.cfg / "initial-programme.bin").exists())

    def test_wrong_material_inventory_and_mode_refuse(self):
        private = self.material / "programme2-private-material.json"
        private.chmod(0o644)
        with self.assertRaisesRegex(selector.SelectionError, "private member type or mode"):
            self.select()
        private.chmod(0o600)
        (self.material / "extra").write_bytes(b"x")
        with self.assertRaisesRegex(selector.SelectionError, "member inventory"):
            self.select()

    def test_wrong_roster_or_signer_indices_refuse_even_if_rehashed(self):
        changed = json.loads(self.selection.read_text())
        changed["independent_proof_member_indices"] = [0, 1, 4]
        selection = self.material.parent / "changed-selection.json"
        selection.write_text(json.dumps(changed, sort_keys=True, indent=2) + "\n")
        self.selection = selection
        with patch.object(selector, "SELECTION_SHA", hashlib.sha256(selection.read_bytes()).hexdigest()):
            with self.assertRaisesRegex(selector.SelectionError, "actor, roster or proof-member"):
                self.select()
        self.assertFalse((self.cfg / "initial-programme.bin").exists())

    def test_changed_g6_profile_and_public_manifest_refuse(self):
        g6 = self.g6.read_bytes()
        self.g6.write_bytes(g6[:-1] + bytes([g6[-1] ^ 1]))
        with self.assertRaisesRegex(selector.SelectionError, "SHA-256 differs"):
            self.select()
        self.g6.write_bytes(g6)
        self.profile.write_bytes(self.profile.read_bytes().replace(b'"FileBytes": 4096', b'"FileBytes": 4095'))
        with self.assertRaisesRegex(selector.SelectionError, "SHA-256 differs"):
            self.select()
        public = self.material / "programme2-public-manifest.json"
        public.write_bytes(public.read_bytes() + b" ")
        with self.assertRaisesRegex(selector.SelectionError, "SHA-256 differs"):
            self.select()


if __name__ == "__main__":
    unittest.main()
