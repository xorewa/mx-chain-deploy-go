"""Offline: prepare.sh's OP01 four-step path accepts exactly the selected signed Node.

The four-step guards run in prepare.sh's own order with the reviewed test inputs. Only two digests are stubbed: the F5
seal receipt and the Go toolchain binary, whose real bytes are not test data; every comparison is prepare.sh's own.
The run stops at the F5 builder signature (no builder repository), after the Node guard. Nothing is built or started."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from test_package import HERE, load

DATA = HERE / "testdata/op01-r1"
R55 = "095c1e2cf16ea12fc1e31e754fa35ed22ec96d04"
R55_TREE = "a7370acf6685df1f11c7b904c46b1c919e0ec4bb"
SELECTED = json.loads((HERE / "node-pin.json").read_text())["commit"]
R49 = "8fc4787aa65859ea1ecdd56529a3898854da8f7d"
R49_TREE = "e29e2f09115cf3ca80269e342a5427d9ff3ee334"
F5_SEAL = "cea4bf4c38c39d501714d478fbaf87c3a524ee643e2fd7edac1d8df1d6e6cbe2"
GO_BIN = "95499375c24b610cdc9e3684cec920174ec4c4f3f66d35b4332107f0f7d3d27d"
NODE_REFUSED = "OP01 selected Node or reviewed A1 provenance differs"
PAST_NODE = "F5 builder signature differs"


class SelectedPrepareGuardTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        material = self.root / "material"
        material.mkdir()
        shutil.copyfile(DATA / "f5-public-manifest.json", material / "programme2-public-manifest.json")
        (material / "programme2-material-seal.json").write_bytes(b"isolated test fixture")
        (self.root / "builder/.git").mkdir(parents=True)
        (self.root / "go").write_bytes(b"isolated test fixture")
        stubs = self.root / "bin"
        stubs.mkdir()
        real = shutil.which("sha256sum")
        (stubs / "sha256sum").write_text(
            "#!/bin/bash\nfor f in \"$@\"; do case \"$f\" in\n"
            f" {material / 'programme2-material-seal.json'}) echo '{F5_SEAL}  '\"$f\";;\n"
            f" {self.root / 'go'}) echo '{GO_BIN}  '\"$f\";;\n"
            f" *) {real} \"$f\";;\nesac; done\n")
        (stubs / "sha256sum").chmod(0o700)
        self.material, self.stubs = material, stubs

    def signed_builder(self):
        """A git stub that reports the F5 builder commit signed, to reach the guards after it."""
        real = shutil.which("git")
        (self.stubs / "git").write_text(
            "#!/bin/bash\nif [[ \"$*\" == *'--format=%G?'* ]]; then echo G; exit 0; fi\n"
            f"exec {real} \"$@\"\n")
        (self.stubs / "git").chmod(0o700)

    def prepare(self, node, script=HERE / "prepare.sh", **extra):
        env = {k: v for k, v in os.environ.items() if not k.startswith("DRWA_")}
        env.update(PATH=str(self.stubs) + os.pathsep + env["PATH"],
                   DRWA_P7_OP01_FOUR_STEP="1", DRWA_P7_NATIVE_RUNNER="1",
                   DRWA_SELECTED_PROFILE_INPUT=str(DATA / "selected-profile.json"),
                   DRWA_SELECTED_PROFILE_SHA256="cb7056bf4d5a61248cd548176f478c659ff31dec825d1a2a076c38c1bfc9b69c",
                   DRWA_P7_OP01_BASE_INPUT=str(DATA / "round47-base-profile.json"),
                   DRWA_P7_OP01_BASE_SHA256="446cfa4327cbe10ff6591b39563da4e76cd8d9e09d9a4af3773cd5fe6fd95489",
                   DRWA_P7_OP01_GENESIS_APPOINTMENT=str(DATA / "initial-programme.bin"),
                   DRWA_P7_OP01_GENESIS_APPOINTMENT_SHA256=(
                       "b94947e31e64bc753360eac3ba7cd63fe991a229f7b232331bed5df6606ca908"),
                   DRWA_P7_F5_MATERIAL_DIR=str(self.material),
                   DRWA_P7_F5_R1_SELECTION_INPUT=str(DATA / "r1-selection.json"),
                   DRWA_P7_PROCEDURES_TAR=str(self.root / "procedures.tar"),
                   DRWA_P7_F5_BUILDER_REPO=str(self.root / "builder"),
                   DRWA_P7_GO_BIN=str(self.root / "go"),
                   DRWA_P7_OP01_EXPECTED_NODE_COMMIT=node, **extra)
        return subprocess.run(["bash", str(script), *["/nonexistent"] * 6], capture_output=True, text=True, env=env)

    def test_selected_node_passes_the_node_guard(self):
        r = self.prepare(SELECTED)
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertNotIn(NODE_REFUSED, r.stderr)
        self.assertNotIn("unbound variable", r.stderr)
        self.assertIn(PAST_NODE, r.stderr)

    def test_every_other_node_is_refused(self):
        # One changed last character; "e" itself when the pin ends in another character (a pin ending in "e"
        # would otherwise make this case the selected Node).
        changed = SELECTED[:-1] + ("e" if SELECTED[-1] != "e" else "f")
        self.assertNotEqual(changed, SELECTED)
        for node in (R49, R55, "0" * 40, changed, SELECTED.upper(), SELECTED + "0", "", "*"):
            with self.subTest(node=node):
                r = self.prepare(node)
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn(NODE_REFUSED, r.stderr)
                self.assertNotIn(PAST_NODE, r.stderr)

    def test_a1_selection_of_another_node_is_refused(self):
        # prepare.sh reads the reviewed A1 selection beside itself: a copy beside a copy of prepare.sh.
        for commit in (R49, "0" * 40):
            with self.subTest(selection_node=commit):
                folder = self.root / ("copy-" + commit[:8])
                folder.mkdir()
                shutil.copyfile(HERE / "prepare.sh", folder / "prepare.sh")
                text = (HERE / "A1_GENESIS_CREDITS.json").read_text()
                self.assertEqual(text.count(f'"node_commit": "{R55}"'), 1)
                (folder / "A1_GENESIS_CREDITS.json").write_text(
                    text.replace(f'"node_commit": "{R55}"', f'"node_commit": "{commit}"'))
                r = self.prepare(SELECTED, folder / "prepare.sh")
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn(NODE_REFUSED, r.stderr)

    def test_op01_genesis_is_an_explicit_selection(self):
        self.signed_builder()
        past = "P7 procedures require a regular pinned archive"
        r = self.prepare(SELECTED, DRWA_P7_OP01_GENESIS_START="1797546600")
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn(past, r.stderr)
        for selected in (None, "", "0", "179754660", "01797546600", "1797546600.5", "now", "17975466000"):
            with self.subTest(genesis=selected):
                extra = {} if selected is None else {"DRWA_P7_OP01_GENESIS_START": selected}
                r = self.prepare(SELECTED, **extra)
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("OP01 requires an explicit selected genesis clock", r.stderr)
                self.assertNotIn(past, r.stderr)

    def test_genesis_selection_requires_the_four_step_selector(self):
        env = {k: v for k, v in os.environ.items() if not k.startswith("DRWA_")}
        env["DRWA_P7_OP01_GENESIS_START"] = "1797546600"
        r = subprocess.run(["bash", str(HERE / "prepare.sh"), *["/nonexistent"] * 6], capture_output=True, text=True,
                           env=env)
        self.assertEqual(r.returncode, 2)
        self.assertIn("OP01 inputs require four-step selector", r.stderr)

    def test_reviewed_a1_selection_is_the_round55_node(self):
        selection = json.loads((HERE / "A1_GENESIS_CREDITS.json").read_bytes())
        self.assertEqual((selection["node_commit"], selection["node_tree"]), (R55, R55_TREE))


class Round55A1CreditTests(unittest.TestCase):
    credits = load("a1_genesis_credits_r55", "a1-genesis-credits.py")

    def test_installer_pins_the_round55_selection(self):
        raw = (HERE / "A1_GENESIS_CREDITS.json").read_bytes()
        self.assertEqual(self.credits.SELECTION_SHA, hashlib.sha256(raw).hexdigest())
        self.assertEqual((self.credits.NODE, self.credits.TREE), (R55, R55_TREE))

    def test_installer_refuses_the_round49_selection(self):
        raw = (HERE / "A1_GENESIS_CREDITS.json").read_text()
        r49 = raw.replace(R55, R49).replace(R55_TREE, R49_TREE).encode()
        f5 = (DATA / "f5-public-manifest.json").read_bytes()
        with self.assertRaisesRegex(ValueError, "A1 admitted public input differs"):
            self.credits.install(b"[]", r49, f5)


if __name__ == "__main__":
    unittest.main()
