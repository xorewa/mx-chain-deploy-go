"""The selected material helper and ordinary SDK are distinct signed commits."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parent / "lifecycle/build-ordinary-runner.sh"
MATERIAL = "f75f3ad7fdbc0d517643837dd297da0f4c331a5e"
SDK = "9a30824361d7f7099c3ad27d97b5c998c726a977"


class SourceSelectionTests(unittest.TestCase):
    def test_sp218_selects_separate_signed_material_and_sdk(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "assembly").mkdir()
            (root / "repo").mkdir()
            tools = root / "tools"
            tools.mkdir()
            git = tools / "git"
            git.write_text("#!/bin/sh\n[ \"$3\" = show ] || exit 2\n"
                           "[ \"$4\" = -s ] || exit 2\n"
                           "[ \"$5\" = --format=%G? ] || exit 2\n"
                           "[ \"${MOCK_UNSIGNED:-0}\" = 0 ] && echo G || echo N\n")
            git.chmod(0o755)
            env = {**os.environ, "PATH": str(tools) + ":" + os.environ["PATH"],
                   "DRWA_SP218_SEGMENT": "ac-supply"}
            def select(commit, extra=None):
                return subprocess.run(["bash", str(SCRIPT), str(root / "assembly"),
                                       str(root / "repo"), commit, "--selected-source-only"],
                                      env={**env, **(extra or {})}, capture_output=True, text=True)
            good = select(MATERIAL)
            self.assertEqual(good.returncode, 0, good.stderr)
            self.assertEqual(good.stdout.strip(), SDK)
            self.assertNotEqual(select(SDK).returncode, 0)
            self.assertNotEqual(select(MATERIAL, {"MOCK_UNSIGNED": "1"}).returncode, 0)
            ordinary = select(SDK, {"DRWA_SP218_SEGMENT": ""})
            self.assertEqual(ordinary.returncode, 0, ordinary.stderr)
            self.assertEqual(ordinary.stdout.strip(), SDK)


if __name__ == "__main__":
    unittest.main()
