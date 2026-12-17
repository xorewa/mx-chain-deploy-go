"""Same pinned SDK commit must yield the same sealed pnpm inventory bytes."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("normalize", HERE / "lifecycle/sp218_normalize_pnpm.py")
NORMALIZE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(NORMALIZE)


class PnpmClockTests(unittest.TestCase):
    def test_same_commit_normalizes_two_install_clocks(self):
        outputs = []
        for now in ("Wed, 16 Dec 2026 07:30:24 GMT", "Wed, 16 Dec 2026 07:32:37 GMT"):
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                (root / "node_modules").mkdir()
                modules = root / "node_modules/.modules.yaml"
                state = root / "node_modules/.pnpm-workspace-state.json"
                modules.write_text("layoutVersion: 5\nprunedAt: " + now + "\n")
                state.write_text(json.dumps({"lastValidatedTimestamp": 17, "projects": {"one": 1}}))
                NORMALIZE.normalize(root, 1700000000)
                outputs.append((modules.read_bytes(), state.read_bytes()))
                self.assertEqual(json.loads(state.read_text())["lastValidatedTimestamp"], 1700000000000)
        self.assertEqual(outputs[0], outputs[1])

    def test_missing_clock_refuses(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "node_modules").mkdir()
            (root / "node_modules/.modules.yaml").write_text("layoutVersion: 5\n")
            (root / "node_modules/.pnpm-workspace-state.json").write_text('{"lastValidatedTimestamp":17}')
            with self.assertRaisesRegex(ValueError, "prune clock"):
                NORMALIZE.normalize(root, 1700000000)


if __name__ == "__main__":
    unittest.main()
