"""Exact synthetic U feature overlay; no node or network is started."""
import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("sp218_feature_overlay", HERE / "sp218_feature_overlay.py")


class FeatureOverlayTests(unittest.TestCase):
    def test_manifest_mode_requires_exact_installed_unmarked_overlay(self):
        module = importlib.util.module_from_spec(SPEC)
        SPEC.loader.exec_module(module)
        original = (HERE / "templates/lifecycle.toml").read_bytes()
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td)
            (cfg / "drwa.toml").write_bytes(original)
            enabled = original.replace(b"DRWAEnforcementEnableEpoch = 2\n",
                                       b"DRWAEnforcementEnableEpoch = 2\n")
            pin = hashlib.sha256(enabled).hexdigest()
            with self.assertRaises(ValueError):
                module.manifest_selection(cfg, "disabled", "unmarked", pin)
            (cfg / "drwa.toml").write_bytes(enabled)
            self.assertEqual({"sp218_feature_mode":"enabled","sp218_account_mode":"unmarked"},
                             module.manifest_selection(cfg, "enabled", "unmarked", pin))
            for feature, account, digest in (("enabled","marked",pin),
                                              ("disabled","unmarked",pin),
                                              ("enabled","unmarked","0"*64)):
                with self.assertRaises(ValueError):
                    module.manifest_selection(cfg, feature, account, digest)

    def test_only_epoch_changes_and_source_bytes_are_exact(self):
        module = importlib.util.module_from_spec(SPEC)
        SPEC.loader.exec_module(module)
        original = (HERE / "templates/lifecycle.toml").read_bytes()
        for mode, epoch in (("enabled", b"2"), ("disabled", b"1000000")):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as td:
                cfg = Path(td) / "cfg"
                cfg.mkdir()
                selected = Path(td) / "selection.toml"
                (cfg / "drwa.toml").write_bytes(original)
                expected = original.replace(b"DRWAEnforcementEnableEpoch = 2\n",
                                            b"DRWAEnforcementEnableEpoch = " + epoch + b"\n")
                selected.write_bytes(expected)
                digest = hashlib.sha256(expected).hexdigest()
                module.install(cfg, selected, digest, mode)
                self.assertEqual(expected, (cfg / "drwa.toml").read_bytes())
                (cfg / "drwa.toml").write_bytes(original)
                selected.write_bytes(expected + b"# extra\n")
                with self.assertRaises(ValueError):
                    module.install(cfg, selected, hashlib.sha256(selected.read_bytes()).hexdigest(), mode)
                self.assertEqual(original, (cfg / "drwa.toml").read_bytes())


if __name__ == "__main__":
    unittest.main()
