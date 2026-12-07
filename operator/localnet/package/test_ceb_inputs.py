import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("make_ceb", Path(__file__).with_name("make-ceb-inputs.py"))
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

# Exact decoder fixture data used only for this unit comparison, NOT package
# selections. No live package receives them without explicit selection.
def fixture():
    def ref(kind, id_, version):
        return {"id_hex": id_.encode().hex(), "version_hex": bytes([version]).hex(),
                "material_hex": ("synthetic material of " + kind).encode().hex()}
    def h(v):
        return hashlib.blake2b(v, digest_size=32).hexdigest()
    return {"supply_origin_hex": "07" * 32, "supply_origin_shard": 1,
            "supply_authority_set_id_hex": b"supply-set".hex(),
            "expected_admin_state_hash_hex": h(b"admin state"),
            "terminal_semantics_hash_hex": h(b"terminal"),
            "manifest": ref("manifest-profile", "drwa-manifest", 3),
            "gas_schedule": ref("gas-schedule", "network", 9),
            "schema": ref("schema", "public", 2)}

class CEBInputsTest(unittest.TestCase):
    def test_selected_exact_dependency_bytes(self):
        src = fixture()
        got = mod.bundle(src)
        self.assertEqual(got["scope"], "synthetic-localnet-only")
        self.assertEqual(got["format"], "DRWA/CEB/experimental1")
        self.assertEqual(got["supply_origin_hex"], "07" * 32)
        self.assertEqual(got["supply_origin_shard"], 1)
        self.assertEqual(got["expected_admin_state_hash_hex"], src["expected_admin_state_hash_hex"])
        for r, kind in zip([got["manifest"]] + got["dependencies"], ["manifest-profile", "gas-schedule", "schema"]):
            value = ("synthetic material of " + kind).encode()
            self.assertEqual(r["kind"], kind)
            self.assertEqual(bytes.fromhex(r["material_hex"]), value)
            self.assertEqual(r["hash_hex"], hashlib.blake2b(value, digest_size=32).hexdigest())

    def test_missing_refuses_without_creating_or_defaulting(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = Path(d)
            p = cfg / "drwa-synthetic-inputs.json"
            selection = {"lifecycle": {"scope": "pending-decision-synthetic-localnet-only"}}
            p.write_text(json.dumps(selection))
            self.assertFalse(mod.write(cfg))
            self.assertFalse((cfg / "drwa-ceb-inputs.json").exists())
            selection["ceb"] = fixture()
            del selection["ceb"]["terminal_semantics_hash_hex"]
            p.write_text(json.dumps(selection))
            with self.assertRaises(ValueError):
                mod.write(cfg)
            self.assertFalse((cfg / "drwa-ceb-inputs.json").exists()) # failed validation must not leave an empty member
            selection["ceb"] = fixture()
            p.write_text(json.dumps(selection))
            self.assertTrue(mod.write(cfg))
            self.assertEqual(json.loads((cfg/"drwa-ceb-inputs.json").read_text()), mod.bundle(fixture()))
            with self.assertRaises(FileExistsError):
                mod.write(cfg)
