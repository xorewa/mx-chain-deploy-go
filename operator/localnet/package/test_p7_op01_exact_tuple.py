"""Offline tuple binding tests over one synthetic native-derivation fixture."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("p7_op01_exact_tuple", HERE / "p7-op01-exact-tuple.py")
tuple_tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tuple_tool)
records = tuple_tool.records


class ExactTuple(unittest.TestCase):
    def fixture(self, root):
        cfg = root / "package/node/config"
        cfg.mkdir(parents=True)
        public = root / "package/p7"
        public.mkdir(parents=True)
        meta = b"native-meta-genesis-fixture"
        meta_hash = hashlib.blake2b(meta, digest_size=32).digest()
        domain = bytes(range(32))
        identity = records.frame(b"DRWA/DEPLOYMENT-IDENTITY/v1", b"local-testnet",
                                 bytes(4), meta, meta_hash, domain)
        (cfg / "deployment-identity.bin").write_bytes(identity)
        (cfg / "initial-programme.bin").write_bytes(
            (HERE / "testdata/op01-r1/initial-programme.bin").read_bytes())
        (cfg / "drwa-synthetic-inputs.json").write_bytes(
            (HERE / "testdata/op01-a1/selected-profile.json").read_bytes())
        release = {"native_source": {"node": {"commit": "ab" * 20}},
                   "binary_members": {"node": {"binary_sha256": "cd" * 32}}}
        (cfg / "release.json").write_text(json.dumps(release))
        (cfg / "nodesSetup.json").write_text(json.dumps({
            "startTime": 100000,
            "initialNodes": [{"pubkey": str(i)} for i in range(8)]}))
        (cfg / "drwa.toml").write_text("[DRWASyntheticLifecycle]\n"
                                         "ProgrammeEnrolmentGas = 255404800\n"
                                         "IssuerAdmissionGas = 185000000\nIntentGas = 351000000\n")
        for name in ("genesis.json", "profile.json", "config_validator.toml",
                     "config_observer.toml"):
            (cfg / name).write_text("fixture")
        hashes = {"chain_id": "local-testnet", "domain_hex": domain.hex(),
                  "genesis_meta_hash": meta_hash.hex(),
                  "genesis_shard_hashes": {str(i): bytes([i + 1] * 32).hex()
                                           for i in range(3)}}
        (public / "op01-genesis-hashes.json").write_text(json.dumps(hashes))
        return cfg, public

    def test_identity_genesis_and_node_match(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            cfg, public = self.fixture(root)
            value = tuple_tool.tuple_for(root, "ab" * 20)
            self.assertEqual(value["genesis_shard_hash"], bytes([2] * 32).hex())
            self.assertEqual(value["issuer_shard"], 1)
            self.assertEqual(value["operator_window"], [99760, 99985])
            original_tariff = (cfg / "drwa.toml").read_text()
            (cfg / "drwa.toml").write_text(original_tariff.replace(
                "IssuerAdmissionGas = 185000000", "IssuerAdmissionGas = 159765600"))
            with self.assertRaisesRegex(ValueError, "X65 admission"):
                tuple_tool.tuple_for(root, "ab" * 20)
            (cfg / "drwa.toml").write_text(original_tariff)
            (cfg / "drwa-synthetic-inputs.json").write_bytes(b"{}")
            with self.assertRaisesRegex(ValueError, "G6/profile differs"):
                tuple_tool.tuple_for(root, "ab" * 20)
            (cfg / "drwa-synthetic-inputs.json").write_bytes(
                (HERE / "testdata/op01-a1/selected-profile.json").read_bytes())
            with self.assertRaisesRegex(ValueError, "node commit differs"):
                tuple_tool.tuple_for(root, "ef" * 20)
            hashes = json.loads((public / "op01-genesis-hashes.json").read_text())
            hashes["domain_hex"] = "ff" * 32
            (public / "op01-genesis-hashes.json").write_text(json.dumps(hashes))
            with self.assertRaisesRegex(ValueError, "identity/genesis/domain differs"):
                tuple_tool.tuple_for(root, "ab" * 20)


if __name__ == "__main__":
    unittest.main()
