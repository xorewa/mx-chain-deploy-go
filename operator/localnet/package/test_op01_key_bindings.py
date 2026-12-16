"""Offline OP01 key/readback selection against the native Batch decoder."""
import base64
import hashlib
import importlib.util
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest


HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("op01_bindings", HERE / "op01-key-bindings.py")
b = importlib.util.module_from_spec(spec)
spec.loader.exec_module(b)
r = b.records
runner_spec = importlib.util.spec_from_file_location("p7_op01_preseal_runner", HERE / "p7-op01-runner.py")
runner = importlib.util.module_from_spec(runner_spec)
runner_spec.loader.exec_module(runner)
parser_spec = importlib.util.spec_from_file_location("op01_breg_preseal", HERE / "op01-breg.py")
parser = importlib.util.module_from_spec(parser_spec)
parser_spec.loader.exec_module(parser)


def original(call, args):
    return {"tx": {"data": base64.b64encode(
        (call + "@" + "@".join(arg.hex() for arg in args)).encode()).decode()}}


class Bindings(unittest.TestCase):
    def setUp(self):
        self.domain = bytes(range(32))
        self.plan = {"programme_hex": b.PROGRAMME.hex(), "target_token": "TOKEN-a45040",
                     "breg_selection": {"domain_hex": self.domain.hex()}}
        self.scope = r.frame(self.domain, b.OWNER, b.PROGRAMME)
        self.version = bytes([17]) * 32

    def key(self, step, label, capture=None, earlier=None, primary=None, related=None):
        return b.derive(step, label, b.descriptor(step, label), self.plan,
                        earlier or {}, capture or {}, primary, related)

    def test_fresh_genesis_and_01a_head_version(self):
        self.assertEqual(b.genesis_key(), r.SCOPED + b"initial@" +
                         r.frame(b.OWNER, b.PROGRAMME))
        self.assertEqual(self.key("01A", "primary"), b.current_key(
            self.domain, self.scope).hex())
        pointer = {"value": r.frame(self.scope, self.version).hex()}
        self.assertEqual(self.key("01A", "version", primary=pointer),
                         (r.SCOPED + b"version@" + self.version).hex())
        with self.assertRaisesRegex(ValueError, "pointer differs"):
            self.key("01A", "version", primary={"value": r.frame(b"foreign", self.version).hex()})

    def test_01b_current_decision_and_standing(self):
        capture = original("DRWAAdmitIssuer", [b.OWNER, b.PROGRAMME,
                           self.version, bytes([31]) * 32, (123456).to_bytes(8, "big"), b"cert"])
        self.assertEqual(self.key("01B", "primary", capture),
                         (r.SCOPED + b"decision@" + r.digest(
                             self.domain, b"DECISION", self.scope, b.ISSUER, self.version)).hex())
        head = {"value": r.frame(self.scope, self.version).hex()}
        self.assertEqual(self.key("01B", "version", related={"head": head}),
                         (r.SCOPED + b"version@" + self.version).hex())
        self.assertEqual(self.key("01B", "standing"),
                         (r.SCOPED + b"standing@" + r.digest(
                             self.domain, b"STANDING", self.scope, b.ISSUER)).hex())

    def test_01c_intent_and_01d_consumption(self):
        body = r.frame(self.domain, b.ISSUER, b.PROGRAMME, b"nonce", b"FungibleESDT",
                       b"profile", b"name", b"ticker", b"property", b"schema",
                       b"decision", r.frame(b"authority"), r.frame(bytes([4]) * 32),
                       b"burn-and-retire", b"network", (123456).to_bytes(8, "big"))
        _, _, intent_id = r.intent_identity(body)
        capture = original("DRWARegisterBootstrapIntent", [body, b"proof"])
        self.assertEqual(self.key("01C", "primary", capture),
                         (r.REG + b"intent@" + intent_id).hex())
        earlier = {"01C": {"decoded_record": {"record": {
            "intent_id": intent_id.hex(), "status": "OPEN"}}}}
        self.assertEqual(self.key("01D", "intent", earlier=earlier),
                         (r.REG + b"intent@" + intent_id).hex())
        self.assertEqual(self.key("01D", "primary"),
                         (r.REG + b"token@TOKEN-a45040").hex())
        self.assertEqual(self.key("01D", "activation"),
                         (r.REG + b"activation@TOKEN-a45040").hex())
        earlier["01C"]["decoded_record"]["record"]["status"] = "CANCELLED"
        with self.assertRaisesRegex(ValueError, "OPEN intent absent"):
            self.key("01D", "intent", earlier=earlier)

    def test_changed_descriptor_or_domain_refuses(self):
        with self.assertRaisesRegex(ValueError, "binding differs"):
            b.derive("01A", "primary", {"binding": "01b-primary"},
                     self.plan, {}, {})
        self.plan["breg_selection"]["domain_hex"] = "aa"
        with self.assertRaisesRegex(ValueError, "domain or admitted programme"):
            self.key("01A", "primary")

    def test_fresh_genesis_readback_is_rooted_before_signing(self):
        g6 = b"admitted-G6-fixture"
        root = bytes([41]) * 32
        raw = b"\x6a" + bytes([len(root)]) + root  # V1 MetaBlock field 13.
        genesis_hash = parser.h(raw)
        shard_root = bytes([42]) * 32
        shard_raw = b"\x7a" + bytes([len(shard_root)]) + shard_root
        shard_hash = parser.h(shard_raw)
        public = {"hash": genesis_hash, "nonce": 0,
                  "stateRootHash": root.hex(), "status": "on-chain"}
        shard_public = {"hash": shard_hash, "nonce": 0,
                        "stateRootHash": shard_root.hex(), "status": "on-chain"}
        plane = b"NORMAL" + bytes(8) + bytes([23]) * 32

        class FixtureParser:
            h = staticmethod(parser.h)
            b64 = staticmethod(parser.b64)
            proto = staticmethod(parser.proto)
            one = staticmethod(parser.one)

            def path(self, manifest, role, route):
                if route.startswith("/internal/raw/metablock/by-hash/"):
                    return {"block": base64.b64encode(raw).decode()}
                if route.startswith("/internal/raw/shardblock/by-hash/"):
                    return {"block": base64.b64encode(shard_raw).decode()}
                return {"block": public if role == "observer3" else shard_public}

            def proof(self, manifest, shard, selected_root, key, fetch):
                self.root, self.key = selected_root, key
                value = (plane if key == b"ELRONDDRWA@plane@state".hex() else
                         bytes(8) if key == b"ELRONDDRWA@registry@count".hex() else g6)
                return {"value": value.hex(), "proofs": {"mainProof": ["aa"],
                                                       "dataTrieProof": ["bb"]}}

        with tempfile.TemporaryDirectory() as temp:
            appointment = Path(temp) / "package/p7/op01-genesis-appointment.bin"
            appointment.parent.mkdir(parents=True)
            appointment.write_bytes(g6)
            reader = FixtureParser()
            io = SimpleNamespace(assembly=Path(temp), op01_breg=reader)
            plan = {"breg_selection": {"genesis_meta_hash": genesis_hash,
                                       "genesis_shard_hash": shard_hash, "shard": 0},
                    "genesis_install": {"key_hex": b.genesis_key().hex(),
                                        "value_sha256": hashlib.sha256(g6).hexdigest()}}
            observed = runner.NativeIO.genesis_preflight(io, {}, plan)
            self.assertEqual(observed["root_hash"], reader.root)
            self.assertEqual(observed["system_key_hex"], b.genesis_key().hex())
            self.assertEqual(reader.key, b"ELRONDDRWA@registry@count".hex())
            self.assertEqual(observed["genesis_shard_hash"], shard_hash)
            self.assertEqual(observed["normal_plane_value_hex"], plane.hex())
            public["stateRootHash"] = "ff" * 32
            with self.assertRaisesRegex(ValueError, "genesis public/root link"):
                runner.NativeIO.genesis_preflight(io, {}, plan)
            public["stateRootHash"] = root.hex()
            shard_public["stateRootHash"] = "ee" * 32
            with self.assertRaisesRegex(ValueError, "execution-shard genesis public/root link"):
                runner.NativeIO.genesis_preflight(io, {}, plan)
            shard_public["stateRootHash"] = shard_root.hex()
            plane = b"SUSPENDED" + bytes(5) + bytes([23]) * 32
            with self.assertRaisesRegex(ValueError, "NORMAL plane absent"):
                runner.NativeIO.genesis_preflight(io, {}, plan)
            plane = b"NORMAL" + bytes(8) + bytes([23]) * 32
            appointment.write_bytes(b"foreign")
            with self.assertRaisesRegex(ValueError, "admitted G6 appointment absent"):
                runner.NativeIO.genesis_preflight(io, {}, plan)


if __name__ == "__main__":
    unittest.main()
