"""Offline A1 native readback and stop checks; no key, node or transaction."""
import base64
import copy
import hashlib
import importlib.util
from pathlib import Path
import tempfile
import types
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, HERE / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


runner = load("a1_gates_runner", "p7-op01-runner.py")
native = load("a1_gates_native", "op01-breg.py")


def varint(value):
    out = bytearray()
    while value >= 128:
        out.append((value & 127) | 128)
        value >>= 7
    out.append(value)
    return bytes(out)


def field(number, value):
    return varint(number << 3 | 2) + varint(len(value)) + value


def number(number, value):
    return varint(number << 3) + varint(value)


def preflight_fixture(root):
    appointment = b"admitted G6 appointment fixture"
    (root / "package/p7").mkdir(parents=True)
    (root / "package/p7/op01-genesis-appointment.bin").write_bytes(appointment)
    meta_root, shard_root = "aa" * 32, "bb" * 32
    meta_raw = number(1, 0) + field(13, bytes.fromhex(meta_root))
    shard_raw = number(1, 0) + number(6, 1) + field(15, bytes.fromhex(shard_root))
    meta_hash, shard_hash = native.h(meta_raw), native.h(shard_raw)
    plan = {"breg_selection": {"genesis_meta_hash": meta_hash,
                               "genesis_shard_hash": shard_hash, "shard": 1},
            "genesis_install": {"key_hex": "aa",
                                "value_sha256": hashlib.sha256(appointment).hexdigest()}}
    route_data = {
        ("observer3", "/internal/raw/metablock/by-hash/" + meta_hash):
            {"block": base64.b64encode(meta_raw).decode()},
        ("observer3", "/block/by-nonce/0?withTxs=true&withLogs=true"):
            {"block": {"hash": meta_hash, "nonce": 0,
                       "stateRootHash": meta_root, "status": "on-chain"}},
        ("observer1", "/internal/raw/shardblock/by-hash/" + shard_hash):
            {"block": base64.b64encode(shard_raw).decode()},
        ("observer1", "/block/by-nonce/0?withTxs=true&withLogs=true"):
            {"block": {"hash": shard_hash, "nonce": 0,
                       "stateRootHash": shard_root, "status": "on-chain"}},
    }
    plane_key = (b"ELRONDDRWA@plane@state").hex()
    proof_data = {"aa": appointment.hex(),
                  plane_key: (b"NORMAL" + bytes(8) + bytes.fromhex("cc" * 32)).hex(),
                  (b"ELRONDDRWA@registry@count").hex(): bytes(8).hex()}
    adapter = types.SimpleNamespace(
        path=lambda _manifest, role, route: route_data[(role, route)],
        b64=native.b64, h=native.h, proto=native.proto, one=native.one,
        proof=lambda _manifest, _shard, _root, key, _fetch:
            {"value": proof_data[key]})
    io = object.__new__(runner.NativeIO)
    io.assembly, io.op01_breg = root, adapter
    return io, plan, route_data, proof_data, meta_hash, shard_hash


def postflight_fixture():
    token = "TOKEN-a45040"
    manager = bytes.fromhex("ef" * 32)
    token_record = (field(1, manager) + field(4, b"FungibleESDT") +
                    field(13, b"") + field(14, b""))
    values = {"REGISTRY-COUNT": (1).to_bytes(8, "big").hex(),
              "REGISTRY-ENTRY": token.encode().hex(),
              "REGISTRY-MEMBER": "01", "ESDT-TOKEN": token_record.hex()}
    captured = {"tx_hash": "ab" * 32,
                "tx": {"sender": runner.ADDR[1]},
                "decoded_record": {"record": {"manager": manager.hex(), "token": token}},
                "receipt": {"transaction": {"smartContractResults": [{
                    "hash": "cd" * 32, "prevTxHash": "ab" * 32,
                    "originalTxHash": "ab" * 32,
                    "sender": runner.ESDT_SYSTEM_CONTRACT,
                    "receiver": runner.ADDR[1],
                    "data": "@6f6b@" + token.encode().hex()}]}}}
    return {"target_token": token}, captured, values


class A1ReadbackStops(unittest.TestCase):
    def test_01a_genesis_appointment_and_normal_plane(self):
        with tempfile.TemporaryDirectory() as tmp:
            io, plan, routes, proofs, meta_hash, shard_hash = preflight_fixture(Path(tmp))
            self.assertEqual(io.genesis_preflight({}, plan)["value_sha256"],
                             plan["genesis_install"]["value_sha256"])
            original = proofs["aa"]
            proofs["aa"] = b"foreign appointment".hex()
            with self.assertRaisesRegex(ValueError, "admitted G6 appointment"):
                io.genesis_preflight({}, plan)
            proofs["aa"] = original
            plane = (b"ELRONDDRWA@plane@state").hex()
            original = proofs[plane]
            proofs[plane] = (b"ACTIVE" + bytes(8) + bytes.fromhex("cc" * 32)).hex()
            with self.assertRaisesRegex(ValueError, "NORMAL plane"):
                io.genesis_preflight({}, plan)
            proofs[plane] = original
            count = (b"ELRONDDRWA@registry@count").hex()
            proofs[count] = (1).to_bytes(8, "big").hex()
            with self.assertRaisesRegex(ValueError, "registry count is not zero"):
                io.genesis_preflight({}, plan)
            proofs[count] = bytes(8).hex()
            meta = routes[("observer3", "/block/by-nonce/0?withTxs=true&withLogs=true")]
            meta["block"]["stateRootHash"] = "dd" * 32
            with self.assertRaisesRegex(ValueError, "genesis public/root link"):
                io.genesis_preflight({}, plan)
            meta["block"]["stateRootHash"] = "aa" * 32
            shard = routes[("observer1", "/internal/raw/shardblock/by-hash/" + shard_hash)]
            shard["block"] = base64.b64encode(number(1, 0) + number(6, 2) +
                                              field(15, bytes.fromhex("bb" * 32))).decode()
            plan["breg_selection"]["genesis_shard_hash"] = native.h(base64.b64decode(shard["block"]))
            routes[("observer1", "/internal/raw/shardblock/by-hash/" + plan["breg_selection"]["genesis_shard_hash"])] = shard
            with self.assertRaisesRegex(ValueError, "genesis root absent or version differs"):
                io.genesis_preflight({}, plan)

    def test_01d_rooted_count_zero_supply_and_creator_return(self):
        plan, captured, values = postflight_fixture()
        io = types.SimpleNamespace(op01_breg=native)
        def read(_io, _manifest, _role, _key, _captured, _folder, label,
                 address=runner.SYSTEM_ACCOUNT):
            return {"value": values[label], "address": address}
        with mock.patch.object(runner, "native_record_key", side_effect=read):
            self.assertTrue(runner.registration_postflight(io, {}, plan, captured,
                                                            Path("unused"))["zero_supply"])
            for label, replacement in (("REGISTRY-COUNT", "0000000000000002"),
                                       ("REGISTRY-ENTRY", b"FOREIGN-abcdef".hex()),
                                       ("REGISTRY-MEMBER", "00")):
                with self.subTest(label=label):
                    old = values[label]
                    values[label] = replacement
                    with self.assertRaisesRegex(ValueError, "registry count or member"):
                        runner.registration_postflight(io, {}, plan, captured, Path("unused"))
                    values[label] = old
            for field_id in (13, 14):
                with self.subTest(supply_field=field_id):
                    old = values["ESDT-TOKEN"]
                    values["ESDT-TOKEN"] = (field(1, bytes.fromhex("ef" * 32)) +
                                            field(4, b"FungibleESDT") +
                                            field(13, b"\x01" if field_id == 13 else b"") +
                                            field(14, b"\x01" if field_id == 14 else b"")).hex()
                    with self.assertRaisesRegex(ValueError, "zero circulating supply"):
                        runner.registration_postflight(io, {}, plan, captured, Path("unused"))
                    values["ESDT-TOKEN"] = old
            altered = copy.deepcopy(captured)
            altered["receipt"]["transaction"]["smartContractResults"][0]["data"] = "@6f6b@" + b"FOREIGN-abcdef".hex()
            with self.assertRaisesRegex(ValueError, "creator-returned token"):
                runner.registration_postflight(io, {}, plan, altered, Path("unused"))
            for name, replacement in (("prevTxHash", "dd" * 32),
                                      ("originalTxHash", "dd" * 32),
                                      ("sender", runner.SYSTEM_ACCOUNT),
                                      ("receiver", runner.ADDR[0]),
                                      ("hash", "not-a-hash")):
                with self.subTest(creator_mutant=name):
                    altered = copy.deepcopy(captured)
                    altered["receipt"]["transaction"]["smartContractResults"][0][name] = replacement
                    with self.assertRaisesRegex(ValueError, "creator-returned token"):
                        runner.registration_postflight(io, {}, plan, altered, Path("unused"))
            duplicated = copy.deepcopy(captured)
            result = duplicated["receipt"]["transaction"]["smartContractResults"][0]
            duplicated["receipt"]["transaction"]["smartContractResults"].append(copy.deepcopy(result))
            with self.assertRaisesRegex(ValueError, "creator-returned token"):
                runner.registration_postflight(io, {}, plan, duplicated, Path("unused"))


if __name__ == "__main__":
    unittest.main()
