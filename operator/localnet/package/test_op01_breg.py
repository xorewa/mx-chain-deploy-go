"""Public-header and independently verified native applied-LEG fixture."""
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location("op01_breg", Path(__file__).with_name("op01-breg.py"))
b = importlib.util.module_from_spec(spec)
spec.loader.exec_module(b)


def field(number, value):
    if type(value) is int:
        return b.records.varint(number << 3) + b.records.varint(value)
    return b.records.varint(number << 3 | 2) + b.records.varint(len(value)) + value


def proof_for(key, value):
    data_leaf = (field(1, b.trie_key(key)) +
                 field(2, value + key + bytes([255]) * 32) + b"\x01")
    data_root = b.h(data_leaf)
    account = field(4, bytes.fromhex(data_root))
    main_leaf = field(1, b.trie_key(bytes([255]) * 32)) + field(2, account) + b"\x01"
    return b.h(main_leaf), {"value": value.hex(), "dataTrieRootHash": data_root,
                            "proofs": {"mainProof": [main_leaf.hex()],
                                       "dataTrieProof": [data_leaf.hex()]}}


def alternate_account_root(witness):
    """X47's valid second account proof for the same committed value."""
    path = b.trie_key(bytes([255]) * 32)
    original = bytes.fromhex(witness["proofs"]["mainProof"][0])
    account = b.one(b.proto(original[:-1]), 2, 2)
    leaf = field(1, path[1:]) + field(2, account) + b"\x01"
    extension = field(1, path[:1]) + field(2, bytes.fromhex(b.h(leaf))) + b"\x00"
    changed = {**witness, "proofs": {**witness["proofs"],
                                    "mainProof": [extension.hex(), leaf.hex()]}}
    return b.h(extension), changed


def mutant(*replacements):
    source_path = Path(__file__).with_name("op01-breg.py")
    source = source_path.read_text()
    for original, change in replacements:
        assert source.count(original) == 1
        source = source.replace(original, change)
    namespace = {"__name__": "op01_breg_mutant", "__file__": str(source_path)}
    exec(compile(source, str(source_path), "exec"), namespace)
    return namespace


class PublicChain:
    def __init__(self, tamper=False, height=1, shard=0, domain=None,
                 genesis_shard=None, genesis_meta=None):
        self.height = height
        self.shard = shard
        self.genesis_shard = genesis_shard or "aa" * 32
        self.genesis_meta = genesis_meta or "bb" * 32
        self.domain, self.token = domain or b"fixture-domain", b"TOKEN-a45040"
        self.effect = bytes.fromhex("11" * 32)
        self.readiness_key = b"ELRONDDRWA@burnReadiness@" + self.token
        self.applied_key = b.applied_key(self.domain, self.effect, shard)
        readiness = b.records.frame(b"DRWA/BURN_READINESS/candidate1", self.token,
                                    b"FungibleESDT", (3).to_bytes(4, "big"), b"", self.effect)
        self.meta_root, self.meta_proof = proof_for(self.readiness_key, readiness)
        leg = b.admin_digest(self.domain, b"LEG", self.effect, shard.to_bytes(4, "big"))
        envelope = b.records.frame(
            b"DRWA/ADMIN_ENVELOPE/candidate1", self.domain, self.effect, leg,
            b"DRWAApplyTokenAdmin", bytes.fromhex("ee" * 32), bytes.fromhex("cc" * 32),
            self.token, b"FungibleESDT", b"PREPARED_CEB", (1).to_bytes(8, "big"),
            b"", b"", b"", bytes.fromhex("22" * 32), b"ESDTUnSetBurnRoleForAll",
            b"ESDTUnSetBurnRoleForAll", shard.to_bytes(4, "big"), bytes([255]) * 32,
            bytes.fromhex("33" * 32), bytes.fromhex("44" * 32), bytes.fromhex("55" * 32),
            (1).to_bytes(8, "big"))
        self.new_root, self.applied_proof = proof_for(self.applied_key, envelope)
        self.meta_raw = (field(1, height) + field(8, bytes.fromhex(self.genesis_meta)) +
                         field(19, field(2, field(1, field(5, bytes.fromhex(self.meta_root))))))
        self.meta_hash = b.h(self.meta_raw)
        self.shard_raw = (field(1, height) + field(2, bytes.fromhex(self.genesis_shard)) +
                          (field(5, shard) if shard else b"") +
                          field(13, bytes.fromhex(self.meta_hash)) +
                          field(21, field(2, field(5, bytes.fromhex(self.new_root)))))
        self.shard_hash = b.h(self.shard_raw)
        self.old_root, self.original = "dd" * 32, "ee" * 32
        self.tamper = tamper
        self.parent = {"hash": self.genesis_shard, "stateRootHash": self.old_root,
                       "nonce": height - 1, "shard": shard, "status": "on-chain"}
        self.block = {"hash": self.shard_hash, "prevBlockHash": self.genesis_shard,
                      "stateRootHash": self.new_root, "nonce": height, "shard": shard,
                      "status": "on-chain", "miniBlocks": [{"smartContractResults": [
                          {"data": "DRWAApplyTokenAdmin@" + envelope.hex()}]}]}
        self.meta_block = {"hash": self.meta_hash, "prevBlockHash": self.genesis_meta,
                           "stateRootHash": self.meta_root, "nonce": height,
                           "status": "on-chain"}

    def get(self, manifest, role, route, payload=None):
        if route == "/network/status":
            return {"status": {"erd_highest_final_nonce": max(3, self.height)}}
        if route.endswith(f"/by-nonce/{self.height-1}?withTxs=true&withLogs=true"):
            return {"block": self.parent}
        if route.endswith(f"/by-nonce/{self.height}?withTxs=true&withLogs=true"):
            return {"block": self.meta_block if role == "observer3" else self.block}
        if route.startswith("/proof/root-hash/"):
            value = self.meta_proof if self.meta_root in route else self.applied_proof
            if self.tamper and value is self.applied_proof:
                value = {**value, "proofs": {**value["proofs"],
                        "dataTrieProof": [value["proofs"]["dataTrieProof"][0] + "00"]}}
            return value
        if route.startswith("/internal/raw/shardblock/"):
            return {"block": base64.b64encode(self.shard_raw).decode()}
        if route.startswith("/internal/raw/metablock/"):
            return {"block": base64.b64encode(self.meta_raw).decode()}
        raise AssertionError(route)

    def input(self):
        return {"manifest": {}, "plan": {"breg_selection": {
                    "shard": self.shard, "genesis_shard_hash": self.genesis_shard,
                    "genesis_meta_hash": self.genesis_meta,
                    "domain_hex": self.domain.hex(), "poll_attempts": 1,
                    "poll_interval_seconds": 1,
                    "max_scanned_blocks": 128, "max_replay_blocks": 128,
                    "max_requests": 1024, "max_total_bytes": 33554432,
                    "max_wall_seconds": 240}},
                "capture": {"tx_hash": self.original,
                            "receipt": {"transaction": {"blockHash": self.meta_block["hash"],
                                                        "blockNonce": self.height}},
                            "header": {"hash": self.meta_block["hash"],
                                       "nonce": self.height, "stateRootHash": self.meta_root},
                            "native_record": {"block_info": {
                                "hash": self.meta_block["hash"],
                                "rootHash": self.meta_root, "nonce": self.height}},
                            "breg_pre_heights": {"observer" + str(self.shard): self.height - 1}},
                "original_hash": self.original, "target_token": self.token.decode()}


class BReg(unittest.TestCase):
    def test_last_public_response_is_custodied_before_proof_assertion(self):
        choice={'max_scanned_blocks':1,'max_replay_blocks':1,'max_requests':2,
                'max_total_bytes':1024,'max_wall_seconds':10}
        seen=[]
        budget=b.WorkBudget(choice,lambda *_:{'value':'raw-native-response'},seen.append)
        response=budget.fetch({},'observer3','/proof/root-hash/test')
        self.assertEqual(response,seen[-1]['response'])
        self.assertEqual(seen[-1]['route'],'/proof/root-hash/test')
        self.assertEqual(seen[-1]['role'],'observer3')
        world=PublicChain()
        observed=[]
        def hostile(manifest,role,route,payload=None):
            response=world.get(manifest,role,route,payload)
            if role=='observer3' and route.startswith('/proof/root-hash/'):
                return {**response,'value':'00'}
            return response
        with self.assertRaisesRegex(ValueError,'proof leaf value differs'):
            b.collect(world.input(),hostile,capture_response=observed.append)
        self.assertEqual(observed[-1]['response']['value'],'00')
        self.assertTrue(observed[-1]['route'].startswith('/proof/root-hash/'))

    def test_native_logical_value_and_two_independent_refusals(self):
        key, value = b"G6", b"admitted appointment"
        root, witness = proof_for(key, value)
        fetch = lambda *_: witness
        self.assertEqual(b.proof({}, 3, root, key.hex(), fetch)["value"], value.hex())
        foreign = {**witness, "value": b"foreign appointment".hex()}
        with self.assertRaisesRegex(ValueError, "proof leaf value differs"):
            b.proof({}, 3, root, key.hex(), lambda *_: foreign)
        foreign = {**witness, "dataTrieRootHash": "00" * 32}
        with self.assertRaisesRegex(ValueError, "tampered account/data proof"):
            b.proof({}, 3, root, key.hex(), lambda *_: foreign)
        # A valid data proof under another account root must fail the separate
        # account-root comparison, even when its API value is unchanged.
        other_root, foreign = alternate_account_root(witness)
        account_leaf = bytes.fromhex(foreign["proofs"]["mainProof"][-1])
        account = b.one(b.proto(account_leaf[:-1]), 2, 2)
        wrong = field(4, bytes.fromhex("00" * 32))
        changed_leaf = field(1, b.trie_key(bytes([255]) * 32)) + field(2, wrong) + b"\x01"
        foreign = {**witness, "proofs": {**witness["proofs"], "mainProof": [changed_leaf.hex()]}}
        with self.assertRaisesRegex(ValueError, "account data root differs"):
            b.proof({}, 3, b.h(changed_leaf), key.hex(), lambda *_: foreign)
        self.assertFalse(b.logical_leaf_matches(value + key + b"0" * 32, key,
                                                bytes([255]) * 32, value))
        encoded = field(1, value) + field(2, key) + field(3, bytes([255]) * 32)
        self.assertTrue(b.logical_leaf_matches(encoded, key, bytes([255]) * 32, value))
        self.assertFalse(b.logical_leaf_matches(encoded, key + b"x", bytes([255]) * 32, value))

    def test_high_submission_height_replays_only_its_own_window(self):
        world = PublicChain(height=501)
        routes = []
        def counted(manifest, role, route, payload=None):
            routes.append(route)
            return world.get(manifest, role, route, payload)
        observed = b.collect(world.input(), counted)
        self.assertEqual(observed["b_reg"]["nonce"], 501)
        self.assertFalse(any("/by-nonce/1?" in route for route in routes))
        self.assertEqual(observed["selected_context"]["pre_nonce"], 500)

    def test_large_finality_jump_and_response_budget_refuse(self):
        world = PublicChain()
        selected = world.input()
        def jump(manifest, role, route, payload=None):
            if role == "observer0" and route == "/network/status":
                return {"status": {"erd_highest_final_nonce": 1000000}}
            return world.get(manifest, role, route, payload)
        with self.assertRaisesRegex(ValueError, "scanned block range limit"):
            b.collect(selected, jump)
        selected["plan"]["breg_selection"]["max_total_bytes"] = 1
        with self.assertRaisesRegex(ValueError, "response byte limit"):
            b.collect(selected, world.get)
        selected["plan"]["breg_selection"]["max_total_bytes"] = 33554432
        selected["plan"]["breg_selection"]["max_requests"] = 1
        with self.assertRaisesRegex(ValueError, "request limit"):
            b.collect(selected, world.get)
        with self.assertRaisesRegex(ValueError, "replay block limit"):
            b.replay({}, 0, {"nonce": 3}, 1, "aa" * 32,
                     {"hash": "bb" * 32, "nonce": 1, "parent_hash": "cc" * 32},
                     "cc" * 32, SimpleNamespace(replay_blocks=1), world.get)

    def test_submission_block_and_wall_budget_refuse(self):
        world = PublicChain()
        selected = world.input()
        selected["capture"]["receipt"]["transaction"]["blockHash"] = "ff" * 32
        with self.assertRaisesRegex(ValueError, "not the receipt submission block"):
            b.collect(selected, world.get)
        selected = world.input()
        with mock.patch.object(b.time, "monotonic", side_effect=(0, 241)):
            with self.assertRaisesRegex(ValueError, "observer wall limit"):
                b.collect(selected, world.get)

    def test_repeated_empty_poll_scans_only_new_finalized_blocks(self):
        world = PublicChain()
        world.block.pop("miniBlocks")
        selected = world.input()
        selected["plan"]["breg_selection"]["poll_attempts"] = 3
        requested = []
        statuses = iter((1, 2, 2))
        second = {"hash": "44" * 32, "prevBlockHash": world.block["hash"],
                  "stateRootHash": "55" * 32, "nonce": 2, "shard": 0,
                  "status": "on-chain"}
        def source(manifest, role, route, payload=None):
            requested.append((role, route))
            if role == "observer0" and route == "/network/status":
                return {"status": {"erd_highest_final_nonce": next(statuses)}}
            if role == "observer0" and route.endswith("/by-nonce/2?withTxs=true&withLogs=true"):
                return {"block": second}
            return world.get(manifest, role, route, payload)
        progress = []
        with mock.patch.object(b.time, "sleep"):
            with self.assertRaisesRegex(ValueError, "first finalized LEG unavailable"):
                b.collect(selected, source, progress=progress.append)
        self.assertEqual(progress[-1]["cursor"], 2)
        self.assertEqual(progress[-1]["scanned_blocks"], 2)
        self.assertIn("NO RESEND", progress[-1]["status"])
        self.assertEqual(sum(role == "observer0" and "/by-nonce/1?" in route
                             for role, route in requested), 2)  # one block, one parent
        self.assertEqual(sum(role == "observer0" and "/by-nonce/2?" in route
                             for role, route in requested), 1)

    def test_public_version_cannot_reinterpret_hashed_v3_root(self):
        world = PublicChain()
        world.block["pubKeyBitmap"] = "forged-v1-selection"
        with self.assertRaisesRegex(ValueError, "native shard header version differs"):
            b.collect(world.input(), world.get)

    def test_x47_valid_foreign_shard_root_refuses_and_guard_mutant_accepts(self):
        world = PublicChain()
        old_hash, old_root = world.shard_hash, world.new_root
        forged_root, world.applied_proof = alternate_account_root(world.applied_proof)
        world.block["stateRootHash"] = forged_root
        self.assertEqual(world.shard_hash, old_hash)
        self.assertNotEqual(forged_root, old_root)
        self.assertEqual(b.verify_trie(forged_root, bytes([255]) * 32,
                                       world.applied_proof["proofs"]["mainProof"]),
                         bytes.fromhex("22" + "20" + world.applied_proof["dataTrieRootHash"]))
        with self.assertRaisesRegex(ValueError, "raw shard state root"):
            b.collect(world.input(), world.get)
        # The collector comparison, the proof's selected root, and replay's
        # comparison each independently refuse this counterexample. Disable
        # all three to show the same valid foreign proof is otherwise accepted.
        collector_guard = ('raw_header["stateRootHash"] == block["stateRootHash"]', 'True')
        proof_root = ('proof(manifest, shard, raw_header["stateRootHash"], key, limited)',
                      'proof(manifest, shard, block["stateRootHash"], key, limited)')
        replay_guard = ('header.get("stateRootHash") == public.get("stateRootHash")',
                        'True')
        for active_guard, refusal in ((collector_guard, "raw shard state root"),
                                      (proof_root, "tampered account/data proof"),
                                      (replay_guard, "raw shard header differs")):
            disabled = mutant(*(guard for guard in (collector_guard, proof_root, replay_guard)
                                if guard != active_guard))
            with self.assertRaisesRegex(ValueError, refusal):
                disabled["collect"](world.input(), world.get)
        disabled = mutant(collector_guard, proof_root, replay_guard)
        self.assertEqual(disabled["collect"](world.input(), world.get)["first_leg"],
                         "REGISTRATION_APPLIED")

    def test_valid_foreign_metachain_root_refuses_and_guard_mutant_accepts(self):
        world = PublicChain()
        old_hash, old_root = world.meta_hash, world.meta_root
        forged_root, world.meta_proof = alternate_account_root(world.meta_proof)
        world.meta_root = world.meta_block["stateRootHash"] = forged_root
        self.assertEqual(world.meta_hash, old_hash)
        self.assertNotEqual(forged_root, old_root)
        with self.assertRaisesRegex(ValueError, "raw metachain state root"):
            b.collect(world.input(), world.get)
        disabled = mutant(('header["stateRootHash"] == root', 'True'))
        self.assertEqual(disabled["collect"](world.input(), world.get)["first_leg"],
                         "REGISTRATION_APPLIED")

    def test_local_patricia_branch_extension_and_link_refusal(self):
        key = b"protected-key"
        path = b.trie_key(hashlib.blake2b(key, digest_size=32).digest())
        leaf = field(1, path[3:]) + field(2, b"committed") + b"\x01"
        extension = field(1, path[1:3]) + field(2, bytes.fromhex(b.h(leaf))) + b"\x00"
        children = [bytes.fromhex(b.h(extension)) if n == path[0] else b""
                    for n in range(17)]
        branch = b"".join(field(1, child) for child in children) + b"\x02"
        proof = [x.hex() for x in (branch, extension, leaf)]
        self.assertEqual(b.verify_trie(b.h(branch), key, proof), b"committed")
        proof[1] += "00"
        with self.assertRaisesRegex(ValueError, "tampered account/data proof"):
            b.verify_trie(b.h(branch), key, proof)

    def test_parallel_read_only_collectors_keep_independent_roots(self):
        def read(_):
            world = PublicChain()
            return b.collect(world.input(), world.get)["b_reg"]["hash"]
        with ThreadPoolExecutor(max_workers=4) as pool:
            self.assertEqual(len(set(pool.map(read, range(20)))), 1)

    def test_key_nibbles_match_upstream_reverse_byte_order(self):
        self.assertEqual(b.trie_key(bytes.fromhex("1234")), bytes((4, 3, 2, 1, 16)))

    def test_first_leg_replays_selected_prefix(self):
        world = PublicChain()
        result = b.collect(world.input(), world.get)
        self.assertEqual(result["first_leg"], "REGISTRATION_APPLIED")
        self.assertEqual(result["b_reg"]["hash"], world.shard_hash)
        self.assertEqual(result["applied"]["effect_id"], world.effect.hex())
        self.assertEqual(result["selected_context"]["pre_hash"], world.genesis_meta)
        self.assertEqual(result["selected_context"]["post_hash"], world.meta_hash)

    def test_tampered_data_proof_refuses(self):
        world = PublicChain(tamper=True)
        with self.assertRaisesRegex(ValueError, "tampered account/data proof"):
            b.collect(world.input(), world.get)

    def test_foreign_readiness_record_refuses(self):
        world = PublicChain()
        selected = world.input()
        selected["target_token"] = "OTHER-a45040"
        with self.assertRaisesRegex(ValueError, "tampered account/data proof"):
            b.collect(selected, world.get)

    def test_wrong_applied_envelope_refuses(self):
        world = PublicChain()
        wrong = b.records.frame(*(
            b.records.parse_fields(bytes.fromhex(world.applied_proof["value"]))[:15] +
            [b"ESDTSetTokenType"] +
            b.records.parse_fields(bytes.fromhex(world.applied_proof["value"]))[16:]))
        with self.assertRaisesRegex(ValueError, "applied LEG envelope"):
            b.applied_envelope(wrong, world.domain, world.token, world.effect, 0,
                               b"ESDTUnSetBurnRoleForAll")

    def test_no_public_candidate_refuses_without_missing_key_proof(self):
        world = PublicChain()
        world.block.pop("miniBlocks")
        def source(manifest, role, route, payload=None):
            if role == "observer0" and route == "/network/status":
                return {"status": {"erd_highest_final_nonce": 1}}
            return world.get(manifest, role, route, payload)
        with self.assertRaisesRegex(ValueError, "first finalized LEG unavailable"):
            b.collect(world.input(), source)

    def test_partial_miniblock_does_not_advance_predecessor(self):
        world = PublicChain()
        mini = bytes.fromhex("77" * 32)
        world.meta_raw = (field(1, 1) + field(10, bytes.fromhex(world.genesis_meta)) +
                          field(13, bytes.fromhex(world.meta_root)) +
                          field(16, field(1, mini)))
        world.meta_hash = b.h(world.meta_raw)
        world.shard_raw = (field(1, 1) + field(2, bytes.fromhex(world.genesis_shard)) +
                           field(5, b"v1-bitmap") +
                           field(13, field(1, mini) + field(6, field(2, 2))) +
                           field(15, bytes.fromhex(world.new_root)) +
                           field(16, bytes.fromhex(world.meta_hash)))
        world.shard_hash = b.h(world.shard_raw)
        world.block["hash"] = world.shard_hash
        world.block["pubKeyBitmap"] = "v1-bitmap"
        world.meta_block["hash"] = world.meta_hash
        result = b.collect(world.input(), world.get)
        self.assertEqual(result["selected_context"]["post_hash"], world.genesis_meta)

    def test_foreign_raw_header_refuses(self):
        world = PublicChain()
        original = world.get

        def foreign(manifest, role, route, payload=None):
            if route.startswith("/internal/raw/shardblock/"):
                return {"block": base64.b64encode(b"foreign").decode()}
            return original(manifest, role, route, payload)

        with self.assertRaisesRegex(ValueError, "raw header hash"):
            b.collect(world.input(), foreign)


if __name__ == "__main__":
    unittest.main()
