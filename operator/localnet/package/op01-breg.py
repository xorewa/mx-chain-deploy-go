#!/usr/bin/env python3
"""Collect the first OP01 shard LEG from finalized public/native read-only data.

The private selected-meta-context/1 cache is never an input. Raw native headers
are rehashed against finalized public block identities; their metachain refs
and miniblock completion reproduce the native selected prefix. The token's
first system-account transition requires account and data-trie proofs checked
by a different selected observer.
"""
import base64
import hashlib
import json
import os
import tempfile
import re
import sys
import time
import urllib.error
import urllib.request

import importlib.util
from pathlib import Path

_record_spec = importlib.util.spec_from_file_location(
    "op01_record_common", Path(__file__).with_name("op01-record-common.py"))
records = importlib.util.module_from_spec(_record_spec)
_record_spec.loader.exec_module(records)

SYSTEM = "erd1lllllllllllllllllllllllllllllllllllllllllllllllllllsckry7t"
HASH = re.compile(r"[0-9a-f]{64}\Z")
ROUTE = re.compile(r"/(?:network/status|block/by-nonce/[0-9]+\?withTxs=true&withLogs=true|"
                   r"internal/(?:raw|json)/(?:shardblock|metablock)/by-hash/[0-9a-f]{64}|"
                   r"proof/root-hash/[0-9a-f]{64}/address/erd1[0-9a-z]{58}/key/[0-9a-f]+)\Z")


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def b64(value):
    need(type(value) is str, "native header byte field absent")
    try:
        return base64.b64decode(value, validate=True)
    except ValueError as exc:
        raise ValueError("native header byte field malformed") from exc


def h(raw):
    return hashlib.blake2b(raw, digest_size=32).hexdigest()


def proto(raw):
    need(type(raw) is bytes and 0 < len(raw) <= 8_388_608,
         "native raw header absent or oversized")
    at, out = 0, {}

    def integer():
        nonlocal at
        value, shift = 0, 0
        while True:
            need(at < len(raw) and shift <= 63, "native protobuf varint malformed")
            byte = raw[at]
            at += 1
            value |= (byte & 127) << shift
            if byte < 128:
                return value
            shift += 7

    while at < len(raw):
        tag = integer()
        number, wire = tag >> 3, tag & 7
        need(number > 0 and wire in (0, 1, 2, 5), "native protobuf tag differs")
        if wire == 0:
            value = integer()
        elif wire == 2:
            length = integer()
            need(length <= len(raw) - at, "native protobuf field truncated")
            value = raw[at:at + length]
            at += length
        else:
            length = 8 if wire == 1 else 4
            need(length <= len(raw) - at, "native protobuf fixed field truncated")
            value = raw[at:at + length]
            at += length
        out.setdefault(number, []).append((wire, value))
        need(sum(len(x) for x in out.values()) <= 100000,
             "native protobuf field budget exceeded")
    return out


def one(parsed, number, wire, default=None):
    values = parsed.get(number, [])
    if not values:
        need(default is not None, "native header field absent")
        return default
    need(len(values) == 1 and values[0][0] == wire,
         "native header field wire/count differs")
    return values[0][1]


def many(parsed, number, wire):
    values = parsed.get(number, [])
    need(all(x[0] == wire for x in values), "native header repeated field wire differs")
    return [x[1] for x in values]


def trie_key(raw):
    """Upstream keyBytesToHex: low nibble first, bytes in reverse order."""
    out = bytearray()
    for value in reversed(raw):
        out.extend((value & 15, value >> 4))
    out.append(16)
    return bytes(out)


def verify_trie(root, key, nodes):
    """Verify the pinned native Patricia path locally, including key and links."""
    need(HASH.fullmatch(root) and type(key) is bytes and type(nodes) is list and
         0 < len(nodes) <= 512 and all(type(x) is str and
         re.fullmatch(r"(?:[0-9a-f]{2})+", x) and len(x) <= 16_777_216
         for x in nodes), "B_reg proof encoding differs")
    encoded = [bytes.fromhex(x) for x in nodes]
    for candidate in (hashlib.blake2b(key, digest_size=32).digest(), key):
        want, remainder = bytes.fromhex(root), trie_key(candidate)
        for index, node in enumerate(encoded):
            if h(node) != want.hex() or len(node) < 2:
                break
            parsed, kind = proto(node[:-1]), node[-1]
            if kind == 0:
                prefix = one(parsed, 1, 2)
                if not prefix or not remainder.startswith(prefix):
                    break
                remainder = remainder[len(prefix):]
                want = one(parsed, 2, 2)
            elif kind == 2:
                children = many(parsed, 1, 2)
                if len(children) != 17 or not remainder:
                    break
                want, remainder = children[remainder[0]], remainder[1:]
            elif kind == 1:
                if one(parsed, 1, 2) == remainder and index == len(encoded) - 1:
                    return one(parsed, 2, 2)
                break
            else:
                break
    raise ValueError("B_reg tampered account/data proof")


def logical_leaf_matches(raw, key, address, value):
    """Bind the API's logical value to either native data-trie leaf encoding.

    NotSpecified stores value || key || account address. AutoBalanceEnabled
    stores TrieLeafData(Value, Key, Address); RetrieveValue removes metadata.
    The key and owner must match exactly, not merely a trailing byte count.
    """
    if raw == value + key + address:
        return True
    try:
        fields = proto(raw)
        return set(fields) == {1, 2, 3} and one(fields, 1, 2) == value and \
            one(fields, 2, 2) == key and one(fields, 3, 2) == address
    except ValueError:
        return False


def miniblocks(values):
    out = []
    for value in values:
        parsed = proto(value)
        reserved = one(parsed, 6, 2, b"")
        final = not reserved or one(proto(reserved), 2, 0, 0) == 0
        out.append({"hash": one(parsed, 1, 2),
                    "receiverShardID": one(parsed, 3, 0, 0), "final": final})
    return out


def path(manifest, role, route, payload=None):
    need(role in {"observer0", "observer1", "observer2", "observer3"} and
         (ROUTE.fullmatch(route) if payload is None else route == "/proof/verify"),
         "B_reg source route is not selected read-only loopback")
    rows = [x for x in manifest["roles"] if x.get("id") == role]
    need(len(rows) == 1, "B_reg observer identity differs")
    argv = rows[0]["argv"]
    need(argv.count("-rest-api-interface") == 1 and
         argv[argv.index("-rest-api-interface") + 1] ==
         "127.0.0.1:" + str(10000 + int(role[-1])), "B_reg listener differs")
    url = "http://" + argv[argv.index("-rest-api-interface") + 1] + route

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            raise urllib.error.HTTPError(req.full_url, code, "redirect refused", headers, fp)

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    request = urllib.request.Request(url, data=json.dumps(payload).encode() if payload else None,
                                     headers={"Content-Type": "application/json"} if payload else {},
                                     method="POST" if payload else "GET")
    with opener.open(request, timeout=5) as response:
        need(response.url == url, "B_reg observer redirected")
        raw = response.read(2097153)
        need(len(raw) <= 2097152, "B_reg observer response byte limit exceeded")
        answer = json.loads(raw)
    need(answer.get("code") == "successful" and not answer.get("error"),
         "B_reg native read refused")
    return answer["data"]


def proof(manifest, shard, root, key, fetch=path):
    role = "observer" + str(shard)
    need(HASH.fullmatch(root) and type(key) is str and re.fullmatch(r"[0-9a-f]+", key),
         "B_reg key/root differs")
    observed = fetch(manifest, role, f"/proof/root-hash/{root}/address/{SYSTEM}/key/{key}")
    p = observed.get("proofs", {})
    data_root = observed.get("dataTrieRootHash")
    need(HASH.fullmatch(data_root or "") and type(p.get("mainProof")) is list and
         p["mainProof"] and type(p.get("dataTrieProof")) is list and p["dataTrieProof"],
         "B_reg account/data proof absent")
    account_value = verify_trie(root, bytes([255]) * 32, p["mainProof"])
    data_value = verify_trie(data_root, bytes.fromhex(key), p["dataTrieProof"])
    value = observed.get("value")
    need(type(value) is str and re.fullmatch(r"(?:[0-9a-f]{2})*", value),
         "B_reg protected value malformed")
    # Native VerifyProof checks the path, but its boolean does not authenticate
    # a separately returned value. Extract the account's data root and data
    # value from the actual last leaf nodes of the verified paths.
    account = proto(account_value)
    need(one(account, 4, 2) == bytes.fromhex(data_root),
         "B_reg account data root differs")
    need(logical_leaf_matches(data_value, bytes.fromhex(key), bytes([255]) * 32,
                              bytes.fromhex(value)),
         "B_reg proof leaf value differs")
    return observed


def native_header(manifest, kind, hash_hex, role, fetch=path,
                  expected_v3=None, expected_parent=None):
    need(HASH.fullmatch(hash_hex), "B_reg native header hash absent")
    stem = "/internal/"
    raw_response = fetch(manifest, role, stem + "raw/" + kind + "/by-hash/" + hash_hex)
    raw = b64(raw_response.get("block"))
    need(h(raw) == hash_hex, "B_reg raw header hash differs")
    p = proto(raw)
    if kind == "shardblock":
        if p.get(1, [(None, None)])[0][0] == 2:  # V2 wraps the V1 Header.
            p = proto(one(p, 1, 2))
        # Field 5 is a varint ShardID (or absent for shard zero) in V3, but
        # bytes PubKeysBitmap in V1. The public block cannot choose how the
        # rehashed raw header is decoded.
        wire = p.get(5, [(None, None)])[0][0]
        need(wire in (None, 0, 2), "native shard header version ambiguous")
        v3 = wire != 2
        need(expected_v3 is None or
             (type(expected_v3) is bool and v3 == expected_v3),
             "native shard header version differs")
        shard_field, mini_field, refs_field = (5, 11, 13) if v3 else (6, 13, 16)
        if v3:
            execution = proto(one(p, 21, 2))
            root = one(proto(one(execution, 2, 2)), 5, 2)
        else:
            root = one(p, 15, 2)
        need(len(root) == 32, "B_reg raw shard state root absent")
        return {"nonce": one(p, 1, 0), "shardID": one(p, shard_field, 0, 0),
                "prevHash": one(p, 2, 2),
                "miniBlockHeaders": miniblocks(many(p, mini_field, 2)),
                "metaBlockHashes": many(p, refs_field, 2), "v3": v3,
                "stateRootHash": root.hex()}
    need(kind == "metablock", "native header kind differs")
    # V3's field 8 is the previous hash; V1's field 10 is. Select only the
    # representation bound to the preceding authenticated meta identity.
    need(type(expected_parent) is str and HASH.fullmatch(expected_parent),
         "selected metachain parent absent")
    v3_match = p.get(8) == [(2, bytes.fromhex(expected_parent))]
    v1_match = p.get(10) == [(2, bytes.fromhex(expected_parent))]
    need(v3_match != v1_match, "metachain header version/parent ambiguous")
    v3 = v3_match
    if v3:
        execution = proto(one(p, 19, 2))
        meta_execution = proto(one(execution, 2, 2))
        root = one(proto(one(meta_execution, 1, 2)), 5, 2)
    else:
        root = one(p, 13, 2)
    need(len(root) == 32, "B_reg raw metachain state root absent")
    return {"nonce": one(p, 1, 0), "prevHash": one(p, 8 if v3 else 10, 2),
            "miniBlockHeaders": miniblocks(many(p, 11 if v3 else 16, 2)),
            "v3": v3, "stateRootHash": root.hex()}


def admin_digest(domain, kind, *values):
    return hashlib.blake2b(records.frame(b"DRWA/ADMIN/" + kind + b"/candidate1",
                                        domain, *values), digest_size=32).digest()


def applied_key(domain, effect_id, shard):
    leg = admin_digest(domain, b"LEG", effect_id, shard.to_bytes(4, "big"))
    return b"ELRONDDRWA@adminApplied@" + admin_digest(domain, b"APPLIED_ID", effect_id, leg)


def applied_envelope(raw, domain, token, effect, shard, function):
    fields = records.fields(raw, 23)
    need(fields[0] == b"DRWA/ADMIN_ENVELOPE/candidate1" and fields[1] == domain and
         fields[2] == effect and fields[3] == admin_digest(domain, b"LEG", effect,
                                                          shard.to_bytes(4, "big")) and
         fields[4] == b"DRWAApplyTokenAdmin" and fields[7] == token and
         fields[9] == b"PREPARED_CEB" and fields[10] == (1).to_bytes(8, "big") and
         fields[11:14] == [b"", b"", b""] and
         fields[15] == function and
         fields[17] == shard.to_bytes(4, "big") and fields[18] == bytes([255]) * 32,
         "B_reg applied LEG envelope differs")
    return {"effect_id": effect.hex(), "leg_id": fields[3].hex(),
            "function": fields[15].decode("ascii")}


def readiness_effects(manifest, capture, token, shard, fetch):
    anchor = capture.get("native_record", {}).get("block_info", {})
    root, block_hash, nonce = (anchor.get(x) for x in ("rootHash", "hash", "nonce"))
    need(type(root) is str and HASH.fullmatch(root) and
         type(block_hash) is str and HASH.fullmatch(block_hash) and
         type(nonce) is int and nonce > 0, "B_reg metachain readiness anchor absent")
    receipt = capture.get("receipt", {}).get("transaction", {})
    submitted = capture.get("header", {})
    need(receipt.get("blockHash") == block_hash and receipt.get("blockNonce") == nonce and
         submitted.get("hash") == block_hash and submitted.get("nonce") == nonce and
         submitted.get("stateRootHash") == root,
         "B_reg readiness anchor is not the receipt submission block")
    public = fetch(manifest, "observer3", f"/block/by-nonce/{nonce}?withTxs=true&withLogs=true")["block"]
    height = fetch(manifest, "observer3", "/network/status").get("status", {}).get("erd_highest_final_nonce")
    need(public.get("hash") == block_hash and public.get("stateRootHash") == root and
         public.get("status") == "on-chain" and type(height) is int and height >= nonce,
         "B_reg metachain readiness root differs")
    need(type(public.get("prevBlockHash")) is str and
         HASH.fullmatch(public["prevBlockHash"]), "B_reg metachain predecessor absent")
    header = native_header(manifest, "metablock", block_hash, "observer3", fetch,
                           expected_parent=public["prevBlockHash"])
    need(header["nonce"] == nonce and header["stateRootHash"] == root,
         "B_reg raw metachain state root differs")
    key = b"ELRONDDRWA@burnReadiness@" + token
    witnessed = proof(manifest, 3, root, key.hex(), fetch)
    f = records.fields(bytes.fromhex(witnessed["value"]), 6)
    need(f[0] == b"DRWA/BURN_READINESS/candidate1" and f[1] == token and
         len(f[2]) > 0 and f[3] == (3).to_bytes(4, "big") and
         len(f[5]) == 32 and len(f[4]) in (0, 32),
         "B_reg readiness record differs")
    effects = [(f[4], b"ESDTSetTokenType")] * bool(f[4]) + [
        (f[5], b"ESDTUnSetBurnRoleForAll")]
    return effects, {"hash": block_hash, "nonce": nonce,
                     "parent_hash": public["prevBlockHash"]}


def public_admin_candidates(value, domain, token, shard, effects):
    """Use public SCR data only to locate proof candidates, never as proof."""
    found = []
    if type(value) is dict:
        data = value.get("data")
        if type(data) is str:
            variants = [data]
            try:
                variants.append(b64(data).decode("ascii"))
            except (ValueError, UnicodeError):
                pass
            for variant in variants:
                if variant.startswith("DRWAApplyTokenAdmin@"):
                    encoded = variant[len("DRWAApplyTokenAdmin@"):]
                    if re.fullmatch(r"(?:[0-9a-f]{2})+", encoded):
                        for effect, function in effects:
                            try:
                                applied_envelope(bytes.fromhex(encoded), domain, token,
                                                 effect, shard, function)
                            except ValueError:
                                continue
                            found.append((effect, function, encoded))
        for nested in value.values():
            found.extend(public_admin_candidates(nested, domain, token, shard, effects))
    elif type(value) is list:
        for nested in value:
            found.extend(public_admin_candidates(nested, domain, token, shard, effects))
    return found


def replay(manifest, shard, target, start_nonce, parent_shard_hash,
           submission, genesis_meta_hash, budget, fetch=path):
    """Replay only the bounded post-submission shard window and its meta suffix."""
    role = "observer" + str(shard)
    previous_shard, meta_hash, meta_nonce = parent_shard_hash, submission["parent_hash"], submission["nonce"] - 1
    started = False
    completed = {}
    need(target["nonce"] - start_nonce + 1 <= budget.replay_blocks,
         "B_reg replay block limit exceeded")
    for nonce in range(start_nonce, target["nonce"] + 1):
        public = fetch(manifest, role,
                       f"/block/by-nonce/{nonce}?withTxs=true&withLogs=true")["block"]
        block_hash = public.get("hash")
        need(type(block_hash) is str and HASH.fullmatch(block_hash) and
             public.get("nonce") == nonce and public.get("shard") == shard and
             public.get("prevBlockHash") == previous_shard and
             public.get("status") == "on-chain", "B_reg selected shard chain differs")
        header = native_header(manifest, "shardblock", block_hash, role, fetch,
                               expected_v3=not bool(public.get("pubKeyBitmap")))
        need(header.get("nonce") == nonce and header.get("shardID") == shard and
             header.get("prevHash") == bytes.fromhex(previous_shard) and
             header.get("stateRootHash") == public.get("stateRootHash"),
             "B_reg raw shard header differs")
        pre_hash, pre_nonce = meta_hash, meta_nonce
        included = {x["hash"]: x for x in header.get("miniBlockHeaders", [])}
        prior_meta, prior_nonce, first_partial = meta_hash, meta_nonce, False
        for ref_bytes in header.get("metaBlockHashes", []):
            ref = ref_bytes.hex()
            if not started:
                if ref != submission["hash"]:
                    continue
                started = True
            meta = native_header(manifest, "metablock", ref, "observer3", fetch,
                                 expected_parent=prior_meta)
            need(meta.get("nonce") == prior_nonce + 1 and
                 meta.get("prevHash") == bytes.fromhex(prior_meta),
                 "B_reg metachain predecessor/order differs")
            cross = {x["hash"] for x in meta.get("miniBlockHeaders", [])
                     if x.get("receiverShardID") == shard}
            state = completed.setdefault(ref, set())
            state.update(x for x in cross & included.keys()
                         if header["v3"] or included[x]["final"])
            full = cross <= state
            if not full:
                first_partial = True
            if full and not first_partial and meta["nonce"] > meta_nonce:
                meta_hash, meta_nonce = ref, meta["nonce"]
                del completed[ref]
            prior_meta, prior_nonce = ref, meta["nonce"]
        if nonce == target["nonce"]:
            need(started, "B_reg submission metachain anchor absent")
            need(block_hash == target["hash"], "B_reg target shard block differs")
            return {"complete": True, "b_reg_hash": block_hash,
                    "parent_hash": previous_shard, "shard": shard,
                    "pre_hash": pre_hash, "pre_nonce": pre_nonce,
                    "post_hash": meta_hash, "post_nonce": meta_nonce,
                    "genesis_hash": genesis_meta_hash}
        previous_shard = block_hash
    raise ValueError("B_reg selected shard block absent")


class WorkBudget:
    def __init__(self, choice, fetch, capture=None):
        self.fetch_source = fetch
        self.capture = capture
        self.scan_blocks = choice["max_scanned_blocks"]
        self.replay_blocks = choice["max_replay_blocks"]
        self.requests = choice["max_requests"]
        self.bytes = choice["max_total_bytes"]
        self.deadline = time.monotonic() + choice["max_wall_seconds"]
        self.used_requests = self.used_bytes = 0

    def fetch(self, manifest, role, route, payload=None):
        need(time.monotonic() < self.deadline, "B_reg observer wall limit exceeded")
        need(self.used_requests < self.requests, "B_reg request limit exceeded")
        self.used_requests += 1
        response = self.fetch_source(manifest, role, route, payload)
        size = len(json.dumps(response, separators=(",", ":")).encode())
        need(size <= 2097152 and self.used_bytes + size <= self.bytes,
             "B_reg response byte limit exceeded")
        self.used_bytes += size
        need(time.monotonic() < self.deadline, "B_reg observer wall limit exceeded")
        if self.capture is not None:
            # Persist the last complete public response before a proof or
            # expected-value check can refuse it. A stop never resends.
            self.capture({"status": "READ_ONLY_RESPONSE_BEFORE_CHECK; NO RESEND",
                           "role": role, "route": route, "response": response,
                           "requests": self.used_requests, "response_bytes": self.used_bytes})
        return response


def collect(payload, fetch=path, progress=None, capture_response=None):
    manifest, plan, capture = (payload.get(x) for x in ("manifest", "plan", "capture"))
    need(type(manifest) is dict and type(plan) is dict and type(capture) is dict,
         "B_reg sealed context absent")
    choice = plan.get("breg_selection")
    need(type(choice) is dict and type(choice.get("shard")) is int and
         0 <= choice["shard"] <= 2 and
         all(type(choice.get(x)) is str and HASH.fullmatch(choice[x])
             for x in ("genesis_shard_hash", "genesis_meta_hash")) and
         type(choice.get("domain_hex")) is str and
         re.fullmatch(r"(?:[0-9a-f]{2})+", choice["domain_hex"]) and
         type(choice.get("poll_attempts")) is int and
         1 <= choice["poll_attempts"] <= 3600 and
         type(choice.get("poll_interval_seconds")) is int and
         1 <= choice["poll_interval_seconds"] <= 3600 and
         all(type(choice.get(k)) is int and 1 <= choice[k] <= cap for k, cap in
             (("max_scanned_blocks", 128), ("max_replay_blocks", 128),
              ("max_requests", 1024), ("max_total_bytes", 33554432))),
         "B_reg source/anchor selection absent")
    need(type(choice.get("max_wall_seconds")) is int and
         1 <= choice["max_wall_seconds"] <= 240,
         "B_reg wall stop selection absent")
    shard = choice["shard"]
    original, token = payload.get("original_hash"), payload.get("target_token")
    need(type(original) is str and HASH.fullmatch(original) and
         type(token) is str and re.fullmatch(r"[A-Z0-9]+-[0-9a-f]{6}", token) and
         capture.get("tx_hash") == original,
         "B_reg original or selected token differs")
    before = capture.get("breg_pre_heights", {}).get("observer" + str(shard))
    need(type(before) is int and before >= 0, "B_reg pre-send final height absent")
    domain = bytes.fromhex(choice["domain_hex"])
    budget = WorkBudget(choice, fetch, capture_response)
    limited = budget.fetch
    effects, submission = readiness_effects(manifest, capture, token.encode(), shard, limited)
    cursor = before
    if progress is not None:
        progress({"status": "AMBIGUOUS READ-ONLY OBSERVATION; NO RESEND",
                  "submission_hash": submission["hash"], "cursor": cursor,
                  "scanned_blocks": 0, "requests": budget.used_requests,
                  "response_bytes": budget.used_bytes})
    for attempt in range(choice["poll_attempts"]):
        height = limited(manifest, "observer" + str(shard), "/network/status")\
            .get("status", {}).get("erd_highest_final_nonce")
        need(type(height) is int and height >= cursor,
             "B_reg finalized height regressed")
        need(height - before <= budget.scan_blocks,
             "B_reg scanned block range limit exceeded")
        for nonce in range(cursor + 1, height + 1):
            role = "observer" + str(shard)
            block = limited(manifest, role,
                          f"/block/by-nonce/{nonce}?withTxs=true&withLogs=true")["block"]
            need(block.get("status") == "on-chain" and block.get("shard") == shard and
                 block.get("nonce") == nonce and HASH.fullmatch(block.get("hash", "")) and
                 HASH.fullmatch(block.get("stateRootHash", "")),
                 "B_reg first LEG block is not final")
            parent = limited(manifest, role,
                           f"/block/by-nonce/{nonce-1}?withTxs=true&withLogs=true")["block"]
            need(parent.get("hash") == block.get("prevBlockHash") and
                 HASH.fullmatch(parent.get("stateRootHash", "")),
                 "B_reg parent/root differs")
            candidates = public_admin_candidates(block, domain, token.encode(), shard, effects)
            for effect, function, encoded in candidates:
                raw_header = native_header(manifest, "shardblock", block["hash"], role,
                                           limited, expected_v3=not bool(block.get("pubKeyBitmap")))
                need(raw_header["nonce"] == nonce and raw_header["shardID"] == shard and
                     raw_header["prevHash"] == bytes.fromhex(parent["hash"]) and
                     raw_header["stateRootHash"] == block["stateRootHash"],
                     "B_reg raw shard state root differs")
                key = applied_key(domain, effect, shard).hex()
                new = proof(manifest, shard, raw_header["stateRootHash"], key, limited)
                need(new["value"] == encoded, "B_reg public SCR/applied value differs")
                envelope = applied_envelope(bytes.fromhex(new["value"]), domain,
                                            token.encode(), effect, shard, function)
                start_parent = limited(manifest, role,
                                       f"/block/by-nonce/{before}?withTxs=true&withLogs=true")["block"]
                need(start_parent.get("status") == "on-chain" and
                     start_parent.get("nonce") == before and
                     start_parent.get("shard") == shard and
                     HASH.fullmatch(start_parent.get("hash", "")) and
                     HASH.fullmatch(start_parent.get("stateRootHash", "")) and
                     (before != 0 or start_parent["hash"] == choice["genesis_shard_hash"]),
                     "B_reg replay shard parent absent")
                context = replay(manifest, shard, block, before + 1, start_parent["hash"],
                                 submission, choice["genesis_meta_hash"], budget, limited)
                context["domain_hex"] = choice["domain_hex"]
                return {"schema": "p7-op01-breg-v1", "original_hash": original,
                        "token": token, "first_leg": "REGISTRATION_APPLIED",
                        "applied": envelope,
                        "b_reg": {"hash": block["hash"], "parent_hash": parent["hash"],
                                  "root_hash": block["stateRootHash"], "nonce": nonce,
                                  "shard": shard},
                        "selected_context": context,
                        "key_proof": {"committed": new}}
            cursor = nonce
            if progress is not None:
                progress({"status": "AMBIGUOUS READ-ONLY OBSERVATION; NO RESEND",
                          "submission_hash": submission["hash"], "attempt": attempt + 1,
                          "cursor": cursor, "highest_final_nonce": height,
                          "scanned_blocks": cursor - before,
                          "requests": budget.used_requests,
                          "response_bytes": budget.used_bytes})
        if attempt + 1 < choice["poll_attempts"]:
            need(time.monotonic() + choice["poll_interval_seconds"] < budget.deadline,
                 "B_reg observer wall limit exceeded")
            time.sleep(choice["poll_interval_seconds"])
    raise ValueError("B_reg first finalized LEG unavailable")


if __name__ == "__main__":
    def write_record(selected, value, name):
        need(selected.is_absolute() and selected.name == name and
             selected.parent.is_dir(), "B_reg custody destination differs")
        with tempfile.NamedTemporaryFile(mode="w", dir=selected.parent,
                                         prefix=".breg-read-", delete=False) as output:
            temporary = Path(output.name)
            json.dump(value, output, sort_keys=True, indent=2)
            output.write("\n")
        os.replace(temporary, selected)
    need(len(sys.argv) in (1, 2, 3), "B_reg custody arguments differ")
    progress = (lambda value: write_record(Path(sys.argv[1]), value, "BREG-PROGRESS.json")) if len(sys.argv) >= 2 else None
    capture_response = (lambda value: write_record(Path(sys.argv[2]), value, "BREG-LAST-RESPONSE.json")) if len(sys.argv) == 3 else None
    json.dump(collect(json.load(sys.stdin), progress=progress, capture_response=capture_response),
              sys.stdout, sort_keys=True)
    sys.stdout.write("\n")
