#!/usr/bin/env python3
"""One attempt at the four dependent OP01 native calls on a sealed loopback chain.

The package selects all static bytes, prices, routes and oracles. Later arguments
may reference only captured, oracle-checked results from earlier steps. No key
leaves the F5 material directory. Importing this module performs no I/O.
"""
import base64
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import tomllib
import urllib.error
import urllib.request

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
STEPS = (("01A", "DRWAEnrolProgrammeAuthorities", 0, 4),
         ("01B", "DRWAAdmitIssuer", 1, 6),
         ("01C", "DRWARegisterBootstrapIntent", 1, 2),
         ("01D", "DRWARegisterToken", 1, 3))
FOLDERS = {"01A": "01A-enrolment", "01B": "01B-issuer-admission",
           "01C": "01C-bootstrap-intent", "01D": "01D-registration-B_reg"}
PUB = ("12eff44d4da30629b00b85d8cc5f3617412ba3cdfd520402dd25d8ed4e400575",
       "aecd002b95ecd650653321fd24ccfc638f1d7f0e3681b2752d4fbe4a87aee273")
ADDR = ("erd1zthlgn2d5vrznvqtshvvchekzaqjhg7dl4fqgqkayhvw6njqq46strkq9h",
        "erd14mxsq2u4ant9qefny87jfn8uvw836lcwx6qmyafdf7ly4pawufesx5g574")
SYSTEM_ACCOUNT = "erd1lllllllllllllllllllllllllllllllllllllllllllllllllllsckry7t"
ESDT_SYSTEM_CONTRACT = "erd1qqqqqqqqqqqqqqqpqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqzllls8a5w6u"
HASH = re.compile(r"[0-9a-f]{64}\Z")
HEX = re.compile(r"(?:[0-9a-f]{2})+\Z")
DEC = re.compile(r"(?:0|[1-9][0-9]*)\Z")
ROUTE = re.compile(r"/(?:address/erd1[0-9a-z]{58}(?:/(?:key/[0-9a-f]+|balance))?\?onFinalBlock=true|proof/root-hash/[0-9a-f]{64}/address/erd1[0-9a-z]{58}(?:/key/[0-9a-f]+)?|block/by-hash/[0-9a-f]{64}\?withTxs=true|transaction/[0-9a-f]{64}\?withResults=true)\Z")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def put_new(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x") as handle:
        json.dump(value, handle, sort_keys=True, indent=2)
        handle.write("\n")


# The one no-rebroadcast journal of an assembly. It lies beside (never in) the sealed
# package; the launch view mounts it writable over the otherwise read-only assembly.
ATTEMPTS = "p7-op01-attempts"


class PriorAttempt(FileExistsError, ValueError):
    """An earlier launch of this assembly may have submitted an original."""


def put_durable(path, value):
    """Create one record and make it and its directory entry durable before returning."""
    raw = (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        view = memoryview(raw)
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
    finally:
        os.close(fd)
    sync_directory(path.parent)


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def attempt_journal(assembly):
    """Open the journal exactly as execution will use it: refuse any earlier entry and
    prove one durable create/remove there, before any read, signature or send."""
    journal = Path(assembly) / ATTEMPTS
    require(not journal.is_symlink() and journal.is_dir(),
            "OP01 attempt journal is not provisioned by the launch view: " + str(journal))
    earlier = sorted(item.name for item in journal.iterdir())
    if earlier:
        raise PriorAttempt("previous OP01 original may have been submitted: " + ", ".join(earlier))
    probe = journal / (".writable-" + str(os.getpid()))
    try:
        put_durable(probe, {"status": "JOURNAL WRITE PROBE; NO ATTEMPT"})
    except OSError as exc:
        raise ValueError("OP01 attempt journal is not writable: " + (exc.strerror or str(exc))) from None
    probe.unlink()
    sync_directory(journal)
    return journal


def pointer(value, path):
    require(type(path) is str and path.startswith("/") and "~" not in path,
            "unselected capture pointer")
    for name in path[1:].split("/"):
        if type(value) is list:
            require(name.isdecimal() and int(name) < len(value), "capture index absent")
            value = value[int(name)]
        else:
            require(type(value) is dict and name in value, "capture field absent: " + path)
            value = value[name]
    return value


def resolve(value, earlier):
    if type(value) is dict:
        require(set(value) == {"from_step", "pointer"} and value["from_step"] in earlier,
                "future or unverified dependency")
        return pointer(earlier[value["from_step"]], value["pointer"])
    return value


def bindings():
    source = HERE / "procedures/op01-key-bindings.py"
    if not source.is_file():
        source = HERE / "op01-key-bindings.py"
    require(source.is_file(), "sealed OP01 native key derivation absent")
    spec = importlib.util.spec_from_file_location("op01_key_bindings", source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def check_oracle(capture, assertions, step_id):
    require(type(assertions) is list and assertions, "per-step oracle absent")
    seen = set()
    for item in assertions:
        require(type(item) is dict and item.get("id") not in seen and
                item.get("id") in ("native-result", "finality", "header-root",
                                   "payer-balance", "fee", "refund", "native-record",
                                   "receipt", "account-proof", "pre-balance", "pre-nonce",
                                   "fee-accumulator", "native-decoded", "b-reg", "selected-meta"),
                "oracle identifier absent or duplicated")
        seen.add(item["id"])
        fixed_paths = {"native-result": "/receipt/transaction/status",
                       "finality": "/finality/canonical",
                       "payer-balance": "/readbacks/payer/data/balance",
                       "pre-balance": "/prestate/balance",
                       "pre-nonce": "/prestate/nonce",
                       "fee": "/receipt/transaction/fee",
                       "refund": "/settlement/refund",
                       "fee-accumulator": "/readbacks/accumulator/data/block/accumulatedFees",
                       "native-record": "/native_record/value",
                       "account-proof": "/readbacks/account-proof/data/proof"}
        if item["id"] in fixed_paths:
            require(item.get("left") == fixed_paths[item["id"]],
                    "oracle source path differs: " + item["id"])
        if item["id"] == "finality":
            require(item.get("kind") == "eq" and item.get("expected") is True,
                    "canonical finality oracle weakened")
        if item["id"] == "header-root":
            require(item.get("kind") == "same" and item.get("left") == "/root_hash" and
                    item.get("right") == "/header/stateRootHash", "header root oracle weakened")
        if item["id"] == "receipt":
            require(item.get("kind") == "same" and item.get("left") == "/tx_hash" and
                    item.get("right") == "/receipt/transaction/hash", "receipt hash oracle weakened")
        if item["id"] == "native-decoded":
            require(item.get("kind") == "eq" and
                    item.get("left") == "/decoded_record/verified" and
                    item.get("expected") is True, "native decoder oracle weakened")
        if item["id"] == "b-reg":
            require(item.get("kind") == "eq" and item.get("left") == "/breg/first_leg" and
                    item.get("expected") == "REGISTRATION_APPLIED", "first LEG oracle weakened")
        if item["id"] == "selected-meta":
            require(item.get("kind") == "present" and
                    item.get("left") == "/breg/selected_context", "selected-meta oracle weakened")
        left = pointer(capture, item["left"])
        kind = item.get("kind")
        if kind == "eq":
            require(left == item["expected"], "oracle failed: " + item["id"])
        elif kind == "same":
            require(left == pointer(capture, item["right"]), "oracle failed: " + item["id"])
        elif kind == "integer-eq":
            require(type(left) in (int, str) and DEC.fullmatch(str(left)) and
                    type(item.get("expected")) is int and int(left) == item["expected"],
                    "numeric oracle failed: " + item["id"])
        elif kind == "present":
            require(left is not None and left != "" and left != [] and left != {},
                    "oracle field absent: " + item["id"])
        else:
            raise ValueError("unrecognised oracle predicate")
    require({"native-result", "finality", "header-root", "payer-balance",
             "fee", "refund", "native-record", "receipt", "account-proof",
             "pre-balance", "pre-nonce", "fee-accumulator", "native-decoded"} <= seen,
            "mandatory native/accounting oracle absent")
    if step_id == "01D":
        require({"b-reg", "selected-meta"} <= seen,
                "first LEG B_reg and selected-meta oracle absent")
    return True


def validate_plan(plan):
    require(type(plan) is dict and plan.get("schema") == "p7-op01-four-step-v1" and
            plan.get("scope") == "SYNTHETIC-LOOPBACK-ONLY" and
            plan.get("f5_public_manifest_sha256") ==
            "9524eda9abf03fd67d5013d223d8332140a8bfd4c483e95dcf76428de3acb5d1" and
            plan.get("f5_seal_receipt_sha256") ==
            "cea4bf4c38c39d501714d478fbaf87c3a524ee643e2fd7edac1d8df1d6e6cbe2",
            "OP01 exact package or F5 identity differs")
    rows = plan.get("steps")
    require(type(rows) is list and len(rows) == 4, "four ordered originals required")
    exact = plan.get("binding_schema") == "op01-native-keys-v1"
    if exact:
        bound = bindings()
        require(plan.get("programme_hex") == bound.PROGRAMME.hex() and
                plan.get("preseal_template_sha256") ==
                "757b6287bee24bd9ec8bb47bf0f157c3e1d10953de854009a8f44c8a35bc8f5d" and
                all(type(plan.get(name)) is str and HASH.fullmatch(plan[name])
                    for name in ("node_tuple_sha256", "proof_inputs_sha256")),
                "admitted OP01 programme differs")
        require(plan.get("genesis_install") == {
                    "key_hex": bound.genesis_key().hex(),
                    "value_sha256": "b94947e31e64bc753360eac3ba7cd63fe991a229f7b232331bed5df6606ca908",
                    "owner_hex": bound.OWNER.hex(),
                    "programme_hex": bound.PROGRAMME.hex(),
                    "genesis_metachain_observer": "observer3",
                    "readback": "raw-finalized-genesis-header-and-local-patricia-proof"},
                "fresh-genesis G6 system key selection differs")
    for row, (ident, call, signer, count) in zip(rows, STEPS):
        require(type(row) is dict and row.get("id") == ident and row.get("call") == call and
                row.get("signer_index") == signer and row.get("sender") == ADDR[signer] and
                row.get("receiver") == plan.get("system_contract_address") and
                type(row.get("arguments")) is list and len(row["arguments"]) == count and
                type(row.get("gas_price")) is int and row["gas_price"] > 0 and
                type(row.get("gas_limit")) is int and row["gas_limit"] > 0 and
                type(row.get("nonce")) in (int, dict) and
                type(row.get("value")) is str and DEC.fullmatch(row["value"]) and
                ((ident == "01D") == (int(row["value"]) > 0)),
                "selected original shape, actor or economics differs: " + ident)
        require(type(row.get("readbacks")) is list and row["readbacks"] and
                type(row.get("oracle")) is list and row["oracle"],
                "per-step readback/oracle absent: " + ident)
        require(type(row.get("native_record_key")) in (str, dict) and
                row.get("native_record_observer") == "observer3",
                "metachain system record selection absent")
        require(row.get("record_decoder") == f"p7/procedures/op01-{ident.lower()}-record.py",
                "source-bound native record decoder absent")
        require(type(row.get("record_context")) is dict and row["record_context"] and
                type(row.get("related_record_keys")) is dict,
                "native record context or related keys absent")
        if exact:
            require(row["native_record_key"] == bound.descriptor(ident, "primary") and
                    row["nonce"] == {"selected": "final-prestate-nonce"} and
                    row["record_context"] == bound.expected_context(ident, plan) and
                    row["related_record_keys"] == {
                        label: bound.descriptor(ident, label)
                        for label in bound.LABELS[ident] if label != "primary"},
                    "OP01 selected native key/context binding differs: " + ident)
        require(row.get("payer_observer") in {f"observer{i}" for i in range(3)},
                "selected payer source-shard observer absent")
        require({"native", "payer", "account-proof"} <=
                {entry.get("id") for entry in row["readbacks"] if type(entry) is dict},
                "committed native, payer or account proof readback absent")
        if exact:
            for entry in row["readbacks"]:
                require(type(entry) is dict and set(entry) == {"id", "route", "source"} and
                        type(entry["route"]) is str and
                        ((entry["source"] == "observer3" and
                          entry["route"] == "/block/by-hash/{block_hash}?withTxs=true")
                         if entry["id"] in ("native", "accumulator") else
                         (entry["source"] == row["payer_observer"] and
                          entry["route"] == f"/address/{row['sender']}/balance?onFinalBlock=true")
                         if entry["id"] == "payer" else
                         (entry["source"] == row["payer_observer"] and
                          entry["route"] ==
                          f"/proof/root-hash/{{payer_root_hash}}/address/{row['sender']}")
                         if entry["id"] == "account-proof" else False),
                        "OP01 selected readback has no Round 49 route: " + ident)
        require(type(row.get("poll_attempts")) is int and 1 <= row["poll_attempts"] <= 3600 and
                type(row.get("poll_interval_seconds")) is int and 1 <= row["poll_interval_seconds"] <= 3600,
                "receipt observation bound unavailable")
    require(plan.get("system_contract_address") == ESDT_SYSTEM_CONTRACT and
            type(plan.get("chain_id")) is str and plan["chain_id"] == "local-testnet" and
            type(plan.get("version")) is int and plan["version"] == 1 and
            type(plan.get("genesis_appointment_sha256")) is str and
            HASH.fullmatch(plan["genesis_appointment_sha256"]) and
            type(plan.get("x70_c04_sha256")) is str and HASH.fullmatch(plan["x70_c04_sha256"]) and
            type(plan.get("node_commit")) is str and re.fullmatch(r"[0-9a-f]{40}", plan["node_commit"]) and
            type(plan.get("factory_costs")) is dict and
            plan["factory_costs"] == {"ProgrammeEnrolmentGas": 255404800,
                                      "IssuerAdmissionGas": 185000000,
                                      "IntentGas": 351000000} and
            type(plan.get("target_token")) is str and
            re.fullmatch(r"[A-Z0-9]+-[0-9a-f]{6}", plan["target_token"]) and
            plan.get("breg_procedure") == "p7/procedures/op01-breg.py",
            "selected genesis, custody, C04 or native route unavailable")
    selection = plan.get("breg_selection")
    require(type(selection) is dict and type(selection.get("shard")) is int and
            0 <= selection["shard"] <= 2 and
            all(type(selection.get(k)) is str and HASH.fullmatch(selection[k])
                for k in ("genesis_shard_hash", "genesis_meta_hash")) and
            type(selection.get("domain_hex")) is str and HEX.fullmatch(selection["domain_hex"]) and
            type(selection.get("poll_attempts")) is int and
            1 <= selection["poll_attempts"] <= 3600 and
            type(selection.get("poll_interval_seconds")) is int and
            1 <= selection["poll_interval_seconds"] <= 3600,
            "B_reg authenticated genesis or bounded collection selection absent")
    if exact:
        require(selection["shard"] == 1 and len(bytes.fromhex(selection["domain_hex"])) == 32 and
                selection["poll_attempts"] == 120 and selection["poll_interval_seconds"] == 1 and
                selection.get("max_scanned_blocks") == 128 and
                selection.get("max_replay_blocks") == 128 and
                selection.get("max_requests") == 1024 and
                selection.get("max_total_bytes") == 33554432 and
                selection.get("max_wall_seconds") == 240,
                "OP01 selected B_reg shard/domain/bounds differ")


def check_c04(plan, numerical):
    require(type(numerical) is dict and numerical.get("schema") == "p7-op01-c04-v1" and
            type(numerical.get("steps")) is list and
            [item.get("id") for item in numerical["steps"]] == [x[0] for x in STEPS],
            "X70 four-step numerical packet differs")
    economics = {"pre-balance", "pre-nonce", "payer-balance", "fee",
                 "refund", "fee-accumulator"}
    for selected, measured in zip(plan["steps"], numerical["steps"]):
        from_plan = [item for item in selected["oracle"] if item.get("id") in economics]
        require(measured.get("oracle") == from_plan and
                {item["id"] for item in from_plan} == economics,
                "selected OP01 economics differ from X70's exact numerical packet")


def unsigned(row, plan, earlier, prestate=None):
    args = [resolve(x, earlier) for x in row["arguments"]]
    require(all(type(x) is str and HEX.fullmatch(x) for x in args),
            "selected native argument bytes unavailable")
    nonce = (prestate["nonce"] if row["nonce"] == {"selected": "final-prestate-nonce"}
             and type(prestate) is dict and type(prestate.get("nonce")) is int
             else resolve(row["nonce"], earlier))
    require(type(nonce) is int and nonce >= 0, "authenticated payer nonce unavailable")
    data = base64.b64encode((row["call"] + "@" + "@".join(args)).encode("ascii")).decode("ascii")
    return {"nonce": nonce, "value": row["value"], "receiver": row["receiver"],
            "sender": row["sender"], "gasPrice": row["gas_price"],
            "gasLimit": row["gas_limit"], "data": data,
            "chainID": plan["chain_id"], "version": plan["version"]}


class NativeIO:
    def __init__(self, assembly, material):
        self.assembly = Path(assembly)
        self.material = Path(material).resolve(strict=True)
        self._load("native-runner.py", "p7_native")
        self._load("campaign-runner.py", "p7_campaign")
        self._load("procedures/op01-breg.py", "op01_breg")

    def _load(self, filename, name):
        path = self.assembly / "package/p7" / filename
        spec = importlib.util.spec_from_file_location(name, path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        setattr(self, name, module)

    def sign(self, index, tx):
        package = self.assembly / "package"
        sdk = self.assembly / "runner-source/packages/multiversx-execution-driver"
        preimage = subprocess.run(["node", str(sdk / "p7-op01-signing-bytes.mjs")],
                                 input=json.dumps(tx), text=True, capture_output=True,
                                 cwd=sdk, timeout=10, check=True).stdout.strip()
        require(HEX.fullmatch(preimage), "native SDK signing bytes unavailable")
        signer = package / "p7/op01-f5-signer"
        signed = subprocess.run([str(signer), str(index), PUB[index]], input=preimage,
                                text=True, capture_output=True, cwd=self.material,
                                timeout=10, check=True).stdout.strip()
        require(re.fullmatch(r"[0-9a-f]{128}", signed), "F5 detached signature unavailable")
        result = {**tx, "signature": signed}
        digest = subprocess.run(["node", str(sdk / "p7-hash-original.mjs")],
                                input=json.dumps(result), text=True, capture_output=True,
                                cwd=sdk, timeout=10, check=True).stdout.strip()
        require(HASH.fullmatch(digest), "SDK original hash unavailable")
        return result, digest

    def request(self, path, payload=None, *, deadline=None, late_path=None):
        return self.p7_native.request(path, payload, deadline=deadline, late_path=late_path)

    def observe(self, manifest, role, path):
        return self.p7_campaign.observer_request(manifest, role, path)

    def enforcement_requirement(self, manifest):
        return enforcement_requirement(self.assembly, manifest)

    def prestate(self, manifest, row):
        role, address = row["payer_observer"], row["sender"]
        observed = self.observe(manifest, role, f"/address/{address}?onFinalBlock=true")
        account, block_info = observed.get("account"), observed.get("blockInfo")
        require(type(account) is dict and type(block_info) is dict and
                account.get("address") == address and
                type(account.get("balance")) is str and DEC.fullmatch(account["balance"]) and
                type(account.get("nonce")) is int and account["nonce"] >= 0 and
                type(block_info.get("nonce")) is int and
                type(block_info.get("hash")) is str and HASH.fullmatch(block_info["hash"]) and
                type(block_info.get("rootHash")) is str and HASH.fullmatch(block_info["rootHash"]),
                "payer source prestate is not one final coordinate")
        return {"balance": account["balance"], "nonce": account["nonce"],
                "block_info": block_info, "observer": role}

    def breg(self, manifest, plan, tx_hash, capture, folder):
        path = self.assembly / "package" / plan["breg_procedure"]
        require(path.is_file(), "sealed B_reg collector absent")
        try:
            raw = subprocess.run([sys.executable, "-B", str(path),
                                  str(folder.resolve() / "BREG-PROGRESS.json")],
                                 input=json.dumps({"original_hash": tx_hash,
                                                   "target_token": plan["target_token"],
                                                   "capture": capture, "manifest": manifest,
                                                   "plan": plan}),
                                 text=True, capture_output=True, cwd=self.assembly / "package",
                                 timeout=plan["breg_selection"]["max_wall_seconds"] + 5,
                                 check=True).stdout
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
            put_new(folder / "BREG-STOP.json", {"status": "AMBIGUOUS READ-ONLY OBSERVATION; NO RESEND",
                                                  "type": type(exc).__name__,
                                                  "returncode": getattr(exc, "returncode", None)})
            raise
        observed = json.loads(raw)
        self.p7_campaign.verify_op01_breg(plan, manifest, tx_hash, observed)
        return observed

    def breg_prestate(self, manifest):
        heights = {}
        for shard in range(3):
            role = "observer" + str(shard)
            value = self.observe(manifest, role, "/network/status")
            height = value.get("status", {}).get("erd_highest_final_nonce")
            require(type(height) is int and height >= 0,
                    "B_reg pre-send final height absent")
            heights[role] = height
        return heights

    def genesis_preflight(self, manifest, plan):
        """Prove the admitted G6 bytes at the selected fresh genesis root."""
        parser = self.op01_breg
        genesis = plan["breg_selection"]["genesis_meta_hash"]
        raw_response = parser.path(manifest, "observer3",
                                   "/internal/raw/metablock/by-hash/" + genesis)
        raw = parser.b64(raw_response.get("block"))
        require(parser.h(raw) == genesis, "fresh metachain genesis header hash differs")
        fields = parser.proto(raw)
        # The original fresh metachain genesis is a V1 MetaBlock. V3's field
        # 13 is EpochStart, so it cannot be interpreted as a V1 root.
        require(parser.one(fields, 1, 0, 0) == 0 and
                len(fields.get(13, [])) == 1 and fields[13][0][0] == 2 and
                len(fields[13][0][1]) == 32,
                "fresh metachain genesis root absent or version differs")
        root = fields[13][0][1].hex()
        public = parser.path(manifest, "observer3",
                             "/block/by-nonce/0?withTxs=true&withLogs=true")["block"]
        require(public.get("hash") == genesis and public.get("nonce") == 0 and
                public.get("stateRootHash") == root and public.get("status") == "on-chain",
                "fresh metachain genesis public/root link differs")
        shard_hash = plan["breg_selection"]["genesis_shard_hash"]
        shard_raw = parser.b64(parser.path(
            manifest, "observer1", "/internal/raw/shardblock/by-hash/" + shard_hash
        ).get("block"))
        require(parser.h(shard_raw) == shard_hash,
                "fresh execution-shard genesis header hash differs")
        shard_fields = parser.proto(shard_raw)
        shard_root = parser.one(shard_fields, 15, 2)
        require(parser.one(shard_fields, 1, 0, 0) == 0 and
                parser.one(shard_fields, 6, 0, 0) == plan["breg_selection"]["shard"] and
                len(shard_root) == 32,
                "fresh execution-shard genesis root absent or version differs")
        shard_public = parser.path(manifest, "observer1",
                                   "/block/by-nonce/0?withTxs=true&withLogs=true")["block"]
        require(shard_public.get("hash") == shard_hash and shard_public.get("nonce") == 0 and
                shard_public.get("stateRootHash") == shard_root.hex() and
                shard_public.get("status") == "on-chain",
                "fresh execution-shard genesis public/root link differs")
        key = plan["genesis_install"]["key_hex"]
        proof = parser.proof(manifest, 3, root, key, parser.path)
        expected = (self.assembly / "package/p7/op01-genesis-appointment.bin").read_bytes()
        require(sha(expected) == plan["genesis_install"]["value_sha256"] and
                proof.get("value") == expected.hex(),
                "admitted G6 appointment absent from fresh native genesis")
        plane_key = (b"ELRONDDRWA@plane@state").hex()
        plane_proof = parser.proof(manifest, 3, root, plane_key, parser.path)
        plane = bytes.fromhex(plane_proof.get("value", ""))
        require(len(plane) == 46 and plane[:14] == b"NORMAL" + bytes(8) and
                plane[14:] != bytes(32),
                "fresh native genesis NORMAL plane absent")
        count_key = (b"ELRONDDRWA@registry@count").hex()
        initial_count = parser.proof(manifest, 3, root, count_key, parser.path)
        require(initial_count.get("value") == bytes(8).hex(),
                "fresh native genesis registry count is not zero")
        return {"genesis_meta_hash": genesis, "root_hash": root,
                "genesis_shard_hash": shard_hash, "shard_root_hash": shard_root.hex(),
                "system_key_hex": key, "value_sha256": sha(expected),
                "proof": proof, "normal_plane_key_hex": plane_key,
                "normal_plane_value_hex": plane.hex(), "normal_plane_proof": plane_proof,
                "registry_count_key_hex": count_key, "registry_count_proof": initial_count,
                "public_block": public,
                "shard_public_block": shard_public}

    def time_limits(self, manifest, plan):
        """The two ends of this attempt: the sealed node lifetime from the recorded launch, and the proof expiry."""
        values = re.findall(r"(?m)^export LOCALNET_MAX_SECONDS=([0-9]+)$",
                            (self.assembly / "package/local-overrides.sh").read_text())
        require(len(values) == 1 and int(values[0]) in (600, 3600),
                "sealed node lifetime unavailable; nothing signed")
        if int(values[0]) == 3600:
            launcher = self.assembly / "pinned/node-source/scripts/testnet/include/terminal.sh"
            require(launcher.is_file() and
                    ('"$seconds" -le 3600' in launcher.read_text() or
                     all(part in launcher.read_text() for part in (
                         'local limit=3600', 'case ${LOCALNET_RUNTIME_PROFILE:-legacy} in',
                         'legacy|op01) ;;', '"$seconds" -le "$limit"'))),
                    "3600 s launcher not present in selected Node; nothing signed")
        # The launch is the staged-window completion of this exact sealed manifest, recorded inside the window.
        recorded = self.assembly / "owner203-completion.json"
        require(recorded.is_file() and not recorded.is_symlink(),
                "recorded launch completion unavailable for this package; nothing signed")
        completion = json.loads(recorded.read_bytes())
        checked, window = completion.get("checked_unix"), manifest["clock"]["operator_window"]
        require(completion.get("status") == "WINDOW-VALIDATED-NOT-EXECUTION-AUTHORIZED" and
                completion.get("manifest_sha256") == sha((self.assembly / "manifest.json").read_bytes()) and
                completion.get("clock") == manifest["clock"] and
                type(checked) in (int, float) and window[0] <= checked <= window[1],
                "recorded launch completion unavailable for this package; nothing signed")
        return {"launch_unix": checked, "lifetime_seconds": int(values[0]),
                "node_end_unix": checked + int(values[0]), "proof_end_unix": proof_validity_end_unix(plan),
                "proof_windows_unix": proof_windows_unix(plan)}

    def decode_record(self, row, capture):
        path = self.assembly / "package" / row["record_decoder"]
        require(path.is_file(), "sealed native record decoder absent")
        raw = subprocess.run([sys.executable, "-B", str(path)],
                             input=json.dumps(capture), text=True, capture_output=True,
                             cwd=self.assembly / "package", timeout=30, check=True).stdout
        decoded = json.loads(raw)
        require(type(decoded) is dict and decoded.get("verified") is True and
                type(decoded.get("record")) is dict and decoded["record"],
                "native record decoder did not verify current lineage")
        return decoded

    def verify_account_proof(self, manifest, role, root, address, proof):
        require(role in {f"observer{i}" for i in range(4)} and HASH.fullmatch(root) and
                type(proof) is list and proof, "selected account proof differs")
        rows = [item for item in manifest["roles"] if item["id"] == role]
        require(len(rows) == 1, "selected proof observer differs")
        argv = rows[0]["argv"]
        endpoint = argv[argv.index("-rest-api-interface") + 1]
        require(re.fullmatch(r"127\.0\.0\.1:1000[0-3]", endpoint),
                "proof verifier is not selected loopback")
        url = "http://" + endpoint + "/proof/verify"
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                raise urllib.error.HTTPError(req.full_url, code, "redirect refused", headers, fp)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        payload = json.dumps({"roothash": root, "address": address, "proof": proof}).encode()
        req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
        with opener.open(req, timeout=5) as response:
            require(response.url == url, "proof verifier redirected")
            body = json.load(response)
        require(body.get("code") == "successful" and not body.get("error"),
                "native proof verifier refused")
        return body.get("data", {}).get("ok") is True


# The gateway's exact answer while no observer knows an accepted original yet
# (proxy ErrTransactionNotFound -> HTTP 500 internal_issue). Observed in R8.
NOT_YET_KNOWN = {"data": None, "error": "transaction not found", "code": "internal_issue"}


def process_status(io, tx_hash, deadline, late_path):
    """One receipt-window status read. 'transaction not found' is a PENDING
    observation, never a reason to resend; every other gateway error is fatal."""
    try:
        return io.request("/transaction/" + tx_hash + "/process-status", deadline=deadline,
                          late_path=late_path)
    except urllib.error.HTTPError as exc:
        raw = exc.read(4097) if exc.fp is not None else b""
        try:
            body = json.loads(raw, object_pairs_hook=dict)
        except (ValueError, UnicodeError):
            raise exc from None
        if exc.code != 500 or len(raw) > 4096 or body != NOT_YET_KNOWN:
            raise exc from None
        return {"status": "PENDING-NOT-YET-KNOWN", "gateway_http_status": 500,
                "gateway_body": body, "gateway_body_sha256": sha(raw)}


# DRWA enforcement gate (C-META01, R8): a DRWA native call in a block DRWA does
# not enforce is denied (before the Node fix: it halted the metachain). OP01 signs
# 01A only after the chain itself shows an enforced, V3, steadily producing state.
# 200 rounds: run c of EXT-4 saw validators that soft-restarted 81 and 95 s after
# Supernova activation stall, while every later restart (from the second epoch
# after activation) recovered (evidence/f_lanes/claude-ext4-20261217/ROOT_CAUSE.md
# "Run c shard 0 stall", timing lines). 200 committed rounds of 600 ms are 120 s,
# past that 95 s with margin; requiring at least two enforcement-epoch lengths also
# keeps the send out of the first post-activation epoch boundary.
ENFORCEMENT_MIN_ROUNDS = 200
ENFORCEMENT_POLL_SECONDS = 2
# G-2 (C-OP01 R9 rehearsal, 18 Dec; coordinator ruling): the purpose above is kept, the "no missed round" form is
# not. That form could never be met: the rehearsal on the sealed 12-role package missed 1 to 8 rounds per chain
# in its first 200 Supernova rounds. The window is now N committed V3 blocks (a nonce difference of N, N as above),
# the base block already of an epoch at or after enforcement, and at most ALLOWANCE missed rounds inside it (a
# round difference of at most N + ALLOWANCE), so it still spans at least N rounds of 600 ms and still starts
# inside the enforcement epochs. Allowance basis (measured, evidence/f_lanes/c-op01-r9-20261218/G2_ALLOWANCE.md):
# the sealed package's rehearsal missed at most 8 rounds per chain (metachain; shards 3 to 4), every miss single;
# the shortest chain stall observed in any run is 18 consecutive missed rounds (EXT-4 run d metachain; run c
# metachain 19, shards 56 and 89). 17 is the largest allowance that still refuses every observed stall, and it
# admits the measured worst case of the sealed package.
ENFORCEMENT_MISSED_ROUND_ALLOWANCE = 17
# G-1 (same ruling): an observer transport or HTTP error during the wait is "not enforced in this sample", never an
# abort; the rehearsal's metachain observer answered HTTP 500 "block not found" for its own final nonce at its
# epoch-4 start. At the bound the gate still refuses with nothing signed, and names every observer whose latest
# samples all failed. Any other fault (a refused route, a malformed answer) stays fatal at once.
OBSERVER_FAULTS = (OSError, http.client.HTTPException)
# Timing basis (independent review F of C-OP01 R9). The node switches round duration per round, not per epoch: at
# Node 095c1e2 consensus/round/round.go:230-236 (TimeDurationForRound) uses the Supernova duration only for rounds at
# or after SupernovaEnableRound, and V3 headers (lastExecutionResult, required below) start at that round. With the
# sealed configuration (SupernovaEnableRound 40; 4000 ms before it, 600 ms from it) the earliest enforcement is
# 40 x 4 s + 200 x 0.6 s = 280 s after genesis, a lower bound: each missed round inside the window adds 0.6 s.
# enforcement_requirement's per-epoch sum below is only the wait's upper bound; execute() caps the wait by the time
# budget (time_budget) so it never runs past the last moment 01A-01D could still finish.
METACHAIN = 4294967295
CHAIN_PARAMETERS = re.compile(r"\{\s*EnableEpoch\s*=\s*(\d+)\s*,\s*RoundDuration\s*=\s*(\d+)\s*,"
                              r"\s*RoundsPerEpoch\s*=\s*(\d+)\s*,")


def enforcement_requirement(assembly, manifest):
    """The enforcement epoch, window and bound, from the package's own sealed config."""
    cfg = Path(assembly) / "package/node/config"
    enforcement = tomllib.loads((cfg / "drwa.toml").read_text()).get("DRWAEnforcementEnableEpoch")
    supernova = tomllib.loads((cfg / "enableEpochs.toml").read_text()).get(
        "EnableEpochs", {}).get("SupernovaEnableEpoch")
    require(type(enforcement) is int and type(supernova) is int and enforcement >= supernova,
            "DRWA enforcement before Supernova cannot be observed through V3 headers")
    parameters = sorted((int(e), int(d), int(r)) for e, d, r in
                        CHAIN_PARAMETERS.findall((cfg / "config_validator.toml").read_text()))
    require(parameters and parameters[0][0] == 0 and all(d > 0 and r > 0 for _, d, r in parameters),
            "sealed chain parameters unavailable")

    def at(epoch):
        return [row for row in parameters if row[0] <= epoch][-1]

    rounds = max(ENFORCEMENT_MIN_ROUNDS, 2 * at(enforcement)[2])
    milliseconds = sum(at(epoch)[1] * at(epoch)[2] for epoch in range(enforcement))
    milliseconds += rounds * at(enforcement)[1]
    bound = 2 * milliseconds // 1000 + 120
    observers = {}
    for role in manifest.get("roles", []):
        argv = role.get("argv", [])
        if not str(role.get("id", "")).startswith("observer") or "-destination-shard-as-observer" not in argv:
            continue
        shard = argv[argv.index("-destination-shard-as-observer") + 1]
        observers[role["id"]] = METACHAIN if shard == "metachain" else int(shard)
    shards = sorted(observers.values())
    require(shards and shards[-1] == METACHAIN and shards[:-1] == list(range(len(shards) - 1)),
            "sealed package lacks an observer for every shard and the metachain")
    return {"enforcement_epoch": enforcement, "rounds": rounds,
            "missed_round_allowance": ENFORCEMENT_MISSED_ROUND_ALLOWANCE, "bound_seconds": bound,
            "poll_seconds": ENFORCEMENT_POLL_SECONDS, "observers": observers}


def observer_fault(exc):
    """A short, recordable description of one observer transport or HTTP error."""
    if isinstance(exc, urllib.error.HTTPError):
        raw = exc.read(4097) if exc.fp is not None else b""
        return f"HTTP {exc.code}: " + raw[:300].decode("utf-8", "replace")
    return (type(exc).__name__ + ": " + str(exc))[:300]


def await_enforcement(io, manifest, root, latest_unix=None):
    """Bounded wait for every shard and the metachain to show N committed V3 blocks of epochs at or after
    enforcement with at most the allowance of missed rounds between them. Never signs; refuses at the bound.

    latest_unix, when given, caps the wait at that wall-clock moment (the OP01 time budget)."""
    selected = io.enforcement_requirement(manifest)
    epoch, rounds = selected["enforcement_epoch"], selected["rounds"]
    allowance = selected["missed_round_allowance"]
    require(type(rounds) is int and rounds > 0 and type(allowance) is int and allowance >= 0,
            "enforcement window or missed-round allowance unavailable")
    deadline = time.monotonic() + selected["bound_seconds"]
    capped = latest_unix is not None and time.monotonic() + (latest_unix - time.time()) < deadline
    if capped:
        deadline = time.monotonic() + (latest_unix - time.time())

    def enforced(block, nonce, shard):
        return (type(block) is dict and block.get("nonce") == nonce and block.get("shard") == shard and
                type(block.get("epoch")) is int and block["epoch"] >= epoch and
                type(block.get("round")) is int and type(block.get("lastExecutionResult")) is dict)

    def sample_row(role, shard):
        final = io.observe(manifest, role, "/network/status").get("status", {}).get("erd_highest_final_nonce")
        require(type(final) is int and final >= 0, "observer final nonce unavailable")
        row = {"role": role, "shard": shard, "final_nonce": final, "enforced": False}
        if final < rounds:
            row["reason"] = "fewer committed blocks than the window"
            return row
        top = io.observe(manifest, role, f"/block/by-nonce/{final}?withTxs=true&withLogs=true").get("block")
        # The call span stays byte-identical to the Round 49 route contract's fingerprinted one (callsite_sha256).
        base = io.observe(manifest, role,
                                  f"/block/by-nonce/{final - rounds}?withTxs=true&withLogs=true").get("block")
        for name, block in (("top", top), ("base", base)):
            if type(block) is dict:
                row[name] = {"nonce": block.get("nonce"), "epoch": block.get("epoch"), "round": block.get("round"),
                             "v3": type(block.get("lastExecutionResult")) is dict}
        if not enforced(top, final, shard):
            row["reason"] = f"the final block is not an enforced V3 block of epoch >= {epoch}"
        elif not enforced(base, final - rounds, shard):
            row["reason"] = f"the window starts before an enforced V3 block of epoch >= {epoch}"
        else:
            missed = top["round"] - base["round"] - rounds
            row["missed_rounds"] = missed
            if missed < 0:
                row["reason"] = "the window's rounds are inconsistent"
            elif missed > allowance:
                row["reason"] = f"{missed} missed rounds in the window exceed the allowance {allowance}"
            else:
                row["enforced"] = True
        return row

    samples = 0
    errors = {}
    while True:
        samples += 1
        observed, ready = [], True
        for role, shard in sorted(selected["observers"].items()):
            try:
                row = sample_row(role, shard)
                if role in errors:
                    errors[role]["trailing_failed_samples"] = 0
            except OBSERVER_FAULTS as exc:
                fault = errors.setdefault(role, {"failed_samples": 0, "trailing_failed_samples": 0})
                fault["failed_samples"] += 1
                fault["trailing_failed_samples"] += 1
                fault["last_error"] = observer_fault(exc)
                row = {"role": role, "shard": shard, "enforced": False, "error": fault["last_error"],
                       "reason": "observer error; not enforced in this sample"}
            ready = ready and row["enforced"]
            observed.append(row)
        record = {"enforcement_epoch": epoch, "committed_blocks": rounds, "missed_round_allowance": allowance,
                  "bound_seconds": selected["bound_seconds"], "samples": samples, "observed": observed,
                  "observer_errors": errors, "deadline": "time budget" if capped else "sealed bound"}
        if ready:
            put_new(Path(root) / "ENFORCEMENT.json",
                    dict(record, status="ENFORCED; COMMITTED V3 BLOCKS WITHIN THE MISSED-ROUND ALLOWANCE"))
            return record
        if time.monotonic() + selected["poll_seconds"] >= deadline:
            put_new(Path(root) / "ENFORCEMENT.json", dict(record, status="NOT ENFORCED WITHIN BOUND; NOTHING SIGNED"))
            failing = "".join(f"; observer {role} failed on the last {fault['trailing_failed_samples']} of "
                              f"{samples} samples ({fault['last_error']})"
                              for role, fault in sorted(errors.items()) if fault["trailing_failed_samples"])
            if capped:
                raise ValueError("DRWA enforcement not observed before the OP01 time budget runs out" + failing +
                                 "; nothing signed")
            raise ValueError("DRWA enforcement not observed within the sealed bound" + failing + "; nothing signed")
        time.sleep(selected["poll_seconds"])


REHEARSAL_UNKNOWN_HASH = "00" * 32
REHEARSAL_POLLS = 3


# Time budget before the first signature (independent review F of C-OP01 R9). Two clocks end an OP01 attempt:
# - the node process lifetime: the Node launcher runs every node under /usr/bin/timeout LOCALNET_MAX_SECONDS
#   (scripts/testnet/include/terminal.sh:54 sets the selected cap; :174/:179 apply it), sealed in the package's
#   local-overrides.sh, from that process's own start. Every node starts after the staged-window completion the
#   launch records (owner203-completion.json checked_unix, written immediately before the operator starts), so that
#   recorded moment + the lifetime is the conservative end;
# - the proof frames the sealed plan carries: every signed entry-312 message ends with its not-before and not-after
#   (u64 milliseconds); the earliest not-after across all frames is the proof end.
# An attempt cannot be retried once 01A is sent (no rebroadcast), so 01A is signed only if every step fits before
# the earlier end under the bounds this runner itself applies; no bound is shortened to make it fit.
HTTP_BOUND_SECONDS = 5  # every observer, gateway and proof-verification read: urllib timeout 5
SIGN_BOUND_SECONDS = 30  # NativeIO.sign: three subprocesses of 10 s each
DECODE_BOUND_SECONDS = 30  # NativeIO.decode_record subprocess
NATIVE_KEY_READS = 7  # native_record_key: final read, status, block, proof, repeat and two proof verifications


def frame_fields(raw):
    """The fields of one length-prefixed frame (0x0a, varint length, value), the entry-312 proof encoding."""
    fields, index = [], 0
    while index < len(raw):
        require(raw[index] == 0x0a, "proof frame field tag differs")
        index, length, shift = index + 1, 0, 0
        while True:
            require(index < len(raw) and shift < 35, "proof frame length differs")
            byte = raw[index]
            index, length, shift = index + 1, length | ((byte & 127) << shift), shift + 7
            if byte < 128:
                break
        require(index + length <= len(raw), "proof frame field is truncated")
        fields.append(raw[index:index + length])
        index += length
    return fields


def proof_windows_unix(plan):
    """Intersect the signed proof windows belonging to each original.

    01A's two possessions and each envelope of 01C's proof frame and 01D's certificate frame are
    frame(message, positions, signatures) whose message ends with u64 not-before, u64 not-after; 01B's certificate
    is frame(id, hash, version, not-before, not-after, positions, signatures)."""
    def window(not_before, not_after):
        require(len(not_before) == 8 and len(not_after) == 8 and
                int.from_bytes(not_before, "big") < int.from_bytes(not_after, "big"),
                "proof frame validity unreadable; nothing signed")
        start, end = int.from_bytes(not_before, "big"), int.from_bytes(not_after, "big")
        require(end - start <= 596000, "proof frame exceeds native validity; nothing signed")
        return start / 1000, end / 1000

    def envelope_window(raw):
        envelope = frame_fields(raw)
        require(len(envelope) == 3, "proof envelope differs; nothing signed")
        message = frame_fields(envelope[0])
        require(len(message) >= 2, "proof message differs; nothing signed")
        return window(message[-2], message[-1])

    args = {row["id"]: row["arguments"] for row in plan["steps"]}
    windows = {"01A": [envelope_window(bytes.fromhex(args["01A"][2])),
                       envelope_window(bytes.fromhex(args["01A"][3]))]}
    certificate = frame_fields(bytes.fromhex(args["01B"][5]))
    require(len(certificate) == 7, "01B certificate differs; nothing signed")
    windows["01B"] = [window(certificate[3], certificate[4])]
    for ident, index in (("01C", 1), ("01D", 2)):
        envelopes = frame_fields(bytes.fromhex(args[ident][index]))
        require(len(envelopes) == 3, ident + " proof frames differ; nothing signed")
        windows[ident] = [envelope_window(raw) for raw in envelopes]
    result = {ident: (max(start for start, _ in entries), min(end for _, end in entries))
              for ident, entries in windows.items()}
    require(all(start < end for start, end in result.values()),
            "step proof frames have no common validity; nothing signed")
    return result


def proof_validity_end_unix(plan):
    """Legacy earliest end, also used by the rehearsal's conservative wait cap."""
    return min(end for _, end in proof_windows_unix(plan).values())


def step_bound_seconds(plan, row):
    """The longest one step can take under the runner's own bounds, from its prestate to its oracle."""
    attempts, interval = row["poll_attempts"], row["poll_interval_seconds"]
    receipt_window = attempts * 5 + max(0, attempts - 1) * interval  # capture_step's receipt deadline
    reads = (1  # prestate
             + 2  # network config, send
             + 2  # finalized status and header
             + len(row["readbacks"])
             # capture_step verifies the payer account proof with one more read per account-proof readback
             + sum(1 for entry in row["readbacks"] if type(entry) is dict and entry.get("id") == "account-proof")
             + NATIVE_KEY_READS * (1 + len(row["related_record_keys"])))
    seconds = reads * HTTP_BOUND_SECONDS + SIGN_BOUND_SECONDS + receipt_window + DECODE_BOUND_SECONDS
    if row["id"] == "01D":
        seconds += 3 * HTTP_BOUND_SECONDS  # B_reg prestate heights
        if plan.get("binding_schema") == "op01-native-keys-v1":
            seconds += 4 * NATIVE_KEY_READS * HTTP_BOUND_SECONDS  # registration postflight
        seconds += plan["breg_selection"]["max_wall_seconds"] + 5  # NativeIO.breg subprocess bound
    return seconds


def time_budget(limits, plan):
    """Time left before the earlier of the two ends against the time every step may take."""
    if "proof_windows_unix" in limits:
        windows = limits["proof_windows_unix"]
        now = time.time()
        cursor = now
        elapsed = 0
        latest = limits["node_end_unix"]
        schedule = {}
        for row in plan["steps"]:
            ident = row["id"]
            start, end = windows[ident]
            cursor = max(cursor, start)
            receipt = row["poll_attempts"] * 5 + max(0, row["poll_attempts"] - 1) * row["poll_interval_seconds"]
            # Inclusion cannot be later than the completed receipt read. Count all reads before it.
            before_inclusion_reads = HTTP_BOUND_SECONDS * (3 + (3 if ident == "01D" else 0))
            inclusion = cursor + before_inclusion_reads + SIGN_BOUND_SECONDS + receipt
            latest = min(latest, end - elapsed - before_inclusion_reads - SIGN_BOUND_SECONDS - receipt)
            schedule[ident] = {"start_unix": cursor, "proof_end_unix": end,
                               "latest_inclusion_unix": inclusion,
                               "fits_proof": inclusion <= end}
            bound = step_bound_seconds(plan, row)
            cursor += bound
            elapsed += bound
        latest = min(latest, limits["node_end_unix"] - elapsed)
        sufficient = all(item["fits_proof"] for item in schedule.values()) and cursor <= limits["node_end_unix"]
        return {"node_end_unix": limits["node_end_unix"], "proof_end_unix": limits["proof_end_unix"],
                "binding_limit": "per-step proof frames and node process lifetime",
                "needed_seconds": round(cursor - time.time(), 3), "per_step_seconds":
                {row["id"]: step_bound_seconds(plan, row) for row in plan["steps"]},
                "left_seconds": round(limits["node_end_unix"] - time.time(), 3),
                "latest_enforcement_unix": latest,
                "schedule": schedule, "sufficient": sufficient}
    end = min(limits["node_end_unix"], limits["proof_end_unix"])
    per_step = {row["id"]: step_bound_seconds(plan, row) for row in plan["steps"]}
    needed = sum(per_step.values())
    left = end - time.time()
    return {"node_end_unix": limits["node_end_unix"], "proof_end_unix": limits["proof_end_unix"],
            "binding_limit": ("proof frame validity" if limits["proof_end_unix"] <= limits["node_end_unix"]
                              else "node process lifetime"),
            "needed_seconds": needed, "per_step_seconds": per_step, "left_seconds": round(left, 3),
            "latest_enforcement_unix": end - needed, "sufficient": left >= needed}


def rehearse_receipt_window(io, row, folder):
    """Without any signature or send: the receipt-window poll itself (same helper,
    transport, deadline and interval rules) against a hash no node can know. Every
    answer must be the pending 'not yet known' observation."""
    polls = min(REHEARSAL_POLLS, row["poll_attempts"])
    deadline = time.monotonic() + polls * 5 + max(0, polls - 1) * row["poll_interval_seconds"]
    seen = []
    for attempt in range(polls):
        require(time.monotonic() < deadline, "OP01 rehearsal receipt window wall limit exceeded")
        status = process_status(io, REHEARSAL_UNKNOWN_HASH, deadline,
                                folder / f"LATE-REHEARSAL-PROCESS-STATUS-{attempt:04d}.json")
        put_new(folder / f"REHEARSAL-PROCESS-STATUS-{attempt:04d}.json", status)
        require(status.get("status") == "PENDING-NOT-YET-KNOWN",
                "rehearsal receipt window did not observe the pending answer")
        seen.append(status["gateway_body_sha256"])
        if attempt + 1 < polls:
            time.sleep(min(row["poll_interval_seconds"], max(0, deadline - time.monotonic())))
    return {"unknown_hash": REHEARSAL_UNKNOWN_HASH, "pending_polls": len(seen), "body_sha256": seen}


def capture_step(io, manifest, row, tx, tx_hash, prestate, folder):
    if hasattr(io, "guard_capture_step"):
        require(io.guard_capture_step(row, tx, tx_hash) is True,
                "soak send gate absent before network request")
    config = io.request("/network/config")["config"]
    put_new(folder / "NETWORK_CONFIG.json", config)
    require(config.get("erd_chain_id") == "local-testnet", "gateway chain differs")
    try:
        sent = io.request("/transaction/send", json.dumps(tx, separators=(",", ":")).encode())
    except Exception as exc:
        put_new(folder / "SEND_ERROR.json", {"type": type(exc).__name__,
                                              "error": str(exc), "status": "AMBIGUOUS; NO RESEND"})
        raise
    put_new(folder / "SEND.json", sent)
    require(sent.get("txHash") == tx_hash, "POST response differs; no resend")
    receipt = None
    deadline = time.monotonic() + row["poll_attempts"] * 5 + \
        max(0, row["poll_attempts"] - 1) * row["poll_interval_seconds"]
    for attempt in range(row["poll_attempts"]):
        require(time.monotonic() < deadline, "OP01 receipt observation wall limit exceeded")
        status = process_status(io, tx_hash, deadline,
                                folder / f"LATE-PROCESS-STATUS-{attempt:04d}.json")
        if time.monotonic() >= deadline:
            put_new(folder / f"LATE-PROCESS-STATUS-{attempt:04d}.json",
                    {"status": "AMBIGUOUS; NO RESEND", "response": status})
            raise ValueError("OP01 receipt observation wall limit exceeded")
        put_new(folder / f"PROCESS_STATUS-{attempt:04d}.json", status)
        if status.get("status") in ("success", "fail", "invalid"):
            require(time.monotonic() < deadline, "OP01 receipt observation wall limit exceeded")
            receipt = io.request("/transaction/" + tx_hash + "?withResults=true", deadline=deadline,
                                 late_path=folder / "LATE-RECEIPT.json")
            if time.monotonic() >= deadline:
                put_new(folder / "LATE-RECEIPT.json",
                        {"status": "AMBIGUOUS; NO RESEND", "response": receipt})
                raise ValueError("OP01 receipt observation wall limit exceeded")
            put_new(folder / "RECEIPT.json", receipt)
            break
        if attempt + 1 < row["poll_attempts"]:
            remaining = deadline - time.monotonic()
            require(remaining > 0, "OP01 receipt observation wall limit exceeded")
            time.sleep(min(row["poll_interval_seconds"], remaining))
    require(type(receipt) is dict and type(receipt.get("transaction")) is dict,
            "native receipt unavailable; no resend")
    result = receipt["transaction"]
    require(result.get("hash") == tx_hash, "native receipt original hash differs")
    require(result.get("status") == "success", "native receipt execution status differs")
    for k, v in tx.items():
        if k != "signature":
            require(str(result.get(k)) == str(v), "native receipt original field differs: " + k)
    initial = tx["gasLimit"] * tx["gasPrice"]
    paid = result.get("fee")
    require(type(paid) is str and DEC.fullmatch(paid) and 0 <= int(paid) <= initial and
            ("initiallyPaidFee" not in result or
             result["initiallyPaidFee"] == str(initial)),
            "native fee or initially paid fee differs")
    settlement = {"initially_paid_fee": initial, "fee": int(paid),
                  "refund": initial - int(paid), "source": "signed gas limit × price minus returned fee"}
    put_new(folder / "SETTLEMENT.json", settlement)
    block_hash, block_nonce = result.get("blockHash"), result.get("blockNonce")
    require(type(block_hash) is str and HASH.fullmatch(block_hash),
            "committed receipt block hash absent")
    require(type(block_nonce) is int and block_nonce >= 0,
            "committed receipt block nonce absent")
    # Native node status exposes the highest finalized nonce; the observer
    # block-by-nonce read binds that finalized coordinate to hash and root.
    observer = row["observer"]
    require(observer in {"observer0", "observer1", "observer2", "observer3"},
            "selected observer unavailable")
    status = io.observe(manifest, observer, "/network/status")
    final_nonce = status.get("status", {}).get("erd_highest_final_nonce")
    require(type(final_nonce) is int and final_nonce >= block_nonce,
            "block is not finalized by selected observer")
    witnessed = io.observe(manifest, observer,
                           f"/block/by-nonce/{block_nonce}?withTxs=true&withLogs=true")["block"]
    put_new(folder / "HEADER.json", witnessed)
    require(witnessed.get("hash") == block_hash,
            "finalized canonical header hash differs from receipt")
    require(witnessed.get("nonce") == block_nonce,
            "finalized canonical header nonce differs from receipt")
    require(witnessed.get("status") == "on-chain",
            "finalized canonical header status differs")
    require(type(witnessed.get("stateRootHash")) is str and HASH.fullmatch(witnessed["stateRootHash"]),
            "finalized canonical header state root absent")
    reads = {}
    payer_root = None
    for entry in row["readbacks"]:
        require(type(entry) is dict and set(entry) == {"id", "route", "source"} and
                re.fullmatch(r"[a-z][a-z0-9-]*", entry["id"]) and entry["id"] not in reads,
                "readback route identity differs")
        source = entry["source"]
        require(source == "gateway" or source in {f"observer{i}" for i in range(4)},
                "readback source is not selected loopback")
        route = (entry["route"].replace("{tx_hash}", tx_hash)
                 .replace("{block_hash}", block_hash)
                 .replace("{root_hash}", witnessed["stateRootHash"])
                 .replace("{payer_root_hash}", payer_root or "UNAVAILABLE"))
        require(ROUTE.fullmatch(route), "native readback is not pinned loopback route")
        data = io.request(route) if source == "gateway" else io.observe(manifest, source, route)
        reads[entry["id"]] = {"route": route, "source": source, "data": data}
        put_new(folder / ("READBACK-" + entry["id"] + ".json"), reads[entry["id"]])
        if entry["id"] == "payer":
            payer = reads["payer"]["data"]
            payer_root = payer.get("blockInfo", {}).get("rootHash")
            require(type(payer_root) is str and HASH.fullmatch(payer_root),
                    "payer final root unavailable")
            require(type(payer.get("balance")) is str and DEC.fullmatch(payer["balance"]),
                    "payer final balance unavailable")
        if entry["id"] == "account-proof":
            require(payer_root is not None, "payer account proof final root unavailable")
            require(route == f"/proof/root-hash/{payer_root}/address/{tx['sender']}",
                    "payer account proof route differs from final root and sender")
            require(source == reads["payer"]["source"],
                    "payer account proof observer differs from payer readback")
            account_proof = reads["account-proof"]["data"].get("proof")
            require(type(account_proof) is list and account_proof,
                    "payer account proof absent")
            require(io.verify_account_proof(manifest, source, payer_root,
                                            tx["sender"], account_proof),
                    "payer account proof verification differs")
    return {"tx": tx, "tx_hash": tx_hash, "send": sent, "receipt": receipt,
            "settlement": settlement,
            "prestate": prestate,
            "header": witnessed, "root_hash": witnessed["stateRootHash"],
            "finality": {"observer": observer, "highest_final_nonce": final_nonce,
                         "committed_nonce": block_nonce, "canonical": True},
            "readbacks": reads}


def native_record_key(io, manifest, role, key, captured, folder, label,
                      address=SYSTEM_ACCOUNT):
    """One committed key read, verified against both account and data-trie roots."""
    require(type(key) is str and HEX.fullmatch(key), "native protected key unavailable")
    require(address in (SYSTEM_ACCOUNT, ESDT_SYSTEM_CONTRACT),
            "native postflight account is not selected")
    path = f"/address/{address}/key/{key}?onFinalBlock=true"
    before = io.observe(manifest, role, path)
    put_new(folder / (label + "-FINAL-READ.json"), before)
    info = before.get("blockInfo", {})
    nonce, block_hash, root = info.get("nonce"), info.get("hash"), info.get("rootHash")
    require(type(nonce) is int and nonce > 0 and type(block_hash) is str and
            HASH.fullmatch(block_hash) and type(root) is str and HASH.fullmatch(root) and
            type(before.get("value")) is str and HEX.fullmatch(before["value"]),
            "native final account coordinate/value unavailable")
    status = io.observe(manifest, role, "/network/status")
    put_new(folder / (label + "-STATUS.json"), status)
    require(type(status.get("status", {}).get("erd_highest_final_nonce")) is int and
            status["status"]["erd_highest_final_nonce"] >= nonce,
            "native system record is not finalized")
    block = io.observe(manifest, role, f"/block/by-nonce/{nonce}?withTxs=true&withLogs=true")["block"]
    put_new(folder / (label + "-BLOCK.json"), block)
    require(block.get("hash") == block_hash and block.get("nonce") == nonce and
            block.get("status") == "on-chain", "native final account block differs")
    committed = captured["receipt"]["transaction"]
    header = captured["header"]
    require(block_hash == committed.get("blockHash"),
            "native record block hash differs from receipt")
    require(block_hash == header.get("hash") and block.get("hash") == block_hash,
            "native record block hash differs from canonical header")
    require(nonce == committed.get("blockNonce"),
            "native record block nonce differs from receipt")
    require(nonce == header.get("nonce") and block.get("nonce") == nonce,
            "native record block nonce differs from canonical header")
    canonical_root = header.get("stateRootHash")
    require(type(canonical_root) is str and HASH.fullmatch(canonical_root),
            "native record canonical header state root unavailable")
    require(block.get("stateRootHash") == canonical_root,
            "native record block state root differs from canonical header")
    require(root == canonical_root,
            "native final account root differs from receipt committed header root")
    proof = io.observe(manifest, role,
                       f"/proof/root-hash/{canonical_root}/address/{address}/key/{key}")
    put_new(folder / (label + "-PROOF.json"), proof)
    repeated = io.observe(manifest, role, path)
    put_new(folder / (label + "-FINAL-REPEAT.json"), repeated)
    p = proof.get("proofs", {})
    verifier_role = "observer0" if role == "observer3" else "observer3"
    require(type(before.get("value")) is str and
         re.fullmatch(r"(?:[0-9a-f]{2})*", before["value"]),
         "native proof value malformed")
    require(block.get("stateRootHash") == root,
            "native system record proof root differs from block")
    require(proof.get("value") == before["value"],
            "native system record proof logical value differs from final read")
    require(type(proof.get("dataTrieRootHash")) is str and HASH.fullmatch(proof["dataTrieRootHash"]),
            "native system record data-trie root unavailable")
    require(type(p.get("mainProof")) is list and p["mainProof"],
            "native system record account proof absent")
    require(type(p.get("dataTrieProof")) is list and p["dataTrieProof"],
            "native system record data-trie proof absent")
    require(io.verify_account_proof(manifest, verifier_role, canonical_root, address, p["mainProof"]),
            "native system record account proof verification differs")
    require(io.verify_account_proof(manifest, verifier_role, proof["dataTrieRootHash"], key, p["dataTrieProof"]),
            "native system record data-trie proof verification differs")
    require(repeated == before,
            "native system record repeated final read differs")
    parser = io.op01_breg
    main_leaf = bytes.fromhex(p["mainProof"][-1])
    data_leaf = bytes.fromhex(p["dataTrieProof"][-1])
    require(len(main_leaf) > 1 and main_leaf[-1] == 1 and
            len(data_leaf) > 1 and data_leaf[-1] == 1,
            "native proof leaf absent")
    require(parser.one(parser.proto(parser.one(parser.proto(main_leaf[:-1]), 2, 2)),
                       4, 2) == bytes.fromhex(proof["dataTrieRootHash"]),
            "native account data root differs")
    owner = (bytes([255]) * 32 if address == SYSTEM_ACCOUNT else
             bytes([0] * 9 + [1] + [0] * 19 + [2, 255, 255]))
    require(parser.logical_leaf_matches(
                parser.one(parser.proto(data_leaf[:-1]), 2, 2),
                bytes.fromhex(key), owner, bytes.fromhex(before["value"])),
            "native proof leaf value differs")
    return {"value": before["value"], "block_info": info, "block": block,
            "proof": proof, "key": key, "observer": role,
            "proof_verified": True}


def registration_postflight(io, manifest, plan, captured, folder):
    """Rooted first registration count, native zero supply and creator return."""
    token = plan["target_token"]
    require(type(token) is str and re.fullmatch(r"[A-Z0-9]+-[0-9a-f]{6}", token),
            "selected registration token unavailable")
    require(captured.get("decoded_record", {}).get("record", {}).get("token") == token,
            "creator token differs from rooted association")
    token_bytes = token.encode("ascii")
    count = native_record_key(io, manifest, "observer3",
                              (b"ELRONDDRWA@registry@count").hex(), captured,
                              folder, "REGISTRY-COUNT")
    entry = native_record_key(io, manifest, "observer3",
                              (b"ELRONDDRWA@registry@entry@" + bytes(8)).hex(),
                              captured, folder, "REGISTRY-ENTRY")
    member = native_record_key(io, manifest, "observer3",
                               (b"ELRONDDRWA@registry@member@" + token_bytes).hex(),
                               captured, folder, "REGISTRY-MEMBER")
    require(bytes.fromhex(count["value"]) == (1).to_bytes(8, "big") and
            bytes.fromhex(entry["value"]) == token_bytes and
            bytes.fromhex(member["value"]) == b"\x01",
            "first native registry count or member differs")
    esdt = native_record_key(io, manifest, "observer3", token_bytes.hex(),
                             captured, folder, "ESDT-TOKEN", ESDT_SYSTEM_CONTRACT)
    parser = io.op01_breg
    fields = parser.proto(bytes.fromhex(esdt["value"]))
    # esdt.proto ESDTDataV2: owner 1, type 4, minted 13, burnt 14.
    require(len(fields.get(13, [])) == 1 and len(fields.get(14, [])) == 1 and
            parser.one(fields, 4, 2) == b"FungibleESDT" and
            parser.one(fields, 1, 2).hex() == captured["decoded_record"]["record"]["manager"] and
            int.from_bytes(parser.one(fields, 13, 2), "big") == 0 and
            int.from_bytes(parser.one(fields, 14, 2), "big") == 0,
            "native creator record or zero circulating supply differs")
    transaction = captured["receipt"]["transaction"]
    results = transaction.get("smartContractResults")
    require(type(results) is list and results, "native creator return SCR absent")
    returned = []
    for result in results:
        if type(result) is not dict or result.get("prevTxHash") != captured["tx_hash"] or \
                result.get("originalTxHash") != captured["tx_hash"] or \
                result.get("sender") != ESDT_SYSTEM_CONTRACT or \
                result.get("receiver") != captured["tx"]["sender"]:
            continue
        data = result.get("data")
        if type(data) is str and data == "@6f6b@" + token_bytes.hex():
            returned.append(result)
    require(len(returned) == 1 and
            type(returned[0].get("hash")) is str and HASH.fullmatch(returned[0]["hash"]),
            "native creator-returned token differs")
    return {"token": token, "count": count, "entry": entry, "member": member,
            "esdt": esdt, "creator_return": returned[0], "zero_supply": True}


def native_record(io, manifest, plan, row, earlier, captured, folder):
    role = row["native_record_observer"]
    exact = plan.get("binding_schema") == "op01-native-keys-v1"
    bound = bindings() if exact else None
    key = (bound.derive(row["id"], "primary", row["native_record_key"],
                        plan, earlier, captured) if exact else
           resolve(row["native_record_key"], earlier))
    primary = native_record_key(io, manifest, role, key, captured, folder, "NATIVE")
    related = {}
    labels = bound.LABELS[row["id"]][1:] if exact else row["related_record_keys"]
    for label in labels:
        chosen = row["related_record_keys"][label]
        require(type(label) is str and re.fullmatch(r"[a-z][a-z0-9-]*", label) and
                label not in related, "related record label differs")
        derived = (bound.derive(row["id"], label, chosen, plan, earlier,
                                captured, primary, related) if exact else
                   resolve(chosen, earlier))
        related[label] = native_record_key(io, manifest, role,
                                           derived, captured, folder,
                                           "RELATED-" + label)
        require(related[label]["block_info"] == primary["block_info"],
                "related record is not at the same final root")
    primary["related"] = related
    return primary


def prepare_original(plan, manifest, io, row, earlier, folder):
    """All selected first-signature readbacks; shared by execution and rehearsal."""
    prestate = io.prestate(manifest, row)
    put_new(folder / "PRESTATE.json", prestate)
    if plan.get("binding_schema") == "op01-native-keys-v1":
        selected_pre = {item["id"]: item for item in row["oracle"]
                        if item.get("id") in ("pre-balance", "pre-nonce")}
        require(set(selected_pre) == {"pre-balance", "pre-nonce"} and
                selected_pre["pre-balance"].get("kind") == "integer-eq" and
                selected_pre["pre-nonce"].get("kind") == "integer-eq" and
                int(prestate["balance"]) == selected_pre["pre-balance"]["expected"] and
                prestate["nonce"] == selected_pre["pre-nonce"]["expected"],
                "selected C04 payer prestate differs before signature")
    tx = unsigned(row, plan, earlier, prestate)
    require(tx["nonce"] == prestate["nonce"],
            "selected original nonce differs from final source prestate")
    return prestate, tx


def preflight_before_sign(plan, manifest, io, root):
    """The execution path itself, stopped at the first signature; never signs or sends."""
    return execute(plan, manifest, io, root, stop_before_sign=True)


def execute(plan, manifest, io, root, stop_before_sign=False, before_sign=None, after_step=None):
    """Execute once; injected IO permits offline in-process transport fixtures.

    The rehearsal (stop_before_sign) runs this same path, journal included, and
    stops immediately before the first signature."""
    root = Path(root)
    root.mkdir(mode=0o700)
    earlier = {}
    try:
        attempts = attempt_journal(getattr(io, "assembly", root.parent))
        limits = io.time_limits(manifest, plan)
        # The rehearsal measures the real enforcement time up to the earlier end; a live run stops waiting at the
        # last moment every step could still finish.
        latest = (min(limits["node_end_unix"], limits["proof_end_unix"]) if stop_before_sign
                  else time_budget(limits, plan)["latest_enforcement_unix"])
        await_enforcement(io, manifest, root, latest_unix=latest)
        budgeted = False
        if plan.get("binding_schema") == "op01-native-keys-v1":
            put_new(root / "GENESIS-READBACK.json", io.genesis_preflight(manifest, plan))
        for row in plan["steps"]:
            ident = row["id"]
            if not stop_before_sign and "proof_windows_unix" in limits:
                frame_start, frame_end = limits["proof_windows_unix"][ident]
                if time.time() < frame_start:
                    time.sleep(frame_start - time.time())
                require(time.time() < frame_end, ident + " proof frame expired; stop without rebroadcast")
            if (attempts / (ident + ".json")).exists():
                raise PriorAttempt("previous OP01 original may have been submitted: " + ident)
            folder = root / FOLDERS[ident]
            folder.mkdir(mode=0o700)
            prestate, tx = prepare_original(plan, manifest, io, row, earlier, folder)
            breg_pre_heights = io.breg_prestate(manifest) if ident == "01D" else None
            if breg_pre_heights is not None:
                put_new(folder / "BREG-PREHEIGHTS.json", breg_pre_heights)
            if not budgeted:
                # Before the first signature only: once 01A is signed the attempt never refuses on time.
                budget = time_budget(limits, plan)
                put_new(root / "TIME-BUDGET.json", budget)
                require(stop_before_sign or budget["sufficient"],
                        "OP01 time budget insufficient before the first signature; nothing signed")
                budgeted = True
            if stop_before_sign:
                window = rehearse_receipt_window(io, row, folder)
                put_new(root / "RESULT.json", {"status": "PRE-SIGNATURE-READY; NO SIGNING OR SUBMISSION",
                                               "step": ident, "prestate": prestate,
                                               "unsigned_original": tx,
                                               "receipt_window_rehearsal": window})
                return {}
            if "proof_windows_unix" in limits:
                receipt = row["poll_attempts"] * 5 + max(0, row["poll_attempts"] - 1) * row["poll_interval_seconds"]
                require(time.time() + SIGN_BOUND_SECONDS + 2 * HTTP_BOUND_SECONDS + receipt <= frame_end,
                        ident + " inclusion cannot fit signed proof frame; stop before signature")
            if before_sign is not None:
                require(before_sign(row, tx, earlier, prestate, folder) is True,
                        ident + " external verified-frame gate refused; nothing signed")
            signed, tx_hash = io.sign(row["signer_index"], tx)
            if hasattr(io, "guard_signed_original"):
                require(io.guard_signed_original(row, signed, tx_hash) is True,
                        ident + " verified signed original refused before journal")
            # Durable marker before the first network send. If any response is
            # ambiguous, even a different output directory cannot resend.
            marker = {"id": ident, "hash": tx_hash, "signed_original": signed,
                      "status": "POST MAY BE AMBIGUOUS"}
            put_durable(attempts / (ident + ".json"), marker)
            put_new(folder / "ATTEMPT.json", marker)
            captured = capture_step(io, manifest, row, signed, tx_hash, prestate, folder)
            if breg_pre_heights is not None:
                captured["breg_pre_heights"] = breg_pre_heights
            captured["native_record"] = native_record(io, manifest, plan, row, earlier, captured, folder)
            captured["record_context"] = {k: resolve(v, earlier)
                                           for k, v in row["record_context"].items()}
            captured["decoded_record"] = io.decode_record(row, captured)
            put_new(folder / "DECODED_RECORD.json", captured["decoded_record"])
            if ident == "01D":
                if plan.get("binding_schema") == "op01-native-keys-v1":
                    captured["registration_postflight"] = registration_postflight(
                        io, manifest, plan, captured, folder)
                    put_new(folder / "REGISTRATION-POSTFLIGHT.json",
                            captured["registration_postflight"])
                captured["breg"] = io.breg(manifest, plan, tx_hash, captured, folder)
                put_new(folder / "BREG.json", captured["breg"])
            put_new(folder / "CAPTURE.json", captured)
            check_oracle(captured, row["oracle"], ident)
            put_new(folder / "ORACLE.json", {"id": ident, "status": "PASS"})
            earlier[ident] = captured
            if after_step is not None:
                require(after_step(row, captured, earlier) is True,
                        ident + " external supervision refused; no next signature")
        put_new(root / "RESULT.json", {"status": "FOUR-STEP-CAPTURED; OWNER REVIEW PENDING",
                                       "steps": list(earlier)})
        return earlier
    except Exception as exc:
        put_new(root / "ABORT.json", {"completed": list(earlier),
                                     "error_type": type(exc).__name__, "error": str(exc),
                                     "status": ("STOP; NO SIGNING OR SUBMISSION" if stop_before_sign
                                                else "STOP; NO RETRY")})
        raise


def load_selected(assembly, expected_sha):
    assembly = Path(assembly).resolve(strict=True)
    manifest_raw = (assembly / "manifest.json").read_bytes()
    require(HASH.fullmatch(expected_sha) and sha(manifest_raw) == expected_sha,
            "selected manifest differs")
    manifest = json.loads(manifest_raw)
    spec = importlib.util.spec_from_file_location("p7_static", assembly / "package/p7/p7-static-review.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    require(module.review(assembly)["manifest_sha256"] == expected_sha,
            "full native package inventory differs")
    runtime = assembly / "p7-runtime.sha256"
    require(sha(runtime.read_bytes()) == manifest.get("p7_runtime_sha256"),
            "pinned P7 SDK runtime inventory differs")
    checked = set()
    for line in runtime.read_text().splitlines():
        digest, name = line.split("  ", 1)
        require(HASH.fullmatch(digest) and name.startswith("runner-source/") and
                ".." not in Path(name).parts and sha((assembly / name).read_bytes()) == digest,
                "pinned P7 SDK runtime member differs")
        checked.add(name)
    require({"runner-source/packages/multiversx-execution-driver/p7-hash-original.mjs",
             "runner-source/packages/multiversx-execution-driver/p7-op01-signing-bytes.mjs",
             "runner-source/packages/multiversx-execution-driver/dist/index.js"} <= checked,
            "native SDK signing/hash codec is not sealed")
    require({"p7/op01-runner.py", "p7/op01-f5-signer", "p7/op01-f5-seal-verify",
             "p7/op01-f5-signer.go", "p7/op01-f5-main.go", "p7/op01-select-f5.py",
             "p7/op01-f5-public-manifest.json", "p7/op01-f5-r1-selection.json"} <= set(manifest["members"]),
            "OP01 signer or seal-verifier member absent")
    require(manifest["members"]["p7/op01-f5-public-manifest.json"]["sha256"] ==
            "9524eda9abf03fd67d5013d223d8332140a8bfd4c483e95dcf76428de3acb5d1" and
            manifest["members"]["p7/op01-f5-r1-selection.json"]["sha256"] ==
            "9320500a59c9f9a83f7ef62f5ac529cdeb410616ccd6713a9442677389ae38dd" and
            not (assembly / "package/synthetic-authority-private.json").exists(),
            "OP01 F5 public selection or private package boundary differs")
    member = manifest["members"].get("p7/op01-four-step.json")
    require(type(member) is dict, "four-step selected packet is not sealed")
    raw = (assembly / "package/p7/op01-four-step.json").read_bytes()
    require(member == {"sha256": sha(raw), "bytes": len(raw)}, "four-step packet differs")
    plan = json.loads(raw)
    validate_plan(plan)
    require(plan.get("binding_schema") == "op01-native-keys-v1" and
            "p7/procedures/op01-key-bindings.py" in manifest["members"],
            "exact OP01 native key derivation is not sealed")
    inventory_name = "p7/op01-procedure-inventory.json"
    inventory_raw = (assembly / "package" / inventory_name).read_bytes()
    require(sha(inventory_raw) ==
            "29b2034eab32696883f00c02f3a9d2ef011c4229a868e5aca2c64d593ed084f5" and
            manifest["members"].get(inventory_name, {}).get("sha256") == sha(inventory_raw),
            "OP01 selected procedure inventory differs")
    inventory = json.loads(inventory_raw)
    require(inventory.get("schema") == "p7-op01-reviewed-procedures-v1" and
            type(inventory.get("members")) is dict, "OP01 procedure inventory invalid")
    for name, digest in inventory["members"].items():
        member_name = "p7/procedures/" + name
        require(manifest["members"].get(member_name, {}).get("sha256") == digest and
                sha((assembly / "package" / member_name).read_bytes()) == digest,
                "OP01 reviewed procedure differs: " + name)
    template_member = manifest["members"].get("p7/op01-preseal-template.json")
    require(type(template_member) is dict and
            template_member.get("sha256") == plan["preseal_template_sha256"] and
            sha((assembly / "package/p7/op01-preseal-template.json").read_bytes()) ==
            plan["preseal_template_sha256"] and
            "p7/op01-compose.py" in manifest["members"],
            "OP01 immutable preseal template or composer absent")
    for member_name, selected_sha in (("p7/op01-node-tuple.json", plan["node_tuple_sha256"]),
                                      ("p7/op01-proof-inputs.json", plan["proof_inputs_sha256"])):
        member = manifest["members"].get(member_name)
        require(type(member) is dict and member.get("sha256") == selected_sha and
                sha((assembly / "package" / member_name).read_bytes()) == selected_sha,
                "OP01 exact tuple or proof member differs")
    tuple_input = json.loads((assembly / "package/p7/op01-node-tuple.json").read_bytes())
    tuple_release = json.loads((assembly / "package/node/config/release.json").read_bytes())
    require(tuple_input.get("node_commit") == plan["node_commit"] and
            tuple_input.get("domain_hex") == plan["breg_selection"]["domain_hex"] and
            tuple_input.get("genesis_shard_hash") == plan["breg_selection"]["genesis_shard_hash"] and
            tuple_input.get("genesis_meta_hash") == plan["breg_selection"]["genesis_meta_hash"] and
            tuple_input.get("issuer_shard") == plan["breg_selection"]["shard"] and
            tuple_input.get("roles") == [item["id"] for item in manifest["roles"]] and
            tuple_input.get("source_tuple") == tuple_release.get("native_source") and
            tuple_input.get("binary_members") == tuple_release.get("binary_members") and
            type(tuple_input.get("config_sha256")) is dict and
            set(tuple_input["config_sha256"]) == {
                "nodesSetup.json", "genesis.json", "profile.json", "release.json",
                "drwa-synthetic-inputs.json", "initial-programme.bin",
                "deployment-identity.bin", "drwa.toml", "config_validator.toml",
                "config_observer.toml"} and
            all(type(digest) is str and HASH.fullmatch(digest)
                for digest in tuple_input["config_sha256"].values()),
            "OP01 tuple differs from selected native topology/genesis")
    require(all(sha((assembly / "package/node/config" / name).read_bytes()) == digest
                for name, digest in tuple_input["config_sha256"].items()),
            "OP01 tuple config bytes differ from sealed package")
    require(all(row["record_decoder"] in manifest["members"] for row in plan["steps"]),
            "selected native decoder sources are not sealed")
    require("p7/procedures/op01-breg.py" in manifest["members"],
            "selected native B_reg collector is not sealed")
    require(manifest["node"]["commit"] == plan["node_commit"],
            "selected node tuple differs")
    cfg = assembly / "package/node/config/drwa.toml"
    costs = tomllib.loads(cfg.read_text())["DRWASyntheticLifecycle"]
    require(all(costs.get(k) == v for k, v in plan["factory_costs"].items()),
            "selected synthetic native prices differ")
    appointment = manifest["members"].get("p7/op01-genesis-appointment.bin")
    require(type(appointment) is dict and
            appointment["sha256"] == plan["genesis_appointment_sha256"] and
            sha((assembly / "package/p7/op01-genesis-appointment.bin").read_bytes()) == appointment["sha256"],
            "genesis appointment is not the selected sealed member")
    c04 = manifest["members"].get("p7/op01-c04.json")
    require(type(c04) is dict and c04["sha256"] == plan["x70_c04_sha256"] and
            sha((assembly / "package/p7/op01-c04.json").read_bytes()) == c04["sha256"],
            "X70 numerical oracle is not the selected sealed member")
    numerical = json.loads((assembly / "package/p7/op01-c04.json").read_bytes())
    check_c04(plan, numerical)
    return assembly, manifest, plan


def execution_authority(raw, manifest_sha, custody_raw, owner_raw, review_raw):
    """A later separately approved record, bound to the immutable package."""
    record = json.loads(raw)
    require(type(record) is dict and record.get("schema") == "p7-op01-execution-authority-v1" and
            record.get("manifest_sha256") == manifest_sha and
            record.get("approved_steps") == [x[0] for x in STEPS] and
            record.get("owner_execution_decision") is True and
            record.get("independent_x42_x47_review") is True and
            type(record.get("owner_decision_sha256")) is str and HASH.fullmatch(record["owner_decision_sha256"]) and
            type(record.get("review_sha256")) is str and HASH.fullmatch(record["review_sha256"]) and
            type(record.get("custody_appointment_sha256")) is str and HASH.fullmatch(record["custody_appointment_sha256"]),
            "exact-package owner decision, reviews and signing custody absent")
    require(sha(custody_raw) == record["custody_appointment_sha256"] and
            sha(owner_raw) == record["owner_decision_sha256"] and
            sha(review_raw) == record["review_sha256"] and
            all(manifest_sha.encode() in source for source in (custody_raw, owner_raw, review_raw)),
            "authority source files are not bound to this exact manifest")
    return record


def main(argv):
    require((len(argv) == 10 and argv[1] == "execute") or
            (len(argv) == 6 and argv[1] == "preflight-before-sign"),
            "usage: p7-op01-runner.py execute ASSEMBLY MANIFEST_SHA F5_MATERIAL AUTHORITY_JSON CUSTODY OWNER REVIEW NEW_OUTPUT | preflight-before-sign ASSEMBLY MANIFEST_SHA F5_MATERIAL NEW_OUTPUT")
    # The launch view's journal, checked exactly as below, before anything else is read.
    attempt_journal(Path(argv[2]).resolve(strict=True))
    assembly, manifest, plan = load_selected(argv[2], argv[3])
    if argv[1] == "execute":
        execution_authority(Path(argv[5]).read_bytes(), argv[3],
                            Path(argv[6]).read_bytes(), Path(argv[7]).read_bytes(),
                            Path(argv[8]).read_bytes())
    material = Path(argv[4]).resolve(strict=True)
    require((material / "programme2-public-manifest.json").is_file() and
            sha((material / "programme2-public-manifest.json").read_bytes()) == plan["f5_public_manifest_sha256"] and
            sha((material / "programme2-material-seal.json").read_bytes()) == plan["f5_seal_receipt_sha256"],
            "F5 selected public material/seal differs")
    # The exact F5 verifier is built from its signed source into the package.
    subprocess.run([str(assembly / "package/p7/op01-f5-seal-verify"),
                    "verify-programme2-seal", str(material)],
                   stdout=subprocess.DEVNULL, check=True, timeout=15)
    io = NativeIO(assembly, material)
    if argv[1] == "execute":
        execute(plan, manifest, io, argv[9])
    else:
        preflight_before_sign(plan, manifest, io, argv[5])


if __name__ == "__main__":
    main(sys.argv)
