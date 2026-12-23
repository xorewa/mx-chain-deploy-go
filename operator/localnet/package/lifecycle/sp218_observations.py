#!/usr/bin/env python3
"""SP2-18 ordinary-only input for an independently admitted SP2-13 package.

This module creates an ordered, symbolic transaction/readback plan and checks
the resulting observations. It does not sign, send, restart or contact a node.
Resolve only the sealed genesis wallets and identifiers/nonces returned by
successful native issue/create transactions. A missing observation is a failure,
not permission to replace it with a fixture or rerun a submitted transaction.

Wire shapes: pinned v2.1.9 ESDT system SC and native built-ins, exercised by
factory/processing/qual_lanet_p43_ordinary_differential_test.go:198-233,492-524;
guardian wire shapes: integrationTests/vm/txsFee/guardAccount_test.go:183-260.
Ordinary sample quantities are those already used by ordinary-esdt.mjs and
that differential suite. No DRWA operation or private proof is in this plan.
"""
import argparse
import base64
import binascii
import hashlib
import json
import importlib.util
import os
import re
import subprocess
import tomllib
from pathlib import Path

META = 4294967295
REFERENCE = "5123176d1fa9237e52df2680d4e8bbcdc3ceb11a"
SHARDS = (0, 1, 2, META)
WALLETS = ("issuer", "same", "remote1", "remote2")
CONTRACTS = ("A.second", "A.first", "C.second", "C.first")
PLAIN_ESDT_TRANSFER = "plain-esdt-transfer"
FINALIZED_V3_ALLSFT = "allsft-roles-finalized-v3"
ROLE_SLOTS = ("observer0", "validator2", "observer1", "validator4",
              "observer2", "validator6", "observer3", "validator0")
ALL_ROLES = tuple(f"observer{i}" for i in range(4)) + tuple(f"validator{i}" for i in range(8))
HEX64 = re.compile(r"[0-9a-f]{64}")
TOKEN = re.compile(r"[A-Z0-9]{3,10}-[0-9a-f]{6}")
PROPS = tuple(x for p in ("canPause", "canFreeze", "canWipe", "canChangeOwner",
                          "canUpgrade", "canAddSpecialRoles") for x in (p, "true"))
MINT, BURN = "ESDTRoleLocalMint", "ESDTRoleLocalBurn"
CREATE, NFTBURN, ADD = "ESDTRoleNFTCreate", "ESDTRoleNFTBurn", "ESDTRoleNFTAddQuantity"


class ObservationFailure(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise ObservationFailure(message)


def hash64(value):
    return isinstance(value, str) and HEX64.fullmatch(value) is not None


def number(value):
    require(type(value) is int and value >= 0, "nonnegative native integer required")
    return value


def amount(value):
    require(isinstance(value, str) and re.fullmatch(r"0|[1-9][0-9]*", value), "native decimal amount required")
    return int(value)


def native_bytes(value):
    require(isinstance(value, str), "native base64 required")
    try:
        return base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error) as error:
        raise ObservationFailure("invalid native base64") from error


def read(kind, wallet=None, token=None, nonce=None, **expected):
    return {"kind": kind, "wallet": wallet, "token": token, "nonce": nonce, "expected": expected}


def account(wallet):
    return read("account", wallet)


def balance(wallet, token, n, value, **more):
    return read("balance" if n == 0 else "metadata", wallet, token, n, balance=str(value), **more)


def roles(wallet, token, *present, absent=()):
    return read("roles", wallet, token, present=list(present), absent=list(absent))


def meta(token, **expected):
    return read("properties", token=token, **expected)


def metal_roles(token, wallet, *present, absent=()):
    return read("meta_roles", wallet, token, present=list(present), absent=list(absent))


def expected_outcome(step):
    # Historical inclusion and process execution are separate native facts.
    process = step.get("expected_status", "success")
    history = step.get("expected_history_status") or process
    require(process in ("success", "fail", "invalid") and
            history in ("success", "fail", "invalid") and
            (process != "success" or history == "success") and
            (process != "invalid" or history == "invalid"),
            "unsupported expected ordinary outcome")
    return process, history


def transaction(id, sender, receiver, function, args=(), *, value=0, guardian=None,
                relayer=None, before=(), after=(), creates=None, ticker=None,
                expected_status="success", expected_history_status=None, gas_limit=None,
                signature_mode="valid"):
    # Every transaction retains native account balance/nonce and all raw
    # protocol output, even when the operation's specific readback is a token.
    accounts = tuple(account(w) for w in WALLETS)
    outcome = expected_outcome(dict(expected_status=expected_status, expected_history_status=expected_history_status))
    require(outcome[0] == "success" or not creates, "failed operation cannot create a binding")
    require(signature_mode in ("valid", "invalid-guardian") and
            (signature_mode == "valid" or (guardian and outcome[0] != "success")),
            "unsupported ordinary signature selection")
    return dict(id=id, kind="transaction", sender=sender, receiver=receiver,
                function=function, args=list(args), value=value, guardian=guardian,
                relayer=relayer, before=list(accounts + tuple(before)),
                after=list(accounts + tuple(after)), creates=creates, ticker=ticker,
                expected_status=outcome[0], expected_history_status=outcome[1], gas_limit=gas_limit,
                signature_mode=signature_mode,
                required=["request", "process_status", "history", "canonical_legs",
                          "result_legs", "receipt_commitments", "ordered_results", "ordered_logs", "before", "after"])


def ordinary_deploy(id, code, token, second=None):
    """Stock v2.1.9 WASM deployment; its address is derived from the native
    sender nonce and checked by a finalized account read after execution."""
    contract = id.split(".deploy.")[0] + "." + id.split(".deploy.")[1]
    args = (token,) if second is None else (token, "$address:" + second)
    return transaction(id, "issuer", "deploy", "deploy", args,
                       creates="contract", ticker=code, gas_limit=None,
                       after=(read("account", contract, deployed=True),))


def ordinary_async(id, token, function, first, second, first_balance, second_balance):
    return transaction(id, "issuer", first, "ESDTTransfer", (token, 20, function),
                       before=(balance("issuer", token, 0, 1000),),
                       after=(balance("issuer", token, 0, 980),
                              balance(first, token, 0, first_balance),
                              balance(second, token, 0, second_balance)))


def submission_refusal(*args, **kwargs):
    """A native API refusal has no canonical transaction, gas or receipt.

    It is retained as a distinct ordinary outcome and compared between arms;
    a returned hash is a failure of this case, never a fabricated invalid leg.
    """
    kwargs["expected_status"] = "invalid"
    step = transaction(*args, **kwargs)
    step["kind"] = "submission-refusal"
    step["required"] = ["request", "submission_error", "before", "after",
                        "ordered_results", "ordered_logs", "receipt_commitments"]
    return step


def issue(id, ticker, name, method, args, *, supply=None, pre=()):
    token = "$token:" + id
    if method == "issue":
        types = ["FungibleESDT"]
    elif method == "issueNonFungible":
        types = ["NonFungibleESDT", "NonFungibleESDTv2"]
    elif method == "issueSemiFungible":
        types = ["SemiFungibleESDT"]
    elif method == "registerMetaESDT":
        types = ["MetaESDT"]
    else:
        types = [{"NFT": "NonFungibleESDT", "SFT": "SemiFungibleESDT", "META": "MetaESDT"}[args[0]]]
        if method.endswith("Dynamic") or method == "registerDynamic":
            types = ["Dynamic"+v for v in types]
    after = [meta(token, name=name, types=types), *pre]
    if supply is not None:
        after.append(balance("issuer", token, 0, supply))
    return transaction(id, "issuer", "esdt-system", method, (name, ticker, *args),
                       value="$issue_cost", creates="token", ticker=ticker,
                       before=pre, after=after)


def ft_sequence(id, ticker):
    t = "$token:" + id
    return [
        transaction(id+".roles", "issuer", "esdt-system", "setSpecialRole",
                    (t, "$address:issuer", MINT, BURN),
                    after=(roles("issuer", t, MINT, BURN), metal_roles(t, "issuer", MINT, BURN))),
        transaction(id+".mint", "issuer", "issuer", "ESDTLocalMint", (t, 10),
                    before=(balance("issuer", t, 0, 1000),), after=(balance("issuer", t, 0, 1010),)),
        transaction(id+".burn", "issuer", "issuer", "ESDTLocalBurn", (t, 10),
                    before=(balance("issuer", t, 0, 1010),), after=(balance("issuer", t, 0, 1000),)),
        transaction(id+".pause", "issuer", "esdt-system", "pause", (t,),
                    after=(meta(t, paused=True),)),
        transaction(id+".unpause", "issuer", "esdt-system", "unPause", (t,),
                    after=(meta(t, paused=False),)),
        transaction(id+".roles_other", "issuer", "esdt-system", "setSpecialRole", (t, "$address:remote1", MINT),
                    after=(roles("remote1", t, MINT), metal_roles(t, "remote1", MINT))),
        transaction(id+".roles_remove", "issuer", "esdt-system", "unSetSpecialRole", (t, "$address:remote1", MINT),
                    after=(roles("remote1", t, absent=(MINT,)), metal_roles(t, "remote1", absent=(MINT,)))),
    ]


def transfer(id, token, dest, quantity, source_before, dest_before, *, relayer=None, guardian=None, sender="issuer"):
    return transaction(id, sender, dest, "ESDTTransfer", (token, quantity), relayer=relayer, guardian=guardian,
                       before=(balance(sender, token, 0, source_before), balance(dest, token, 0, dest_before)),
                       after=(balance(sender, token, 0, source_before-quantity), balance(dest, token, 0, dest_before+quantity)))


def family_sequence(id, ticker, name, method, args, nft, all_roles):
    t, n = "$token:"+id, "$nonce:"+id+".create"
    required = (CREATE, NFTBURN) if nft else (CREATE, NFTBURN, ADD)
    q = 1 if nft else 5
    out = [issue(id, ticker, name, method, args)]
    if not all_roles:
        out.append(transaction(id+".roles", "issuer", "esdt-system", "setSpecialRole", (t, "$address:issuer", *required),
                               after=(roles("issuer", t, *required), metal_roles(t, "issuer", *required))))
    # Native metadata bytes are explicit (zero royalty, 32-byte hash, URI and attributes).
    metadata = dict(name="OrdinaryNonce", creator="$wallet:issuer",
                    royalties="0", hash=base64.b64encode(hashlib.sha256(b"ordinary metadata").digest()).decode(),
                    attributes=base64.b64encode(b"ordinary attributes").decode(),
                    uris=[base64.b64encode(b"ordinary-uri").decode()])
    out.append(transaction(id+".create", "issuer", "issuer", "ESDTNFTCreate",
                           (t, q, "OrdinaryNonce", 0, "$metadata_hash", "ordinary attributes", "ordinary-uri"),
                           creates="nonce", after=(balance("issuer", t, n, q, **metadata),
                                                   roles("issuer", t, *required), metal_roles(t, "issuer", *required))))
    if not nft:
        out.append(transaction(id+".add", "issuer", "issuer", "ESDTNFTAddQuantity", (t, n, 1),
                               before=(balance("issuer", t, n, q, **metadata),),
                               after=(balance("issuer", t, n, q+1, **metadata),)))
        q += 1
    # A nonce is moved through every execution shard; do not infer metadata
    # propagation from the metachain registration or from an empty remote slot.
    source = "issuer"
    for dest in ("remote1", "remote2", "same"):
        out.append(transaction(id+".to_"+dest, source, source, "ESDTNFTTransfer",
                               (t, n, q, "$address:"+dest),
                               before=(balance(source, t, n, q, **metadata),),
                               after=(balance(source, t, n, 0), balance(dest, t, n, q, **metadata),
                                      meta(t, name=name), roles(dest, t))))
        source = dest
    # The native burn role is not a singular create role. Verify native
    # distribution and removal across the two remote shards independently.
    for dest in ("remote1", "remote2", "same"):
        out.extend([
            transaction(id+".role_"+dest, "issuer", "esdt-system", "setSpecialRole", (t, "$address:"+dest, NFTBURN),
                        after=(roles(dest, t, NFTBURN), metal_roles(t, dest, NFTBURN))),
            transaction(id+".unrole_"+dest, "issuer", "esdt-system", "unSetSpecialRole", (t, "$address:"+dest, NFTBURN),
                        after=(roles(dest, t, absent=(NFTBURN,)), metal_roles(t, dest, absent=(NFTBURN,)))),
        ])
    return out


def plan():
    a, c = "$token:A", "$token:C"
    steps = [
        issue("A", "ORDINA", "OrdinaryAlpha", "issue", (1000, 0, *PROPS), supply=1000),
        issue("C", "ORDINC", "OrdinaryCharlie", "issue", (1000, 0, *PROPS), supply=1000,
              pre=(balance("issuer", a, 0, 1000),)),
        *ft_sequence("A", "ORDINA"), *ft_sequence("C", "ORDINC"),
        transfer("A.pre.same", a, "same", 7, 1000, 0),
        transfer("A.pre.cross", a, "remote1", 7, 993, 0),
        transfer("A.pre.relay", a, "remote2", 7, 986, 0, relayer="same"),
        transfer("C.pre.same", c, "same", 7, 1000, 0),
        transfer("C.pre.cross", c, "remote1", 7, 993, 0),
        transfer("C.pre.relay", c, "remote2", 7, 986, 0, relayer="same"),
    ]
    # Same ordinary unmarked subject; the active native guardian signs
    # immediate replacement and guarded operations. Wait for native pending
    # activation epoch, never an assumed wall-clock duration.
    def guardian_data(**expected):
        return read("guardian", "same", **expected)
    steps.extend([
        transaction("guardian.set", "same", "same", "SetGuardian", ("$address:issuer", "ordinary-guardian"),
                    after=(guardian_data(guarded=False, pending="issuer"),)),
        dict(id="guardian.activate", kind="wait", reads=[guardian_data(guarded=False, active="issuer", activated=True)]),
        transaction("guardian.guard", "same", "same", "GuardAccount",
                    after=(guardian_data(guarded=True, active="issuer"),)),
        transaction("guardian.replace", "same", "same", "SetGuardian", ("$address:remote1", "ordinary-replacement"),
                    guardian="issuer", after=(guardian_data(guarded=True, active="remote1"),)),
        transfer("guardian.transfer", a, "issuer", 1, 7, 979, sender="same", guardian="remote1"),
        transaction("guardian.unguard", "same", "same", "UnGuardAccount",
                    guardian="remote1", after=(guardian_data(guarded=False),)),
        transaction("guardian.delayed_replace", "same", "same", "SetGuardian", ("$address:issuer", "ordinary-delayed"),
                    after=(guardian_data(guarded=False, pending="issuer"),)),
        dict(id="guardian.delayed_activate", kind="wait", reads=[guardian_data(guarded=False, active="issuer", activated=True)]),
        transaction("guardian.reguard", "same", "same", "GuardAccount", after=(guardian_data(guarded=True, active="issuer"),)),
        transaction("guardian.final_unguard", "same", "same", "UnGuardAccount", guardian="issuer",
                    after=(guardian_data(guarded=False),)),
    ])
    for family in (
        ("NFT", "ORDNFT", "OrdinaryNFT", "issueNonFungible", PROPS, True, False),
        ("SFT", "ORDSFT", "OrdinarySFT", "issueSemiFungible", PROPS, False, False),
        ("META", "ORDMETA", "OrdinaryMeta", "registerMetaESDT", (4, *PROPS), False, False),
        ("DNFT", "ORDDNFT", "OrdinaryDynamicNFT", "registerDynamic", ("NFT", *PROPS), True, False),
        ("DSFT", "ORDDSFT", "OrdinaryDynamicSFT", "registerDynamic", ("SFT", *PROPS), False, False),
        ("DMETA", "ORDDMETA", "OrdinaryDynamicMeta", "registerDynamic", ("META", 4, *PROPS), False, False),
        ("ALLSFT", "ORDALL", "OrdinaryAllSFT", "registerAndSetAllRoles", ("SFT", 0), False, True),
        ("ALLDNFT", "ORDALLN", "OrdinaryAllDNFT", "registerAndSetAllRolesDynamic", ("NFT",), True, True),
        ("ALLDSFT", "ORDALLS", "OrdinaryAllDSFT", "registerAndSetAllRolesDynamic", ("SFT",), False, True),
        ("ALLDMETA", "ORDALLM", "OrdinaryAllDMeta", "registerAndSetAllRolesDynamic", ("META", 4), False, True),
    ):
        steps.extend(family_sequence(*family))
    state = [account(w) for w in WALLETS]
    state += [balance(w, a, 0, v) for w, v in zip(WALLETS, (980, 6, 7, 7))]
    state += [balance(w, c, 0, v) for w, v in zip(WALLETS, (979, 7, 7, 7))]
    state += [guardian_data(guarded=False, active="issuer")]
    # Retain the actual final nonce metadata and the final local/meta role
    # view for all issued families, not only the two fungible tokens.
    for step in steps:
        if step["kind"] != "transaction":
            continue
        if step["id"].endswith(".to_same"):
            state.extend(x for x in step["after"] if x["kind"] in ("properties", "metadata")
                         and (x["wallet"] == "same" or x["kind"] == "properties"))
            token, nonce = step["args"][0:2]
            state.extend(balance(w, token, nonce, 0) for w in WALLETS if w != "same")
        if step["id"].endswith(".create") or ".unrole_" in step["id"]:
            state.extend(x for x in step["after"] if x["kind"] in ("roles", "meta_roles"))
    steps.extend([
        dict(id="before_restart", kind="checkpoint", reads=state),
        dict(id="cold_restart", kind="restart", role_slots=list(ROLE_SLOTS), procedure="OP-05",
             required=["persisted_store_validated", "reload_from_storage", "shard_agreement", "reconciliation"]),
        dict(id="after_restart", kind="checkpoint", reads=state, reread="all prior transaction hashes"),
        transfer("A.post.same", a, "same", 7, 980, 6),
        transfer("A.post.cross", a, "remote1", 7, 973, 7),
        transfer("A.post.relay", a, "remote2", 7, 966, 7, relayer="same"),
        transfer("C.post.same", c, "same", 7, 979, 7),
        transfer("C.post.cross", c, "remote1", 7, 972, 7),
        transfer("C.post.relay", c, "remote2", 7, 965, 7, relayer="same"),
    ])
    for id, token in (("A", a), ("C", c)):
        steps.extend([
            transaction(id+".freeze", "issuer", "esdt-system", "freeze", (token, "$address:remote2"),
                        before=(balance("remote2", token, 0, 14),),
                        after=(balance("remote2", token, 0, 14, frozen=True),)),
            transaction(id+".unfreeze", "issuer", "esdt-system", "unFreeze", (token, "$address:remote2"),
                        after=(balance("remote2", token, 0, 14, frozen=False),)),
        ])
    steps.append(transaction("ordinary.multi", "issuer", "issuer", "MultiESDTNFTTransfer",
                             ("$address:same", 2, a, 0, 1, c, 0, 1),
                             before=(balance("issuer", a, 0, 959), balance("same", a, 0, 13),
                                     balance("issuer", c, 0, 958), balance("same", c, 0, 14)),
                             after=(balance("issuer", a, 0, 958), balance("same", a, 0, 14),
                                    balance("issuer", c, 0, 957), balance("same", c, 0, 15))))
    require(len({s["id"] for s in steps}) == len(steps), "duplicate operation identity")
    return {"schema": "sp218-ordinary-observation-input-v1", "chain_id": "local-testnet",
            "reference_commit": REFERENCE, "shards": list(SHARDS), "wallets": list(WALLETS),
            "wallet_constraints": {"issuer_same": ["issuer", "same"], "other_shards": ["remote1", "remote2"],
                                   "distinct": True, "funded": "sealed genesis"},
            "steps": steps}


# Procedure cap is the existing sealed OP05 budget (test_package.py:309).
# These are admission budgets, not measured duration claims.
SEGMENT_SECONDS = 338
# Owner entry 283 is scoped to SP2-18 synthetic packages only.
GUARDIAN_DELAY = 1
# Selected native config: configure.py:22-23, upstream-reference.py native_config.
EPOCH_SCHEDULE = ((0, 4000, 15), (1, 4000, 15), (2, 600, 100))
EPOCH_SECONDS = max((duration * rounds + 999) // 1000
                    for _, duration, rounds in EPOCH_SCHEDULE)
GUARDIAN_DELAY_FIELD = re.compile(r"(?m)^([ \t]*SetGuardianEpochsDelay[ \t]*=[ \t]*)([0-9]+)([ \t]*(?:#.*)?)$")


def guardian_config_delay(config, expected=GUARDIAN_DELAY):
    # The pinned Go loader accepts multiline inline tables. Parse the exact
    # selected epoch schedule without interpreting unrelated TOML fields.
    section = re.search(r"(?m)^    ChainParametersByEpoch = \[\n(.*?)^    \]", config, re.S)
    require(section is not None, "native guardian epoch schedule missing")
    rows = [tomllib.loads("v = " + line.strip().rstrip(","))["v"]
            for line in section.group(1).splitlines() if line.strip()]
    require(tuple((r["EnableEpoch"], r["RoundDuration"], r["RoundsPerEpoch"]) for r in rows)
            == EPOCH_SCHEDULE, "native guardian epoch schedule differs")
    matches = list(GUARDIAN_DELAY_FIELD.finditer(config))
    require(len(matches) == 1 and int(matches[0][2]) == expected,
            "sealed guardian delay differs")
    return expected


def configure_guardian_delay(config_dir):
    # Both pinned sources have delay 2. Refuse unexpected input rather than
    # silently replacing a different native configuration.
    writes = []
    for role in ("observer", "validator"):
        path = config_dir / ("config_" + role + ".toml")
        original = path.read_text()
        guardian_config_delay(original, expected=2)
        changed = GUARDIAN_DELAY_FIELD.sub(lambda m: m[1] + str(GUARDIAN_DELAY) + m[3], original)
        guardian_config_delay(changed)
        writes.append((path, changed))
    for path, changed in writes:
        path.write_text(changed)

def require_genesis_donors(genesis, shard_of):
    """Validate the unmodified native generation before SP2-18 preparation."""
    funded = {shard_of(row["address"]) for row in genesis if amount(row["balance"]) > 0}
    missing = sorted({0, 1, 2} - funded)
    require(not missing, "SP2-18 preparation refused: no positive-balance genesis donor in shard(s) " +
            ",".join(map(str, missing)))


def selected_genesis_donors(genesis, wallets, reserve, funding_fee, shard_of):
    """Independently bind the exact funders and cumulative per-shard ceiling."""
    require(isinstance(genesis,list) and len(genesis)>=3 and
            isinstance(wallets,(tuple,list)) and len(set(wallets))==len(wallets) and
            type(reserve) is int and reserve>0 and type(funding_fee) is int and funding_fee>0,
            "selected donor geometry differs")
    selected={0:genesis[0],1:genesis[1],2:genesis[-1]}
    require(len({x["address"] for x in selected.values()})==3,
            "selected donor identities overlap")
    shard_for={"issuer":0,"same":0,"remote1":1,"remote2":2}
    require(set(wallets)<=set(shard_for),"selected wallet roster differs")
    for shard,donor in selected.items():
        require(shard_of(donor["address"])==shard and
                amount(donor["balance"]) >=
                (reserve+funding_fee)*sum(shard_for[w]==shard for w in wallets),
                "selected donor shard or funding ceiling differs")
    return {w:selected[shard_for[w]]["address"] for w in wallets}


def configure_sp218(config_dir, shard_of):
    require_genesis_donors(json.loads((config_dir / "genesis.json").read_text()), shard_of)
    configure_guardian_delay(config_dir)


ROLE_PARTS = {1: ROLE_SLOTS[:4], 2: ROLE_SLOTS[4:], 3: ROLE_SLOTS[:2]}


def segment_planning_seconds(steps, wallets, part=None, guardian_delay=GUARDIAN_DELAY):
    # Reserved time: 20s per native tx including funding, actual
    # guardian waits use native epochs and may fail under the cap.
    # OP05: each role 46s, four reconciliations 24s, close reserve 16s.
    count = sum(s["kind"] in ("transaction", "submission-refusal") for s in steps)
    waits = sum(s["kind"] == "wait" for s in steps)
    reassignment = sum(s["kind"] == "reassignment" for s in steps)
    return (20*(count+len(wallets)) + (EPOCH_SECONDS*guardian_delay+40)*waits +
            2*EPOCH_SECONDS*reassignment + (46*len(ROLE_PARTS[part])+40 if part else 0))


def plan_segment(name, steps, wallets, part=None, wait=False, guardian_delay=GUARDIAN_DELAY):
    steps = json.loads(json.dumps(steps))
    for step in steps:
        for key in ("before", "after", "reads"):
            if key in step:
                step[key] = [r for r in step[key] if r["kind"] != "account" or r["wallet"] in wallets or r["wallet"] in CONTRACTS]
    waits = sum(s["kind"] == "wait" for s in steps)
    require(bool(waits) == wait, "segment guardian wait roster differs")
    estimate = segment_planning_seconds(steps, wallets, part, guardian_delay)
    require(estimate <= SEGMENT_SECONDS, "segment budget exceeded")
    return dict(name=name, wallets=list(wallets), steps=steps,
                seconds=SEGMENT_SECONDS, planning_seconds=estimate, op05_part=part)


def segments():
    """Each package begins at genesis; no token, nonce or checkpoint crosses it."""
    original = {x["id"]: x for x in plan()["steps"]}
    output = {}
    def add(name, steps, wallets, part=None, wait=False):
        output[name] = plan_segment(name, steps, wallets, part, wait)
    def pick(*ids): return [original[x] for x in ids]
    add("role-mode-config", [*(dict(id=role,kind="role-mode",role=role) for role in ROLE_SLOTS),
                             dict(id="selected-config",kind="role-mode",role="selected-config")], WALLETS)
    for suffix, operations, wallets in (
        ("supply", ("roles","mint","burn"), ("issuer",)),
        ("pause", ("pause","unpause"), ("issuer",)),
        ("roles", ("roles_other","roles_remove"), ("issuer","remote1")),
    ):
        add("ac-"+suffix, pick("A","C", *[t+"."+op for t in ("A","C") for op in operations]), wallets)
    for route, function, expected in (
        ("async", "transferToSecondContractHalf", (10, 10)),
        ("refund", "transferToSecondContractRejected", (20, 0)),
    ):
        steps=pick("A","C")
        for label in ("A","C"):
            token="$token:"+label
            steps.extend((ordinary_deploy(label+".deploy.second", "second", token),
                          ordinary_deploy(label+".deploy.first", "first", token, label+".second"),
                          ordinary_async(label+"."+route, token, function,
                                         label+".first", label+".second", *expected)))
        add("ac-contract-"+route, steps, ("issuer",))
    for family in ("NFT","SFT","META","DNFT","DSFT","DMETA","ALLSFT","ALLDNFT","ALLDSFT","ALLDMETA"):
        ids = [family, *[family+"."+x for x in ("roles","create","add","to_remote1","to_remote2","to_same") if family+"."+x in original]]
        add(family.lower()+"-metadata", pick(*ids), WALLETS)
        add(family.lower()+"-roles", pick(family, *[family+"."+op+"_"+w for w in ("remote1","remote2","same") for op in ("role","unrole")]), WALLETS)
    a,c = "$token:A","$token:C"
    # A fresh A/C pair stays in one segment for ordinary control.
    control = pick("A","C")
    for label,t in (("A",a),("C",c)):
        control.extend([transfer(label+".control.transfer",t,"remote2",14,1000,0),
                        *pick(label+".freeze",label+".unfreeze")])
    control.append(transaction("ordinary.multi","issuer","issuer","MultiESDTNFTTransfer",
                               ("$address:same",2,a,0,1,c,0,1),
                               before=(balance("issuer",a,0,986),balance("same",a,0,0),balance("issuer",c,0,986),balance("same",c,0,0)),
                               after=(balance("issuer",a,0,985),balance("same",a,0,1),balance("issuer",c,0,985),balance("same",c,0,1))))
    add("ac-control",control,("issuer","same","remote2"))
    # One standalone ordinary FT case, with no guardian, relayer, role
    # mutation or DRWA operation. The fresh issue supplies both wallet-to-
    # wallet transfers; the second crosses from shard 0 to shard 1.
    add(PLAIN_ESDT_TRANSFER,
        [original["A"],
         transfer("plain.esdt.same",a,"same",7,1000,0),
         transfer("plain.esdt.cross",a,"remote1",7,993,0)],
        ("issuer","same","remote1"))
    # Separate guardian packages retain their original native operations.
    # A guarded ordinary transfer and an active replacement each get a
    # native activation wait in their own segment.
    guard = pick("guardian.set","guardian.activate","guardian.guard","guardian.replace","guardian.unguard")
    add("guardian-active",guard,("issuer","same","remote1"),wait=True)
    guard = pick("A","A.pre.same","guardian.set","guardian.activate","guardian.guard")
    guard += [transfer("guardian.transfer",a,"issuer",1,7,993,sender="same",guardian="issuer"),
              transaction("guardian.unguard","same","same","UnGuardAccount",guardian="issuer",
                          after=(read("guardian","same",guarded=False),))]
    add("guardian-transfer",guard,("issuer","same"),wait=True)
    # Native guardedAccount.go:230 forbids replacing an already pending
    # guardian before the first activation. Observe the later pending
    # replacement after unguarding, without claiming its second activation.
    delayed = pick("guardian.set","guardian.activate","guardian.guard")
    delayed += [transaction("guardian.unguard","same","same","UnGuardAccount",guardian="issuer",
                            after=(read("guardian","same",guarded=False,active="issuer"),)),
                transaction("guardian.delayed_replace","same","same","SetGuardian",
                            ("$address:remote1","ordinary-delayed"),
                            after=(read("guardian","same",guarded=False,active="issuer",pending="remote1"),))]
    add("guardian-delayed",delayed,("issuer","same","remote1"),wait=True)
    # Preserve guard/unguard qualification above. In a separate fresh
    # segment, both delayed settings and their activations fit (entry 283):
    # 3 funding + 2 settings at 20s, 2 one-epoch waits at 100s = 300s.
    # The first guardian remains active until the replacement activates.
    add("guardian-delayed-activation",[delayed[0],delayed[1],delayed[-1],
        dict(id="guardian.delayed_activate",kind="wait",
             reads=[read("guardian","same",guarded=False,active="remote1",activated=True)])],
        ("issuer","same","remote1"),wait=True)
    guarded = lambda **want: read("guardian", "same", **want)
    add("guardian-constraints-before", [
        transaction("guard_without_active","same","same","GuardAccount",
                    expected_status="fail",after=(guarded(guarded=False),)),
        transaction("constraint.setup","same","same","SetGuardian",
                    ("$address:issuer","ordinary-constraint"),
                    after=(guarded(guarded=False,pending="issuer"),)),
        transaction("guard_before_activation","same","same","GuardAccount",
                    expected_status="fail",after=(guarded(guarded=False,pending="issuer"),)),
        dict(id="constraint.activate",kind="wait",reads=[guarded(guarded=False,active="issuer",activated=True)]),
        submission_refusal("insufficient_guard_gas","same","same","GuardAccount",
                           gas_limit=1,before=(guarded(guarded=False,active="issuer"),),
                           after=(guarded(guarded=False,active="issuer"),)),
    ], ("issuer","same"),wait=True)
    a = "$token:A"
    snapshot = [account(w) for w in ("issuer","same","remote1")]
    snapshot += [balance("issuer",a,0,993),balance("same",a,0,7),
                 guarded(guarded=True,active="issuer")]
    add("guardian-constraints-active", [
        original["A"], transfer("A.pre.same",a,"same",7,1000,0),
        transaction("constraint.setup","same","same","SetGuardian",
                    ("$address:issuer","ordinary-constraint"),
                    after=(guarded(guarded=False,pending="issuer"),)),
        dict(id="constraint.activate",kind="wait",reads=[guarded(guarded=False,active="issuer",activated=True)]),
        transaction("constraint.guard","same","same","GuardAccount",
                    after=(guarded(guarded=True,active="issuer"),)),
        dict(id="before_constraints",kind="checkpoint",reads=snapshot),
        submission_refusal("invalid_guardian_signature","same","same","UnGuardAccount",
                           guardian="issuer",signature_mode="invalid-guardian",
                           before=(guarded(guarded=True,active="issuer"),),
                           after=(guarded(guarded=True,active="issuer"),)),
        submission_refusal("native_relay_constraint","same","remote1","ESDTTransfer",(a,1),
                           guardian="issuer",relayer="issuer",
                           before=(guarded(guarded=True,active="issuer"),),
                           after=(guarded(guarded=True,active="issuer"),)),
        dict(id="rollback",kind="checkpoint",reads=snapshot),
    ], ("issuer","same","remote1"),wait=True)
    # Both OP05 parts are selected across restart segments. All checkpoints
    # and histories are strictly within their own package.
    for typ,dest,relayer,part in (("same","same",None,1),("cross","remote1",None,2),("relay","remote2","same",3)):
        wallets = tuple(w for w in WALLETS if w in {"issuer",dest,relayer})
        snapshot = [account(w) for w in wallets]+[balance("issuer",a,0,993),balance(dest,a,0,7)]
        add("restart-"+typ,[original["A"],transfer("A.pre."+typ,a,dest,7,1000,0,relayer=relayer),
                   dict(id="before_restart",kind="checkpoint",reads=snapshot),
                   dict(id="cold_restart",kind="restart",role_slots=list(ROLE_PARTS[part]),procedure="OP-05"),
                   dict(id="after_restart",kind="checkpoint",reads=snapshot),
                   transfer("A.post."+typ,a,dest,7,993,7,relayer=relayer)],wallets,part)
        add("reassignment-"+typ,[original["A"],
            transfer("A.pre."+typ,a,dest,7,1000,0,relayer=relayer),
            dict(id="before_reassignment",kind="checkpoint",reads=snapshot),
            dict(id="reassignment",kind="reassignment",roles=list(ALL_ROLES),
                 max_epochs=2),
            dict(id="after_reassignment",kind="checkpoint",reads=snapshot),
            transfer("A.post."+typ,a,dest,7,993,7,relayer=relayer)],wallets)
    return output


def package_u_cases():
    """Fresh enabled/disabled pairs for every selected ordinary segment."""
    return [dict(case=f"{mode}.unmarked.{name}", segment=name, feature=mode,
                 account="unmarked", arms="upstream,candidate", fresh_genesis="Y")
            for mode in ("disabled", "enabled") for name in segments()]


def segment(name):
    available = segments()
    if name == FINALIZED_V3_ALLSFT:
        # Explicit qualification selector. Do not add it to the historical
        # measurement roster or change the pre-enforcement ALLSFT plan.
        return {**available["allsft-roles"], "name": name, "finalized_v3": True}
    require(name in available, "unknown ordinary observation segment")
    return available[name]


def resolve(value, bindings):
    if isinstance(value, str) and value.startswith("$"):
        require(value in bindings, f"unresolved native observation: {value}")
        return bindings[value]
    return value


def wire_arg(value, bindings):
    value = resolve(value, bindings)
    if type(value) is int:
        return value.to_bytes(max(1, (number(value).bit_length()+7)//8), "big").hex()
    if isinstance(value, bytes):
        return value.hex()
    require(isinstance(value, str), "wire argument must be a native byte string")
    return value.encode().hex()


def materialize(step, bindings, network):
    """Unsigned request for the existing upstream SDK; nonce and actual
    sender/guardian/relayer signatures must be supplied by the native runner.
    Gas is the selected network maximum, never a simulated receipt or DRWA fee.
    The actual charged gas/fee must be read and compared, not inferred here."""
    require(step["kind"] in ("transaction", "submission-refusal"), "transaction step required")
    expected_outcome(step)
    gas = number(network["erd_max_gas_per_transaction"] if step.get("gas_limit") is None else step["gas_limit"])
    require(0 < gas <= number(network["erd_max_gas_per_transaction"]), "ordinary gas limit outside network bounds")
    if step["function"] == "deploy":
        require(step["ticker"] in ("first", "second") and
                "$wasm:"+step["ticker"] in bindings, "sealed ordinary WASM unavailable")
        code = bindings["$wasm:"+step["ticker"]]
        require(isinstance(code, str) and re.fullmatch(r"[0-9a-f]+", code) and len(code)%2==0,
                "sealed ordinary WASM encoding differs")
        payload = "@".join((code, "0500", "0102", *[wire_arg(x, bindings) for x in step["args"]]))
    else:
        payload = "@".join([step["function"], *[wire_arg(x, bindings) for x in step["args"]]])
    return {"sender": bindings["$wallet:"+step["sender"]],
            "receiver": bindings["$wallet:"+step["receiver"]],
            "data": base64.b64encode(payload.encode()).decode(),
            "value": str(resolve(step["value"], bindings)), "chainID": "local-testnet",
            "gasLimit": gas,
            "gasPrice": number(network["erd_min_gas_price"]),
            "version": max(2, number(network["erd_min_transaction_version"])) if step["guardian"] or step["relayer"] else number(network["erd_min_transaction_version"]),
            "options": 2 if step["guardian"] else 0,
            "guardian": bindings["$wallet:"+step["guardian"]] if step["guardian"] else None,
            "relayer": bindings["$wallet:"+step["relayer"]] if step["relayer"] else None}


def canonical_block(block, status, shard):
    require(block["status"] == "on-chain" and block["shard"] == shard and hash64(block["hash"]),
            "canonical block coordinates missing")
    require(status["erd_shard_id"] == shard and number(status["erd_highest_final_nonce"]) >= number(block["nonce"]),
            "native observer not final")


def local_role_record(value):
    # Pinned vm-common v1.7.3 builtInFunctions/esdtRoles.go:14,59-69,
    # 95,139-161,170-181; core v1.5.1 data/esdt/esdt.pb.go:104-105.
    # Local execution reads ESDTRoles (repeated bytes, field 1), not the
    # metachain ESDT registry. A successful empty value is an empty record.
    require(isinstance(value, str) and re.fullmatch(r"(?:[0-9a-f]{2})*", value),
            "malformed native local role record")
    raw = bytes.fromhex(value)
    pos, roles = 0, []
    while pos < len(raw):
        require(raw[pos] == 10, "malformed native local role record")
        pos += 1
        length = 0
        for shift in range(0, 64, 7):
            require(pos < len(raw), "malformed native local role record")
            b = raw[pos]
            pos += 1
            length |= (b & 127) << shift
            if b < 128:
                require(shift == 0 or b != 0, "malformed native local role record")
                break
        else:
            raise ObservationFailure("malformed native local role record")
        require(0 < length <= len(raw)-pos, "malformed native local role record")
        name = raw[pos:pos+length]
        require(re.fullmatch(rb"[A-Za-z0-9]+", name), "malformed native local role record")
        roles.append(name.decode("ascii"))
        pos += length
    return roles


def projection(read_spec, observed, bindings, *, scheduled_state_lookup=None):
    """Check a native API response, pinned to an independently final block.
    Return exactly the relevant ordinary observable value, not host metrics."""
    response, block, status = observed["response"], observed["block"], observed["status"]
    require(response["code"] == "successful" and response["error"] == "", "native read failed")
    data = response["data"]
    info = data["blockInfo"]
    kind, w = read_spec["kind"], read_spec["wallet"]
    shard = META if kind in ("properties", "meta_roles") else bindings["$shard:"+w]
    canonical_block(block, status, shard)
    coordinate = reward_query_coordinate(block, observed.get("rootProof"), account=kind not in ("properties", "meta_roles"),
                                         error="read not anchored to final state", scheduled_state_lookup=scheduled_state_lookup)
    require(info.get("hash") == coordinate["hash"],
            "read not anchored to final state: block hash")
    # api.BlockInfo omits a zero nonce at genesis; the final block still binds it.
    require(type(info.get("nonce", 0)) is int and info.get("nonce", 0) == coordinate["nonce"],
            "read not anchored to final state: block nonce")
    require(hash64(info.get("rootHash")) and info["rootHash"] == coordinate["rootHash"],
            "read not anchored to final state: state root")
    token = resolve(read_spec["token"], bindings)
    expect = read_spec["expected"]
    if kind == "account":
        val = data["account"]
        require(val["address"] == bindings["$wallet:"+w], "account address differs")
        number(val["nonce"])
        amount(val["balance"])
        if expect.get("deployed"):
            require(w in CONTRACTS and len(native_bytes(val.get("codeHash"))) == 32,
                    "native ordinary contract code absent")
        return val
    if kind in ("balance", "metadata"):
        val = data["tokenData"]
        require(val["tokenIdentifier"] == token and val["balance"] == expect["balance"], "token balance differs")
        if kind == "metadata" and amount(val["balance"]) > 0:
            require(val["nonce"] == resolve(read_spec["nonce"], bindings), "nonce differs")
        for k, v in expect.items():
            if k == "frozen":
                raw = bytes.fromhex(val["properties"])
                require(len(raw) == 2 and bool(raw[0] & 1) is v, "native user frozen bit differs")
            else:
                require(val[k] == resolve(v, bindings), f"ordinary metadata differs: {k}")
        return val
    if kind == "roles":
        val = local_role_record(data.get("value"))
    elif kind in ("properties", "meta_roles"):
        output = data["data"]
        require(output["returnCode"] == "ok" and output["returnMessage"] == "", "metachain query failed")
        decoded = [native_bytes(x) for x in (output["returnData"] or [])]
        if kind == "properties":
            require(len(decoded) == 18 and decoded[2] == bindings["$address:issuer"], "metachain property owner or width differs")
            if "name" in expect:
                require(decoded[0].decode() == expect["name"], "token name differs")
            if "types" in expect:
                require(decoded[1].decode() in expect["types"], "native token family differs")
            if "paused" in expect:
                require(decoded[6] == ("IsPaused-"+str(expect["paused"]).lower()).encode(), "pause state differs")
            return output["returnData"]
        prefix = (bindings["$wallet:"+w]+":").encode()
        matches = [x[len(prefix):].decode().split(",") for x in decoded if x.startswith(prefix)]
        require(len(matches) <= 1, "duplicate meta role row")
        val = matches[0] if matches else []
    elif kind == "guardian":
        val = data["guardianData"]
        require(val["guarded"] is expect["guarded"], "guarded status differs")
        if expect.get("activated"):
            require(not val.get("pendingGuardian"), "guardian still pending at its activation epoch")
        for field in ("active", "pending"):
            if field in expect:
                actual = val.get(field+"Guardian")
                require(isinstance(actual, dict), "guardian record unavailable")
                require(actual["address"] == bindings["$wallet:"+expect[field]], "guardian address differs")
                if field == "pending":
                    require(number(actual["activationEpoch"]) == number(block["epoch"]) + GUARDIAN_DELAY,
                            "guardian not pending in the last epoch before activation")
                if expect.get("activated"):
                    require(number(actual["activationEpoch"]) == number(block["epoch"]), "guardian activation not observed at its exact epoch")
        return val
    else:
        raise ObservationFailure("unknown readback")
    require(isinstance(val, list) and all(isinstance(x,str) for x in val)
            and len(set(val)) == len(val), "native role list differs")
    require(set(expect["present"]) <= set(val) and not set(expect["absent"]) & set(val), "native role distribution differs")
    return sorted(val)


def receipt_commitment(block, execution_block, native_header=None):
    """The pre-V3 header has receiptsHash; V3 has a matching execution
    result in a later canonical header. Do not substitute a log hash."""
    if hash64(block.get("receiptsHash")):
        return block["receiptsHash"]
    if native_header is not None:
        return native_execution_result(block, execution_block, native_header)[0]
    results = [*execution_block.get("executionResults", []), execution_block.get("lastExecutionResult")]
    matching = [r for r in results if r and r["headerHash"] == block["hash"] and r["headerNonce"] == block["nonce"]]
    hashes = {r.get("receiptsHash") for r in matching}
    require(matching and len(hashes) == 1 and all(hash64(x) for x in hashes), "native execution receipt commitment unavailable")
    return next(iter(hashes))


def native_execution_result(block, execution_block, native_header):
    # Independently verify the complete native execution result retained
    # from the exact canonical header's existing by-hash route.
    error = "native execution receipt commitment unavailable"
    def digest(value):
        raw = native_bytes(value)
        require(len(raw) == 32 and base64.b64encode(raw).decode() == value, error)
        return raw.hex()
    def base(result):
        return (result.get("executionResult", {}).get("baseExecutionResult", {})
                if execution_block["shard"] == META else result.get("baseExecutionResult", {}))
    require(all(native_header.get(k) == execution_block[k] for k in ("nonce", "round", "epoch")) and
            (execution_block["shard"] == META or native_header.get("shardID") == execution_block["shard"]) and
            digest(native_header.get("prevHash")) == execution_block["prevBlockHash"], error)
    matches = [r for r in native_header.get("executionResults", [])
               if digest(base(r).get("headerHash")) == block["hash"] and
               base(r).get("headerNonce") == block["nonce"]]
    projection = [r for r in execution_block.get("executionResults", [])
                  if r["headerHash"] == block["hash"] and r["headerNonce"] == block["nonce"]]
    require(len(matches) == len(projection) == 1, error)
    b, p = base(matches[0]), projection[0]
    require(b.get("headerRound") == block["round"] == p["headerRound"] and
            b.get("headerEpoch") == block["epoch"] == p["headerEpoch"] and
            digest(b.get("rootHash")) == p["rootHash"], error)
    receipt = digest(matches[0].get("receiptsHash"))
    require(not p.get("receiptsHash") or p["receiptsHash"] == receipt, error)
    return receipt, p["rootHash"]


def to_meta_notification(proof, source, history):
    """Independent exact evidence of the miniblock-keyed history notification
    versus its earlier shard header (historyRepository.go:414–442,449–452).
    No relative nonce or unfinalized-header substitute is accepted."""
    error = "canonical metachain notarization missing"
    def digest(v):
        try:
            raw = native_bytes(v)
            return raw.hex() if len(raw)==32 and base64.b64encode(raw).decode()==v else None
        except ObservationFailure:
            return None
    def coordinate(v):
        return type(v) is int and 0 <= v <= 2**53-1
    def same_native(b,n):
        return isinstance(n,dict) and all(n.get(k)==b.get(k) for k in ("nonce","round","epoch")) and digest(n.get("prevHash"))==b.get("prevBlockHash")
    sh, mini, tx = source["shard"], history["miniblockHash"], history["hash"]
    require(hash64(mini) and hash64(tx) and history["sourceShard"]==sh and history["destinationShard"]==META and
            history["blockHash"]==source["hash"] and history["blockNonce"]==source["nonce"],error)
    def native_matches(ms):
        return sum(digest(m.get("hash"))==mini and m.get("senderShardID")==sh and m.get("receiverShardID")==META for m in (ms or []))
    def tx_matches(b):
        return sum(t.get("hash")==tx for m in (b.get("miniBlocks") or []) if m.get("hash")==mini and
                   m.get("sourceShard")==sh and m.get("destinationShard")==META for t in (m.get("transactions") or []))
    pairs, highest = proof["headers"], proof["highest"]
    require(isinstance(pairs,list) and 2<=len(pairs)<=17 and coordinate(highest),error)
    carrier = pairs[-1]["block"]
    require(carrier["hash"]==history["NotarizedAtSourceInMetaHash"] and carrier["nonce"]==history["notarizedAtSourceInMetaNonce"] and
            carrier["nonce"]<=highest and len(pairs)==min(17,carrier["nonce"]),error)
    prev, exact = None, []
    for pair in pairs:
        b,n = pair["block"],pair.get("native")
        require(b["shard"]==META and b["status"]=="on-chain" and hash64(b["hash"]) and coordinate(b["nonce"]) and b["nonce"]<=highest and
                coordinate(b["round"]) and coordinate(b["epoch"]) and hash64(b["prevBlockHash"]) and
                (prev is None or (b["nonce"]==prev["nonce"]+1 and b["prevBlockHash"]==prev["hash"])),error)
        prev=b
        refs=[x for x in (b.get("notarizedBlocks") or []) if x["shard"]==sh and x["hash"]==source["hash"] and x["nonce"]==source["nonce"]]
        if refs:
            require(len(refs)==1 and same_native(b,n),error)
            matches=[sd for sd in (n.get("shardInfo") or []) if sd["shardID"]==sh and digest(sd["headerHash"])==source["hash"] and
                     sd["nonce"]==source["nonce"] and sd["round"]==source["round"]]
            require(len(matches)==1 and native_matches(matches[0].get("shardMiniBlockHeaders"))==1,error)
            exact.append(b)
    require(len(exact)==1 and exact[0]["nonce"]<carrier["nonce"],error)
    n=pairs[-1].get("native")
    require(same_native(carrier,n),error)
    if "epochChangeProposed" in n:
        require(type(n["epochChangeProposed"]) is bool and "rootHash" not in n and isinstance(n.get("executionResults"),list),error)
        matches=[r for r in n["executionResults"] if native_matches(r.get("miniBlockHeaders"))>0]
        require(len(matches)==1 and native_matches(matches[0]["miniBlockHeaders"])==1,error)
        base=matches[0]["executionResult"]["baseExecutionResult"]
        destinations=[b for b in (p["block"] for p in pairs[:-1]) if digest(base.get("headerHash"))==b["hash"] and
                      base.get("headerNonce")==b["nonce"] and base.get("headerRound")==b["round"] and base.get("headerEpoch")==b["epoch"] and
                      tx_matches(b)==1]
        require(len(destinations)==1,error)
    else:
        require(digest(n.get("rootHash")) and not any(k in n for k in ("executionResults","lastExecutionResult","shardInfoProposal","timestampMs")) and
                native_matches(n.get("miniBlockHeaders"))==1 and tx_matches(carrier)==1,error)
    return exact[0]


def canonical_leg(leg, tx_hash, shard, *, source=False, parent=None, terminal_status="success"):
    history, block, status = leg["history"], leg["block"], leg["status"]
    canonical_block(block, status, shard)
    require(history["hash"] == tx_hash and history["blockHash"] == block["hash"] and history["blockNonce"] == block["nonce"],
            "history block mismatch")
    matches = [(mb,row) for mb in block["miniBlocks"] if mb["hash"] == history["miniblockHash"]
               and mb["sourceShard"] == history["sourceShard"] and mb["destinationShard"] == history["destinationShard"]
               for row in mb["transactions"] if row["hash"] == tx_hash]
    require(len(matches) == 1, "native canonical membership must be unique")
    mb, row = matches[0]
    require(row["status"] in (("pending", terminal_status) if source else (terminal_status,)), "canonical execution status differs")
    if history["status"] == "not-executable-in-block":
        # Retained receipt-backed intra-shard SCR condition in
        # ordinary-canonical.mjs executionEvidence; match the actual parent
        # and result, never interpret an arbitrary pending row as success.
        require(parent is not None and mb["isFromReceiptsStorage"] is True and
                mb["type"] == "SmartContractResultBlock" and
                history["sourceShard"] == history["destinationShard"] == shard and
                history["originalTransactionHash"] == parent["originalTxHash"] and
                history["previousTransactionHash"] == parent["prevTxHash"] and
                native_bytes(row.get("data","")).decode() == parent.get("data","") and
                row.get("logs") == parent.get("logs"), "unqualified receipt-backed observation")
    else:
        require(history["status"] == terminal_status and row.get("logs") == history.get("logs"),
                "native terminal history or logs differ")
    for k in ("hash", "nonce", "sender", "receiver", "data", "value", "sourceShard", "destinationShard", "miniblockHash", "type", "returnMessage", "originalTransactionHash", "previousTransactionHash"):
        require(row.get(k) == history.get(k), f"native block/history mismatch: {k}")
    if history.get("receipt"):
        receipts = [r for mb in block["miniBlocks"] for r in mb.get("receipts", []) if r["txHash"] == tx_hash]
        require(receipts == [history["receipt"]], "native canonical receipt differs")
    if shard != META:
        meta_block = leg["metachain_block"]
        canonical_block(meta_block, leg["metachain_status"], META)
        require(sum(b["shard"] == shard and b["hash"] == block["hash"] and b["nonce"] == block["nonce"]
                    for b in meta_block["notarizedBlocks"]) == 1, "canonical metachain notarization missing")
        if "to_meta_notification" in leg:
            proof=leg["to_meta_notification"]
            require(source and proof["highest"] <= leg["metachain_status"]["erd_highest_final_nonce"] and
                    to_meta_notification(proof,block,history)==meta_block,
                    "canonical metachain notarization missing")
        elif source and history.get("destinationShard")==META:
            require(history.get("NotarizedAtSourceInMetaHash")==meta_block["hash"] and
                    history.get("notarizedAtSourceInMetaNonce")==meta_block["nonce"],
                    "canonical metachain notarization missing")
    execution = leg.get("execution_block", block)
    canonical_block(execution, leg.get("execution_status", status), shard)
    return receipt_commitment(block, execution, leg.get("execution_native_header"))


def proxy_result_order_matches(native, proxy):
    # The pinned Proxy's applySortOnScrs sorts by Hash
    # (process/transactionProcessor.go:1545–1553). Retain the native
    # array in its observer order; compare the exact projected array,
    # not just a set of hashes or an unordered result summary.
    if native is None or proxy is None:
        return native is None and proxy is None
    if not isinstance(native,list) or not isinstance(proxy,list):
        return False
    if not all(isinstance(row,dict) and hash64(row.get("hash")) for row in native):
        return False
    return len({row["hash"] for row in native})==len(native) and sorted(native,key=lambda row:row["hash"])==proxy


def check_transaction(step, observed, bindings, network):
    request, tx = observed["request"], observed["history"]
    unsigned = materialize(step, bindings, network)
    for key, value in unsigned.items():
        require(request.get(key, 0 if key == "options" else None) == value, f"native submitted request differs: {key}")
    require(request["signature"] and number(request["nonce"]) == tx["nonce"] and
            tx["sender"] == request["sender"] and tx["receiver"] == request["receiver"] and tx["data"] == request["data"] and
            tx["value"] == request["value"] and tx["gasPrice"] == request["gasPrice"] and tx["gasLimit"] == request["gasLimit"],
            "native signed transaction identity differs")
    expected_process, expected_history = expected_outcome(step)
    require(tx["status"] == expected_history and observed["process_status"]["status"] == expected_process and hash64(tx["hash"]),
            "native terminal state missing")
    require(0 < number(tx["gasUsed"]) <= request["gasLimit"] and amount(tx["fee"]) > 0, "actual ordinary gas/fee unavailable")
    require(bool(tx.get("isRelayed", False)) == bool(step["relayer"]), "native relay status differs")
    if step["guardian"]:
        require(request["guardianSignature"], "native guardian signature absent")
    if step["relayer"]:
        require(request["relayerSignature"], "native relayer signature absent")
    shards = list(dict.fromkeys((tx["sourceShard"], tx["destinationShard"])))
    require(tx["sourceShard"] == bindings["$shard:"+step["sender"]] and
            tx["destinationShard"] == bindings["$shard:"+step["receiver"]], "unexpected transaction shard")
    require([x["block"]["shard"] for x in observed["canonical_legs"]] == shards, "ordinary canonical leg roster differs")
    require(any(x["block"]["hash"] == tx["blockHash"] for x in observed["canonical_legs"]),
            "terminal block not independently observed")
    require(all(x["history"]["sourceShard"] == tx["sourceShard"] and x["history"]["destinationShard"] == tx["destinationShard"]
                and x["history"]["nonce"] == tx["nonce"] and x["history"]["data"] == tx["data"]
                and x["history"]["sender"] == tx["sender"] and x["history"]["receiver"] == tx["receiver"]
                for x in observed["canonical_legs"]), "canonical original transaction differs")
    hashes = [canonical_leg(x, tx["hash"], shard, source=len(shards)>1 and i==0,
                            terminal_status="success" if len(shards)>1 and i==0 else expected_history)
              for i, (x, shard) in enumerate(zip(observed["canonical_legs"], shards))]
    terminal = next(x["history"] for x in observed["canonical_legs"] if x["block"]["hash"] == tx["blockHash"])
    require(all(terminal.get(k) == tx.get(k) for k in ("status", "gasUsed", "fee", "returnMessage", "logs")) and
            proxy_result_order_matches(terminal.get("smartContractResults"),tx.get("smartContractResults")),
            "native terminal history differs from canonical observation")
    # Raw ordered native results are required, including explicit empty
    # lists. Missing output is not equal to an observed empty list.
    results = observed["ordered_results"]
    require(isinstance(results, list) and results == (tx.get("smartContractResults") or []), "native SCR list differs")
    require([r["hash"] for r in results] == [r["history"]["hash"] for r in observed["result_legs"]],
            "native result leg list differs")
    for result, leg in zip(results, observed["result_legs"]):
        require(result["originalTxHash"] == tx["hash"], "native SCR origin differs")
        require(leg["history"]["originalTransactionHash"] == result["originalTxHash"] and
                leg["history"]["previousTransactionHash"] == result["prevTxHash"], "canonical result lineage differs")
        h = leg["history"]
        require(all(h.get(k) == result.get(k) for k in ("nonce", "sender", "receiver")) and
                (h.get("returnMessage") or "") == (result.get("returnMessage") or "") and
                native_bytes(h.get("data") or "").decode() == (result.get("data") or ""),
                "native result leg payload differs")
        if result.get("logs") is not None and h["status"] != "not-executable-in-block":
            require(h.get("logs") == result["logs"], "native result leg logs differ")
        hashes.append(canonical_leg(leg, result["hash"], leg["block"]["shard"], parent=result))
    require(observed["ordered_logs"] == [tx.get("logs"), *[r.get("logs") for r in results]], "native output logs differ")
    require(observed["receipt_commitments"] == hashes, "native receipt commitments differ")
    has_failure = any(e["identifier"] in ("signalError", "internalVMErrors")
                      for logs in observed["ordered_logs"] if logs is not None for e in logs["events"])
    if expected_process == "success":
        require(not has_failure, "native failure event")
    elif expected_history == "success":
        require(has_failure, "failure process status lacks canonical failure evidence")
    return {"request": request, "process_status": observed["process_status"], "history": {k: tx.get(k) for k in ("hash", "status", "returnMessage", "gasUsed", "fee",
                                                                "initiallyPaidFee", "receipt", "sender", "receiver", "nonce", "data", "value")},
            "ordered_results": results, "ordered_logs": observed["ordered_logs"], "receipt_commitments": hashes}


def read_request(spec, bindings, block_hash):
    """Pinned ordinary REST request; caller must use the exact sealed
    observer, collect its raw block/status and retain the response."""
    require(hash64(block_hash), "final readback block hash required")
    kind, wallet = spec["kind"], spec["wallet"]
    token = resolve(spec["token"], bindings)
    shard = META if kind in ("properties", "meta_roles") else bindings["$shard:"+wallet]
    base = f"http://127.0.0.1:{10000 + SHARDS.index(shard)}"
    if kind in ("properties", "meta_roles"):
        method = "getTokenProperties" if kind == "properties" else "getSpecialRoles"
        return ("POST", base+"/vm-values/query?blockHash="+block_hash,
                {"scAddress": bindings["$wallet:esdt-system"], "funcName": method,
                 "args": [wire_arg(token, bindings)], "value": "0", "shouldBeSynced": True, "sameScState": True})
    route = "/address/"+bindings["$wallet:"+wallet]
    if kind == "balance":
        route += "/esdt/"+token
    elif kind == "metadata":
        route += "/nft/"+token+"/nonce/"+str(resolve(spec["nonce"], bindings))
    elif kind == "roles":
        # The registry endpoint /esdts/roles is metachain-only
        # (node/node.go:480-486,558-574). Observe the local execution
        # role record through the finalized ordinary account-key route.
        require(isinstance(token, str) and TOKEN.fullmatch(token), "native token identifier required")
        route += "/key/" + ("ELRONDroleesdt" + token).encode("ascii").hex()
    elif kind == "guardian":
        route += "/guardian-data"
    else:
        require(kind == "account", "unknown readback route")
    return ("GET", base+route+"?blockHash="+block_hash, None)


def wallet_bindings(genesis, selected, decoder, shard_of, issue_cost, system_address):
    # Reuse the existing sealed launcher's p9_bech32_decode and p9_shard_of.
    funded = {entry["address"] for entry in genesis if amount(entry["balance"]) > 0}
    require(set(selected) == set(WALLETS) and len(set(selected.values())) == len(WALLETS)
            and set(selected.values()) <= funded, "wallets must be distinct funded sealed genesis EOAs")
    out = {"$issue_cost": amount(issue_cost), "$metadata_hash": hashlib.sha256(b"ordinary metadata").digest(),
           "$wallet:esdt-system": system_address, "$shard:esdt-system": META}
    # core.ESDTSCAddress, pinned core v1.5.1 constants.go:335.
    require(decoder(system_address) == bytes([0]*9+[1]+[0]*19+[2,255,255]), "not the native ESDT system SC")
    for name, address in selected.items():
        out["$wallet:"+name] = address
        out["$address:"+name] = decoder(address)
        out["$shard:"+name] = shard_of(address)
    require(out["$shard:issuer"] == out["$shard:same"] and
            {out["$shard:issuer"], out["$shard:remote1"], out["$shard:remote2"]} == {0,1,2},
            "wallets do not span the sealed execution shards")
    return out


def bind_created(step, observation, bindings):
    if not step["creates"]:
        return
    require(expected_outcome(step)[0] == "success", "failed operation cannot create a binding")
    events = [e for logs in observation["ordered_logs"] if logs for e in logs["events"]
              if e["identifier"] == step["function"]]
    if step["creates"] == "token":
        values = {native_bytes(e["topics"][0]).decode() for e in events if e["topics"]}
        require(len(values) == 1, "native issue must return exactly one token")
        token = values.pop()
        require(TOKEN.fullmatch(token) and token.startswith(step["ticker"]+"-") and token not in bindings.values(),
                "native token identifier differs")
        bindings["$token:"+step["id"]] = token
    elif step["creates"] == "contract":
        label=step["id"].replace(".deploy.",".")
        require(label in CONTRACTS and "$wallet:"+label in bindings and
                "$address:"+label in bindings and "$shard:"+label in bindings and
                observation["history"]["sender"] == bindings["$wallet:issuer"] and
                observation["history"]["receiver"] == bindings["$wallet:deploy"],
                "derived native ordinary deployment identity differs")
    else:
        token = resolve(step["args"][0], bindings)
        nonces = {int.from_bytes(native_bytes(e["topics"][1]), "big") for e in events if len(e["topics"]) >= 2
                  and native_bytes(e["topics"][0]) == token.encode()}
        require(len(nonces) == 1 and min(nonces) > 0, "native create nonce unavailable")
        bindings["$nonce:"+step["id"]] = nonces.pop()


def compare_reads(specs, observations, bindings):
    require(len(specs) == len(observations), "ordinary readback roster differs")
    out = []
    for spec, evidence in zip(specs, observations):
        expected = read_request(spec, bindings, evidence["block"]["hash"])
        require(evidence["request"] == list(expected), "readback request does not match the exact native route")
        out.append(projection(spec, evidence, bindings))
    return out


def check_read_window(before, after, legs):
    """A readback on an affected shard must bracket its native execution."""
    bounds = {}
    for leg in legs:
        blk = leg["block"]
        shard = blk["shard"]
        nonce = number(blk["nonce"])
        executed = number(leg.get("execution_block", blk)["nonce"])
        lo, hi = bounds.get(shard, (nonce, executed))
        bounds[shard] = min(lo, nonce), max(hi, executed)
    for readback in before:
        blk = readback["block"]
        if blk["shard"] in bounds:
            require(number(blk["nonce"]) < bounds[blk["shard"]][0], "prestate read is not before execution")
    for readback in after:
        blk = readback["block"]
        if blk["shard"] in bounds:
            require(number(blk["nonce"]) >= bounds[blk["shard"]][1], "poststate read precedes execution")



def restart_check(record, expected_slots=ROLE_SLOTS):
    require(record["procedure"] == "Runbook OP-05" and record["status"] == "PASS", "cold restart not qualified")
    checks = record["checks"]
    by_id = {x["id"]: x for x in checks}
    require(len(by_id) == len(checks), "duplicate OP-05 record")
    for slot in expected_slots:
        for label in ("persisted_store_validated", "reload_from_storage", "shard_agreement"):
            key = slot+"."+label
            require(key in by_id, "missing restart role observation: "+key)
            item = by_id[key]
            require(item["status"] == "PASS", "restart role failed")
            val = item["observed"]
            if label == "persisted_store_validated":
                require(val["new_pid"] != val["old_pid"] and val["persisted_anchor"], "no fresh process persisted anchor")
            elif label == "reload_from_storage":
                require(val["genesis_only"] is False and val["loaded_final_nonces"] and
                        max(val["loaded_final_nonces"]) >= val["pre_stop_final_nonce"], "no persisted reload")
            else:
                require(number(val["common_final_nonce"]) > number(val["above"]), "restart shard did not progress")
    for shard in SHARDS:
        require(by_id[f"reconciliation.shard_{shard}"]["status"] == "PASS", "post-restart shard not reconciled")
    require({k.split(".")[0] for k in by_id if k.endswith(".reload_from_storage")} == set(expected_slots), "wrong OP05 role part")


def check_run(run, manifest_bytes, bindings, effective_receipt_bytes):
    """Inputs must come from the admitted producer, not a proof supplier.
    The selected effective mode receipt and raw signed bytes are retained by
    the producer; this validates the exact plan and computes comparison data."""
    manifest = json.loads(manifest_bytes)
    require(run["manifest_sha256"] == hashlib.sha256(manifest_bytes).hexdigest() and
            run["node_commit"] == manifest["node"]["commit"] and
            run["binary_sha256"] == manifest["members"]["node/node"]["sha256"] and
            run["native_identity"] == manifest["native_package_identity"]["sha256"],
            "actual candidate/manifest/binary binding differs")
    require(run["effective_receipt_sha256"] == hashlib.sha256(effective_receipt_bytes).hexdigest(),
            "actual effective-configuration receipt not bound")
    effective = json.loads(effective_receipt_bytes)
    require(effective["manifest_sha256"] == run["manifest_sha256"] and
            effective["native_identity"] == run["native_identity"] and
            effective["selected_node_binary_sha256"] == run["binary_sha256"] and
            effective["static_role_count"] == len(ALL_ROLES), "effective configuration identity differs")
    require(set(run["role_modes"]) == set(ALL_ROLES) and
            all(x["mode"] == run["mode"] and x["binary_sha256"] == run["binary_sha256"] and
                hash64(x["effective_config_sha256"]) for x in run["role_modes"].values()),
            "per-role effective mode missing")
    for role, observed in run["role_modes"].items():
        require(observed["effective_config_sha256"] == run["effective_receipt_sha256"] and
                all(v["erd_chain_id"] == "local-testnet" and v["erd_is_syncing"] == 0
                    for v in (observed["status_before"], observed["status_after"])),
                "per-role runtime status/configuration missing: "+role)
    require(hash64(run["matched_prestate_sha256"]), "matched prestate observation missing")
    network = run["network"]
    require(network["erd_chain_id"] == "local-testnet", "not the sealed synthetic chain")
    rows, steps = run["observations"], plan()["steps"]
    require([x["id"] for x in rows] == [s["id"] for s in steps], "ordinary sequence incomplete or reordered")
    binding = dict(bindings)
    compared, checkpoint, history, pending = [], None, {}, {}
    for step, row in zip(steps, rows):
        kind = step["kind"]
        if kind == "transaction":
            validated = verify_step(step, row, binding, network, WALLETS)
            before, result, after = validated["before"], validated["result"], validated["after"]
            remember_pending(step, validated, pending)
            tx_hash = result["history"]["hash"]
            require(tx_hash not in history, "ordinary transaction repeated")
            history[tx_hash] = (step, result)
            compared.append((step["id"], before, result, after))
        elif kind == "wait":
            values = compare_reads(step["reads"], row["reads"], binding)
            check_activation(step, values, pending, binding)
            compared.append((step["id"], values))
        elif kind == "restart":
            restart_check(row["op05"])
        elif kind == "checkpoint":
            snapshot = compare_reads(step["reads"], row["reads"], binding)
            if step["id"] == "before_restart":
                checkpoint = snapshot
            else:
                # Native account balances, nonce, token metadata and
                # guardian records must still be equal before new sends.
                require(snapshot == checkpoint, "ordinary state changed during restart")
                retained = row["retained_transactions"]
                require(set(retained) == set(history), "retained ordinary history incomplete")
                for tx_hash, (original_step, original) in history.items():
                    require(check_transaction(original_step, retained[tx_hash], binding, network) == original,
                            "retained ordinary transaction differs after restart")
            compared.append((step["id"], snapshot))
        else:
            raise ObservationFailure("invalid observation step")
    return compared


def verify_pair(reference, candidate, reference_manifest, candidate_manifest,
                reference_prestate, candidate_prestate, bindings, expected_mode,
                reference_effective_receipt, candidate_effective_receipt):
    """One independently admitted configuration pair. Multiple currently
    admitted modes require one such complete pair each; no missing run may
    be treated as a passed mode. Receipt/block coordinates are separately
    canonical, while ordinary native protocol bytes must compare exactly."""
    require(reference["node_commit"] == REFERENCE, "wrong pinned reference")
    require(candidate["node_commit"] != REFERENCE, "candidate must be the named descendant")
    require(reference["mode"] == "upstream" and candidate["mode"] == expected_mode,
            "unmatched selected configuration")
    require(reference_prestate and reference_prestate == candidate_prestate and
            reference["matched_prestate_sha256"] == candidate["matched_prestate_sha256"] ==
            hashlib.sha256(reference_prestate).hexdigest(), "unmatched native prestate")
    expected = check_run(reference, reference_manifest, bindings, reference_effective_receipt)
    actual = check_run(candidate, candidate_manifest, bindings, candidate_effective_receipt)
    require(expected == actual, "ordinary result/gas/state/protocol output equivalence differs")
    return True


def verify_selected_modes(pairs, expected_modes):
    """Require every mode admitted by the coordinator, never infer a second
    mode from one qualifying run. Each pair is a verify_pair argument map."""
    require(expected_modes and set(pairs) == set(expected_modes), "selected mode roster incomplete")
    return all(verify_pair(**pairs[mode], expected_mode=mode) for mode in expected_modes)


def sealed_member(manifest, package, name):
    data = (package / name).read_bytes()
    member = manifest["members"][name]
    require(len(data) == member["bytes"] and hashlib.sha256(data).hexdigest() == member["sha256"],
            "sealed member differs: "+name)
    return data


def verify_feature_activation_record(manifest, package, funding):
    mode = manifest.get("sp218_feature_mode")
    if mode is None:
        require("featureActivation" not in funding, "unexpected native feature activation record")
        return
    candidate = manifest.get("schema") == "f3-sealed-localnet-manifest-v1"
    require(candidate or manifest.get("schema") == "sp218-upstream-reference-v1",
            "selected native feature arm differs")
    names = ["enableEpochs.toml", "enableRounds.toml"] + (["drwa.toml"] if candidate else [])
    files = {name: sealed_member(manifest, package, "node/config/" + name).decode()
             for name in names}
    selected = feature_config(files, candidate, mode)
    observed = funding.get("featureActivation")
    require(type(observed) is dict and observed.get("config") == selected and
            check_feature_points(mode, selected, observed.get("points")),
            "selected final feature activation observation absent")


def setup_prestate_for_funding(manifest, selected, manifest_hash, funding):
    """Replay the public U receipt independently of the signed JS runner.

    The receipt is an exact run input. Its raw bytes and digest are retained in
    the transcript so both the live prefix and later offline replay can check
    the same issuer nonce/balance and ordinary token-state commitment.
    """
    mode = manifest.get("sp218_feature_mode")
    if mode is None or mode == "disabled":
        require(mode is None or
                (manifest.get("sp218_account_mode") == "unmarked" and
                 manifest.get("schema") in ("f3-sealed-localnet-manifest-v1", "sp218-upstream-reference-v1")),
                "selected disabled ordinary arm differs")
        require("setupReceiptRawBase64" not in funding and
                "setupReceiptSHA256" not in funding,
                "ordinary path cannot claim U setup")
        return {name: {"nonce": 0, "balance": "0"} for name in selected["wallets"]}, None
    require(mode in ("enabled", "disabled") and manifest.get("sp218_account_mode") == "unmarked" and
            manifest.get("schema") in ("f3-sealed-localnet-manifest-v1", "sp218-upstream-reference-v1"),
            "selected U setup mode differs")
    encoded = funding.get("setupReceiptRawBase64")
    digest = funding.get("setupReceiptSHA256")
    require(isinstance(encoded, str) and len(encoded) <= 131072 and hash64(digest),
            "selected U setup receipt bytes absent")
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (ValueError, binascii.Error):
        raise ObservationFailure("selected U setup receipt encoding differs") from None
    require(len(raw) <= 65536 and hashlib.sha256(raw).hexdigest() == digest,
            "selected U setup receipt hash differs")
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate U setup receipt field")
            result[key] = value
        return result
    try:
        receipt = json.loads(raw, object_pairs_hook=unique)
    except (ValueError, UnicodeError):
        raise ObservationFailure("selected U setup receipt JSON differs") from None
    reference = manifest["schema"] == "sp218-upstream-reference-v1"
    native_b = not reference and mode == "enabled"
    schema = ("sp218-reference-ordinary-prestate-receipt-v1" if reference else
              "sp218-native-unmarked-setup-receipt-v1" if native_b else
              "sp218-disabled-ordinary-prestate-receipt-v1")
    require(type(receipt) is dict and receipt.get("schema") == schema and
            receipt.get("manifest_sha256") == manifest_hash and
            receipt.get("segment") == selected["name"] and
            hash64(receipt.get("ordinary_token_state_sha256")) and
            (hash64(receipt.get("b_registration_hash")) if native_b else
             "b_registration_hash" not in receipt) and
            "holder_decision_hash" not in receipt and "native_profile" not in receipt,
            "selected U setup receipt identity differs")
    accounts = receipt.get("ordinary_accounts")
    require(type(accounts) is dict and set(accounts) == set(selected["wallets"]),
            "selected U setup account roster differs")
    for account in accounts.values():
        require(type(account) is dict and type(account.get("nonce")) is int and
                0 <= account["nonce"] <= 2**53-1 and
                type(account.get("balance")) is str and
                re.fullmatch(r"0|[1-9][0-9]*", account["balance"]),
                "selected U setup account differs")
    before, steps = receipt.get("issuer_nonce_before"), receipt.get("setup_steps")
    require(type(before) is int and 0 <= before <= 2**53-4 and
            type(steps) is list and len(steps) == 3 and
            all(type(step) is dict and step.get("id") ==
                (["01B", "01C", "01D"][i] if native_b else f"ordinary-{i+1}") and
                step.get("signer") == "issuer" and step.get("nonce") == before+i and
                hash64(step.get("hash")) for i, step in enumerate(steps)) and
            (not native_b or steps[2]["hash"] == receipt["b_registration_hash"]) and
            accounts["issuer"]["nonce"] == before+3,
            "selected U setup original nonce chain differs")
    return accounts, receipt["ordinary_token_state_sha256"]


def selected_manifest(manifest_path, raw):
    """Resolve a public candidate against its selected manifest file."""
    public = json.loads(raw)
    expected = public.get("public_path_resolver_sha256")
    if expected is None:
        require(Path(public.get("package_root", "")).is_absolute(),
                "legacy ordinary package root is not absolute")
        return public
    require(manifest_path is not None and isinstance(expected, str) and HEX64.fullmatch(expected),
            "selected ordinary manifest path or resolver identity absent")
    manifest_path = Path(manifest_path).resolve(strict=True)
    resolver = manifest_path.parent / "public_manifest_paths.py"
    require(resolver.is_file() and not resolver.is_symlink() and
            hashlib.sha256(resolver.read_bytes()).hexdigest() == expected,
            "selected ordinary public path resolver differs")
    spec = importlib.util.spec_from_file_location("ordinary_selected_public_paths", resolver)
    paths = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(paths)
    result = paths.selected_runtime_manifest(manifest_path, raw)
    require(Path(result["package_root"]) == manifest_path.parent / "package",
            "selected ordinary package root differs")
    return result


def package_bindings(manifest_path, selected, system_address, launcher):
    raw = manifest_path.read_bytes()
    manifest = selected_manifest(manifest_path, raw)
    package = Path(manifest["package_root"])
    genesis = json.loads(sealed_member(manifest, package, "node/config/genesis.json"))
    config = tomllib.loads(sealed_member(manifest, package, "node/config/systemSmartContractsConfig.toml").decode())
    bindings = wallet_bindings(genesis, selected, launcher.p9_bech32_decode, launcher.p9_shard_of,
                               config["ESDTSystemSCConfig"]["BaseIssuingCost"], system_address)
    return raw, bindings


def selected_bindings(raw):
    return {k: bytes.fromhex(v) if k.startswith("$address:") or k == "$metadata_hash" else v
            for k,v in raw.items()}


def paired_prestate_projection(row, manifest_bytes, wallets):
    """Reproject both arms' rooted native account and guardian reads before funding."""
    manifest = json.loads(manifest_bytes)
    token_state = row.get("setup_token_state_sha256")
    require(row.get("kind") == "sp218-prestate" and
            row.get("manifest_sha256") == hashlib.sha256(manifest_bytes).hexdigest() and
            row.get("segment") == manifest.get("sp218_observation_segment") and
            type(row.get("reads")) is list and len(row["reads"]) == 2*len(wallets),
            "paired native prestate roster differs")
    bindings = selected_bindings(row["bindings"])
    result = {}
    for index, wallet in enumerate(wallets):
        values = []
        for offset, kind in enumerate(("account", "guardian")):
            entry = row["reads"][2*index+offset]
            spec = entry["spec"]
            require(spec == {"kind":kind,"wallet":wallet,"token":None,"nonce":None,
                             "expected":{} if kind == "account" else {"guarded":False}} and
                    set(entry) == {"spec","observed","projection"},
                    "paired native prestate read selection differs")
            actual = projection(spec, entry["observed"], bindings)
            require(actual == entry["projection"], "paired native prestate projection differs")
            values.append(actual)
        account, guardian = values
        require(type(account) is dict and type(account.get("address")) is str and
                type(account.get("nonce")) is int and account["nonce"] >= 0 and
                type(account.get("balance")) is str and
                guardian.get("guarded") is False,
                "paired native prestate account or guardian differs")
        result[wallet] = {"address":account["address"],"nonce":account["nonce"],
                          "balance":account["balance"],"guardian":guardian}
    # All selected wallets are new at this boundary. The native ESDT listing
    # must be empty at exactly each account's independently final coordinate.
    # Candidate B's zero-supply registration is a protected system record;
    # any local ordinary balance or role created by it stops the pair.
    token_reads = row.get("token_reads")
    require(type(token_reads) is list and len(token_reads) == len(wallets),
            "paired ordinary token native read roster differs")
    for index, wallet in enumerate(wallets):
        item = token_reads[index]
        account_observed = row["reads"][2*index]["observed"]
        native = item.get("response") if type(item) is dict else None
        roles = item.get("roles") if type(item) is dict else None
        role_status = item.get("role_status") if type(item) is dict else None
        account_info = account_observed.get("response", {}).get("data", {}).get("blockInfo")
        require(type(item) is dict and type(native) is dict and item.get("wallet") == wallet and
                native.get("code") == "successful" and native.get("error") == "" and
                native.get("data", {}).get("esdts") == {} and
                native["data"].get("blockInfo") == account_info,
                "paired ordinary token account state differs")
        require(type(roles) is dict and roles.get("code") == "successful" and
                roles.get("error") == "" and roles.get("data", {}).get("roles") == {},
                "paired ordinary role metachain inventory differs")
        role_info = roles["data"].get("blockInfo")
        require(type(role_info) is dict and type(role_info.get("nonce", 0)) is int and
                role_info.get("nonce", 0) >= 0 and hash64(role_info.get("hash")) and
                hash64(role_info.get("rootHash")),
                "paired ordinary role metachain coordinate differs")
        require(type(role_status) is dict and
                type(role_status.get("erd_highest_final_nonce")) is int and
                role_status["erd_highest_final_nonce"] >= role_info.get("nonce", 0),
                "paired ordinary role metachain finality differs")
    derived = hashlib.sha256(json.dumps({name: {} for name in sorted(wallets)},
                                        sort_keys=True,separators=(",", ":")).encode()).hexdigest()
    require(token_state == derived, "paired ordinary token state commitment differs")
    return {"accounts": result, "setup_token_state_sha256": derived}


def check_guardian_delay(step,row,after,network):
    if step["function"]!="SetGuardian" or step["guardian"] or expected_outcome(step)[0] != "success":
        return
    guardians=[value for spec,value in zip(step["after"],after) if spec["kind"]=="guardian"]
    require(len(guardians)==1 and network["selectedGuardianDelay"]==GUARDIAN_DELAY and
            guardians[0]["pendingGuardian"]["activationEpoch"]==number(row["history"]["epoch"])+network["selectedGuardianDelay"],
            "native pending guardian activation delay differs")


def check_activation(step, values, pending, bindings):
    for spec, value in zip(step["reads"], values):
        if spec["kind"] != "guardian" or not spec["expected"].get("activated"):
            continue
        wallet = spec["wallet"]
        require(wallet in pending, "guardian activation has no preceding pending observation")
        wanted = pending[wallet]
        require(value.get("activeGuardian") == wanted and
                wanted["address"] == bindings["$wallet:"+spec["expected"]["active"]] and
                not value.get("pendingGuardian"), "activated guardian differs from retained pending guardian")
        del pending[wallet]


def remember_pending(step, result, pending):
    if step["function"] == "SetGuardian" and not step["guardian"] and expected_outcome(step)[0] == "success":
        for spec, value in zip(step["after"], result["after"]):
            if spec["kind"] == "guardian":
                pending[spec["wallet"]] = value["pendingGuardian"]


IMMEDIATE_GUARDIAN = "guardian.replace"
GUARDIAN_PROOF_ERROR = "native immediate guardian proof differs or is unavailable"
GUARDIAN_VERIFIER = "sp218-guardian-proof"


def guardian_verifier_path(assembly, manifest):
    relative = "ordinary-runner-source/packages/multiversx-execution-driver/" + GUARDIAN_VERIFIER
    path = assembly / relative
    error = "native immediate guardian proof verifier is not sealed"
    try:
        runtime = (assembly / "ordinary-runtime.sha256").read_bytes()
        require(hashlib.sha256(runtime).hexdigest() == manifest.get("ordinary_runtime_sha256"), error)
        require(path.is_file() and not path.is_symlink() and os.access(path, os.X_OK), error)
        with path.open("rb") as binary:
            record = hashlib.file_digest(binary, "sha256").hexdigest() + "  " + relative
        require(runtime.splitlines().count(record.encode()) == 1, error)
    except OSError:
        raise ObservationFailure(error) from None
    return path


def guardian_proof_config(config):
    sections = {
        "Hasher": "blake2b",
        "Marshalizer": "gogo protobuf",
    }
    for section, codec in sections.items():
        bodies = re.findall(rf"(?m)^\[{section}\][ \t]*\n([^\[]*)", config)
        require(len(bodies) == 1, GUARDIAN_PROOF_ERROR)
        values = re.findall(r'(?m)^\s*Type\s*=\s*"([^"]+)"[ \t]*(?:#.*)?$', bodies[0])
        require(values == [codec], GUARDIAN_PROOF_ERROR)


def guardian_execution_coordinate(row, bindings):
    legs = row["canonical_legs"]
    require(len(legs) == 1, GUARDIAN_PROOF_ERROR)
    leg = legs[0]
    block = leg["block"]
    shard = bindings["$shard:same"]
    history = row["history"]
    require(history["sender"] == history["receiver"] == bindings["$wallet:same"] and
            history["sourceShard"] == history["destinationShard"] == shard and
            history["status"] == row["process_status"]["status"] == "success",
            GUARDIAN_PROOF_ERROR)
    canonical_leg(leg, history["hash"], shard)
    carrier = leg.get("execution_block")
    native = leg.get("execution_native_header")
    # On this path a later finalized V3 carrier identifies the transaction
    # block's own execution root. A public state root or a pre-V3 read
    # without independent scheduled-state evidence cannot supply it.
    require(isinstance(carrier, dict) and carrier["nonce"] > block["nonce"] and
            isinstance(native, dict) and "rootHash" not in native and
            isinstance(native.get("executionResults"), list), GUARDIAN_PROOF_ERROR)
    _, root = native_execution_result(block, carrier, native)
    require(hash64(root) and number(block["epoch"]) <= 2**32-1, GUARDIAN_PROOF_ERROR)
    coordinates = ("hash", "nonce", "round", "epoch")
    return {"shard":shard, "rootHash":root,
            "executed":{key:block[key] for key in coordinates},
            "carrier":{key:carrier[key] for key in coordinates}}


def verify_guardian_replacement(step, row, bindings, guardian_verifier=None):
    if step["id"] != IMMEDIATE_GUARDIAN:
        require("guardianReplacement" not in row, GUARDIAN_PROOF_ERROR)
        return
    coordinate = guardian_execution_coordinate(row, bindings)
    proof = row.get("guardianReplacement")
    require(isinstance(proof, dict) and proof.get("coordinate") == coordinate and
            isinstance(proof.get("proof"), dict) and
            isinstance(proof.get("carrierBytes"), str) and 0 < len(proof["carrierBytes"]) <= 65536,
            GUARDIAN_PROOF_ERROR)
    request = {**coordinate, "account":bindings["$address:same"].hex(),
               "guardian":bindings["$address:remote1"].hex(), "carrierBytes":proof["carrierBytes"],
               "service":step["args"][1], "proof":proof["proof"]}
    if guardian_verifier is None:
        guardian_verifier = Path(__file__).resolve().with_name(GUARDIAN_VERIFIER)
    try:
        completed = subprocess.run([str(guardian_verifier)],
                                   input=json.dumps(request).encode(), stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, timeout=2, check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise ObservationFailure(GUARDIAN_PROOF_ERROR) from None
    require(completed.returncode == 0, GUARDIAN_PROOF_ERROR)


def verify_step(step, row, bindings, network, wallets, guardian_verifier=None):
    before = compare_reads(step["before"], row["before"], bindings)
    result = check_transaction(step, row, bindings, network)
    bind_created(step, row, bindings)
    after = compare_reads(step["after"], row["after"], bindings)
    check_guardian_delay(step,row,after,network)
    verify_guardian_replacement(step,row,bindings,guardian_verifier)
    check_read_window(row["before"], row["after"], [*row["canonical_legs"], *row["result_legs"]])
    sender, payer = wallets.index(step["sender"]), wallets.index(step["relayer"] or step["sender"])
    require(before[sender]["nonce"] == result["request"]["nonce"], "sender nonce differs")
    fee = amount(result["history"]["fee"])
    for i in range(len(wallets)):
        require(after[i]["nonce"] == before[i]["nonce"] + (i == sender), "ordinary nonce delta differs")
        require(amount(after[i]["balance"]) == amount(before[i]["balance"]) -
                (fee if i == payer else 0) - (amount(result["request"]["value"]) if i == sender and expected_outcome(step)[0] == "success" else 0),
                "ordinary EGLD/fee delta differs")
    return {"before":before,"after":after,"result":result,
            "created":{k:v for k,v in bindings.items() if k.startswith(("$token:","$nonce:"))}}


def verify_submission_refusal(step, row, bindings, network, wallets):
    require(step["kind"] == "submission-refusal" and not step["creates"],
            "not an ordinary submission refusal")
    request = row["request"]
    wire = materialize(step, bindings, network)
    require(all(request.get(key, 0 if key == "options" else None) == value
                for key, value in wire.items()) and request.get("signature") and
            type(request.get("nonce")) is int and request["nonce"] >= 0,
            "refused signed request differs")
    if step["guardian"]:
        require(request.get("guardianSignature"), "refused guardian signature absent")
    if step["relayer"]:
        require(request.get("relayerSignature"), "refused relayer signature absent")
    before = compare_reads(step["before"], row["before"], bindings)
    after = compare_reads(step["after"], row["after"], bindings)
    require(before[wallets.index(step["sender"])]["nonce"] == request["nonce"] and
            before == after, "refused ordinary state changed")
    for prior, later in zip(row["before"], row["after"]):
        require(number(prior["block"]["nonce"]) <= number(later["block"]["nonce"]) and
                prior["block"]["shard"] == later["block"]["shard"],
                "refused readback coordinate regressed")
    error = row.get("submission_error")
    require(isinstance(error, dict) and set(error) == {"name", "message", "status"} and
            all(isinstance(error[key], str) and error[key]
                for key in ("name", "message")) and
            type(error["status"]) is int and error["status"] in (400, 422) and
            not row.get("hash") and not row.get("history") and
            row.get("ordered_results") == row.get("ordered_logs") ==
            row.get("receipt_commitments") == [],
            "submission refusal lacks exact native negative outcome")
    return {"request": request, "submission_error": error, "before": before,
            "after": after, "gas": 0, "ordered_results": [],
            "ordered_logs": [], "receipt_commitments": []}


def retained_leg_identity(leg):
    # Finality metrics can advance after restart. The original canonical
    # block, transaction/miniblock, execution header and receipt may not.
    block = leg["block"]
    execution = leg.get("execution_block", block)
    return (leg["history"], block["shard"], block["hash"], block["nonce"],
            execution["hash"], execution["nonce"], receipt_commitment(block, execution, leg.get("execution_native_header")))


def retained_read_identity(reads):
    return [(r["request"], r["block"]["shard"], r["block"]["hash"],
             r["block"]["nonce"], r["block"]["stateRootHash"], r["response"]["data"]["blockInfo"],
             r["rootProof"]["status"]["erd_highest_final_nonce"]) for r in reads]


def revalidate_retained(step, previous, actual, bindings, network, wallets, guardian_verifier=None):
    # The earlier binding snapshot matters for issue/create: replay must
    # independently discover the token/nonce from its actual native result.
    original = verify_step(step, previous, dict(bindings), network, wallets, guardian_verifier)
    replayed = verify_step(step, actual, dict(bindings), network, wallets, guardian_verifier)
    require(original == replayed, "retained native result or readback differs")
    require(all(previous[k] == actual[k] for k in ("history", "ordered_results", "ordered_logs", "receipt_commitments")),
            "retained native history differs")
    for key in ("canonical_legs", "result_legs"):
        require([retained_leg_identity(leg) for leg in previous[key]] ==
                [retained_leg_identity(leg) for leg in actual[key]], "retained canonical leg identity differs")
    for key in ("before", "after"):
        require(retained_read_identity(previous[key]) == retained_read_identity(actual[key]),
                "retained readback coordinate differs")
    return replayed


def runner_rpc(request):
    cmd=request["command"]
    if cmd == "segment": return segment(request["name"])
    if cmd == "guardian-config":
        if request.get("guardian_proof"):
            guardian_proof_config(request["config"])
        return guardian_config_delay(request["config"])
    if cmd == "guardian-coordinate": return guardian_execution_coordinate(request["row"], selected_bindings(request["bindings"]))
    if cmd == "v3-config": return v3_config(request["config"], request["candidate"])
    if cmd == "feature-config": return feature_config(request["config"], request["candidate"], request["mode"])
    if cmd == "v3-floor": return finalized_v3_floor(request["rows"], request["config"])
    if cmd == "v3-read":
        return verify_v3_read(request["read"], request["config"], request["floor"])
    b=selected_bindings(request.get("bindings", {}))
    if cmd == "materialize": return materialize(request["step"],b,request["network"])
    if cmd == "read": return read_request(request["spec"],b,request["block_hash"])
    if cmd == "project": return projection(request["spec"],request["observation"],b)
    if cmd == "created":
        bind_created(request["step"],request["row"],b)
        return {k:v for k,v in b.items() if k.startswith(("$token:","$nonce:"))}
    if cmd == "step": return verify_step(request["step"],request["row"],b,request["network"],request["wallets"])
    if cmd == "submission-refusal":
        return verify_submission_refusal(request["step"],request["row"],b,request["network"],request["wallets"])
    if cmd == "retained":
        return revalidate_retained(request["step"], request["previous"], request["actual"], b, request["network"], request["wallets"])
    if cmd == "activation":
        pending = request["pending"]
        check_activation(request["step"], request["values"], pending, b)
        return pending
    if cmd == "checkpoint": return compare_reads(request["specs"],request["observations"],b)
    if cmd == "restart":
        restart_check(request["record"],ROLE_PARTS[request["part"]])
        return True
    if cmd == "receipt": return receipt_commitment(request["block"],request["execution_block"],request.get("execution_native_header"))
    if cmd == "leg": return canonical_leg(request["leg"],request["hash"],request["shard"])
    raise ObservationFailure("unknown ordinary runner predicate")

def check_role_status(rows):
    require(set(rows)==set(ALL_ROLES) and all(r["erd_chain_id"]=="local-testnet" and
            r["erd_is_syncing"]==0 for r in rows.values()), "actual role status missing")


def transcript_rows(records, selected, manifest_hash):
    """No success label substitutes for the complete observed segment."""
    require(records and records[-1]["kind"]=="sp218-segment" and
            records[-1]["status"]=="PASS" and records[-1]["name"]==selected["name"] and
            records[-1]["manifest_sha256"]==manifest_hash, "segment terminal receipt missing")
    allowed={"sp218-submitted","sp218-prestate","sp218-funding","sp218-observation","sp218-restart-request","sp218-segment"}
    if selected.get("finalized_v3"):
        allowed.add("sp218-v3-floor")
        require(records[0]["kind"] == "sp218-v3-floor" and records[0].get("manifest_sha256") == manifest_hash
                and sum(r["kind"] == "sp218-v3-floor" for r in records) == 1,
                "finalized V3 floor must precede every submission")
    require(all(r["kind"] in allowed for r in records), "unknown ordinary transcript row")
    require(sum(r["kind"]=="sp218-segment" for r in records)==1, "duplicate segment result")
    funding=[r for r in records if r["kind"]=="sp218-funding"]
    prestate=[r for r in records if r["kind"]=="sp218-prestate"]
    require(len(prestate)<=1 and (not prestate or records.index(prestate[0])<records.index(funding[0])
            if funding else False), "paired native prestate order differs")
    observed=[r for r in records if r["kind"]=="sp218-observation"]
    require(len(funding)==1 and records.index(funding[0])<records.index(observed[0]) if observed else False,
            "ordinary funding/observation roster missing")
    require([r["id"] for r in observed]==[s["id"] for s in selected["steps"]], "segment steps incomplete or reordered")
    requests=[r for r in records if r["kind"]=="sp218-restart-request"]
    require([r["part"] for r in requests]==([selected["op05_part"]] if selected["op05_part"] else []),
            "restart request roster differs")
    if requests:
        before=next(r for r in observed if r["id"]=="before_restart")
        restart=next(r for r in observed if r["id"]=="cold_restart")
        require(records.index(before)<records.index(requests[0])<records.index(restart),"restart is outside checkpoint")
    txs=[r["row"]["history"]["hash"] for r in observed if "history" in r["row"]]
    funded=[r["row"]["history"]["hash"] for r in funding[0]["funding"]]
    submissions=[r for r in records if r["kind"]=="sp218-submitted"]
    submitted=[r["hash"] for r in submissions]
    require(submitted==funded+txs and len(set(submitted))==len(submitted) and all(hash64(h) for h in submitted),
            "ordinary submissions incomplete or repeated")
    for r in submissions[:len(funded)]:
        require(records.index(r)<records.index(funding[0]),"funding submission not before its observation")
    for r,observation in zip(submissions[len(funded):],[r for r in observed if "history" in r["row"]]):
        require(records.index(r)<records.index(observation),"submission not before its observation")
    return funding[0],observed,records[-1]


PRE_V3_ACCOUNT_LOOKUP_UNAVAILABLE = "native pre-V3 account scheduled-state lookup unavailable"


class NativeScheduledStateReadError(Exception):
    """A completed native scheduled-state lookup reported a read error.

    A missing independent lookup is not such an error. Only the native
    GetScheduledRootHashForHeaderWithEpoch outcome may supply this result.
    """


def pre_v3_account_root(header_hash, epoch, header_root, scheduled_state_lookup):
    # nodeBlocks.go:94-106 and scheduledTxsExecution.go:521-532, 612-646.
    # An independently observed lookup must use the REQUESTED hash and epoch.
    # No successor header, response blockInfo, or transcript claim establishes
    # its outcome. The present REST reader does not expose this native read:
    # keep the production verifier refusing until an independent supplier
    # is available. The callable is explicitly supplied only by unit tests;
    # it cannot be populated from the observation JSON or CLI RPC payload.
    require(callable(scheduled_state_lookup), PRE_V3_ACCOUNT_LOOKUP_UNAVAILABLE)
    try:
        root = scheduled_state_lookup(bytes.fromhex(header_hash), epoch)
    except NativeScheduledStateReadError:
        # Includes an actual missing-record read when SaveStateIfNeeded
        # had no scheduled transactions (scheduledTxsExecution.go:558-584).
        return header_root
    require(isinstance(root, bytes) and len(root) == 32, PRE_V3_ACCOUNT_LOOKUP_UNAVAILABLE)
    return root.hex()


def reward_query_coordinate(block, proof, *, account=False, error="native reward readback differs",
                            scheduled_state_lookup=None, require_v3=False):
    """Independently derive the native query hash, nonce and root from the
    retained final canonical headers (scQueryService.go:377-427)."""
    shard = block.get("shard")

    def digest(value):
        try:
            raw = native_bytes(value)
            return raw.hex() if len(raw) == 32 and base64.b64encode(raw).decode() == value else None
        except ObservationFailure:
            return None

    def version(header):
        if not isinstance(header, dict):
            return None
        if shard == META:
            if "epochChangeProposed" in header:
                return "v3" if type(header["epochChangeProposed"]) is bool and "rootHash" not in header else None
            if any(k in header for k in ("lastExecutionResult", "executionResults", "timestampMs", "shardInfoProposal")):
                return None
            return "pre-v3" if digest(header.get("rootHash")) else None
        if "header" in header:
            nested = header["header"]
            return "pre-v3" if isinstance(nested, dict) and nested.get("shardID") == shard and digest(nested.get("rootHash")) and not any(
                k in header for k in ("rootHash", "lastExecutionResult", "executionResults", "timestampMs")) else None
        if header.get("shardID") != shard:
            return None
        if any(k in header for k in ("lastExecutionResult", "executionResults", "timestampMs")):
            return "v3" if ("rootHash" not in header and
                ("timestampMs" not in header or coordinate(header["timestampMs"])) and
                ("lastExecutionResult" not in header or isinstance(header["lastExecutionResult"], dict)) and
                ("executionResults" not in header or isinstance(header["executionResults"], list))) else None
        return "pre-v3" if digest(header.get("rootHash")) else None

    def native_base(header):
        return header["header"] if shard != META and "header" in header else header

    def coordinate(value):
        return type(value) is int and 0 <= value <= 2**53-1

    require(isinstance(proof, dict) and isinstance(proof.get("status"), dict), error)
    status = proof["status"]
    highest, nonce = status.get("erd_highest_final_nonce"), block.get("nonce")
    headers = proof.get("headers")
    require(shard in SHARDS and coordinate(nonce) and status.get("erd_shard_id") == shard and coordinate(highest) and highest > nonce and
            isinstance(headers, list) and 2 <= len(headers) <= 17, error)
    previous = None
    for i, pair in enumerate(headers):
        require(isinstance(pair, dict) and isinstance(pair.get("block"), dict) and isinstance(pair.get("native"), dict), error)
        current, native = pair["block"], pair["native"]
        require(version(native), error)
        base = native_base(native)
        require(coordinate(current.get("nonce")) and current["nonce"] == nonce+i and current["nonce"] <= highest and
                current.get("shard") == shard and current.get("status") == "on-chain" and hash64(current.get("hash")) and
                coordinate(current.get("round")) and coordinate(current.get("epoch")) and hash64(current.get("prevBlockHash")) and
                all(coordinate(base.get(k)) and base[k] == current[k] for k in ("nonce", "round", "epoch")) and
                digest(base.get("prevHash")) == current["prevBlockHash"], error)
        if i == 0:
            require(all(current.get(k) == block.get(k) for k in ("hash", "nonce", "stateRootHash", "round", "epoch", "prevBlockHash")) and
                    block.get("shard") == shard and block.get("status") == "on-chain", error)
        else:
            require(current["prevBlockHash"] == previous["hash"], error)
        previous = current
    first, successor = headers[:2]
    if version(first["native"]) == "pre-v3":
        require(not require_v3 and len(headers) == 2, error)
        header_root = digest(native_base(first["native"])["rootHash"])
        if account:
            root = pre_v3_account_root(block["hash"], block["epoch"], header_root, scheduled_state_lookup)
            return {"hash": block["hash"], "nonce": nonce, "rootHash": root}
        # Only VM queries use successor additionalData (scQueryService.go:385-395).
        # HeaderV2 serializes it as a top-level field above its nested Header.
        additional = successor["native"] if shard != META and "header" in successor["native"] else successor["native"].get("additionalData")
        if additional is not None:
            require(isinstance(additional, dict) and digest(additional.get("scheduledRootHash")), error)
            selected = successor["block"]
            return {"hash": selected["hash"], "nonce": selected["nonce"], "rootHash": digest(additional["scheduledRootHash"])}
        return {"hash": block["hash"], "nonce": nonce, "rootHash": header_root}
    require(highest <= nonce+16 and len(headers) == highest-nonce+1, error)
    matches = []
    for pair in headers[1:]:
        native = pair["native"]
        require(version(native) == "v3", error)
        results = native.get("executionResults")
        require(results is None or isinstance(results, list), error)
        for result in results or []:
            require(isinstance(result, dict), error)
            carrier_result = result.get("executionResult") if shard == META else result
            require(isinstance(carrier_result, dict), error)
            base = carrier_result.get("baseExecutionResult")
            require(isinstance(base, dict) and digest(base.get("headerHash")) and coordinate(base.get("headerNonce")), error)
            if digest(base.get("headerHash")) == block["hash"] and base.get("headerNonce") == nonce:
                matches.append(digest(base.get("rootHash")))
    require(len(matches) == 1 and hash64(matches[0]), error)
    return {"hash": block["hash"], "nonce": nonce, "rootHash": matches[0]}


V3_CONFIG_FILES = ("enableEpochs.toml", "enableRounds.toml")


def feature_config(files, candidate, mode):
    require(mode in ("enabled", "disabled"), "selected feature mode differs")
    require(set(files) == set(V3_CONFIG_FILES) | ({"drwa.toml"} if candidate else set()),
            "selected feature configuration roster differs")
    activation = v3_config({name: files[name] for name in V3_CONFIG_FILES}, False)
    if not candidate:
        return {"arm": "reference", **activation, "enforcement": None}
    overlay = tomllib.loads(files["drwa.toml"])
    expected = 2 if mode == "enabled" else 1000000
    require(type(overlay.get("DRWAEnforcementEnableEpoch")) is int and
            overlay["DRWAEnforcementEnableEpoch"] == expected and
            overlay.get("DRWASyntheticLifecycle", {}).get("ClassifiedSyntheticQualification") is True,
            "selected native feature enforcement differs")
    return {"arm": "candidate", **activation, "enforcement": expected}


def check_feature_points(mode, config, points):
    require(mode in ("enabled", "disabled") and config.get("epoch") == 2 and
            config.get("round") == 40 and
            ((config.get("arm") == "candidate" and
              config.get("enforcement") == (2 if mode == "enabled" else 1000000)) or
             (config.get("arm") == "reference" and config.get("enforcement") is None)) and
            type(points) is list and len(points) == 4,
            "selected native feature activation inputs differ")
    for shard, point in zip((0, 1, 2, 4294967295), points):
        status, block = point.get("status", {}), point.get("block", {})
        nonce = status.get("erd_highest_final_nonce")
        require(point.get("shard") == shard and status.get("erd_shard_id") == shard and
                type(nonce) is int and nonce > 0 and block.get("shard") == shard and
                block.get("nonce") == nonce and block.get("status") == "on-chain" and
                hash64(block.get("hash")) and hash64(block.get("stateRootHash")) and
                type(block.get("epoch")) is int and block["epoch"] >= 0 and
                type(block.get("round")) is int and block["round"] >= 0,
                "selected final feature activation coordinate differs")
        require(mode != "disabled" or config["enforcement"] is None or
                block["epoch"] < config["enforcement"],
                "disabled native feature became active")
    return all(point["block"]["epoch"] >= config["epoch"] and
               point["block"]["round"] >= config["round"] for point in points)


def v3_config(files, candidate):
    # This selector is bound to the existing synthetic template and both
    # arms' matching native activation inputs. The reference has no DRWA TOML.
    require(set(files) == set(V3_CONFIG_FILES) | ({"drwa.toml"} if candidate else set()),
            "finalized V3 configuration roster differs")
    epoch = tomllib.loads(files["enableEpochs.toml"])["EnableEpochs"]["SupernovaEnableEpoch"]
    configured_round = tomllib.loads(files["enableRounds.toml"])["RoundActivations"]["SupernovaEnableRound"]["Round"]
    # make-synthetic-inputs.py pins the candidate enforcement epoch/round.
    require(type(epoch) is int and epoch == 2 and configured_round == "40",
            "finalized V3 activation coordinate differs")
    if candidate:
        overlay = tomllib.loads(files["drwa.toml"])
        require(type(overlay.get("DRWAEnforcementEnableEpoch")) is int
                and overlay["DRWAEnforcementEnableEpoch"] == epoch
                and overlay["DRWASyntheticLifecycle"]["ClassifiedSyntheticQualification"] is True,
                "candidate synthetic enforcement input differs")
    return {"epoch": epoch, "round": int(configured_round)}


def verify_v3_read(row, activation, floor=None):
    block = row["block"]
    shard = block["shard"]
    status = row["status"]
    canonical_block(block, status, shard)
    require(shard in SHARDS and type(block["epoch"]) is int and type(block["round"]) is int
            and block["epoch"] >= activation["epoch"] and block["round"] >= activation["round"],
            "read precedes selected native activation")
    if floor is not None:
        point = floor[str(shard)]
        require(block["nonce"] > point["nonce"] or
                (block["nonce"] == point["nonce"] and block["hash"] == point["hash"]),
                "read precedes finalized V3 floor")
    proof = row["rootProof"]
    require(proof["status"]["erd_highest_final_nonce"] >= status["erd_highest_final_nonce"],
            "native finality regressed before execution result")
    expected = reward_query_coordinate(block, proof, error="finalized V3 execution result required", require_v3=True)
    return {"nonce": expected["nonce"], "hash": expected["hash"]}


def finalized_v3_floor(rows, activation):
    require(isinstance(rows, list) and [r["block"]["shard"] for r in rows] == list(SHARDS),
            "finalized V3 shard roster differs")
    return {str(row["block"]["shard"]): verify_v3_read(row, activation) for row in rows}


def check_stake_evidence(evidence, addresses, genesis, nodes, launcher):
    owners={x["address"] for x in genesis}; rewards={x["address"] for x in nodes["initialNodes"]}
    staked={x["address"] for x in genesis if amount(x["stakingvalue"])>0}
    require(evidence["selected"]==addresses and isinstance(evidence["direct"],list) and
            isinstance(evidence["delegated"],list),"native stake readback unavailable")
    direct={x["address"]:amount(x["total"]) for x in evidence["direct"]}
    delegated={x["delegatorAddress"]:amount(x["total"]) for x in evidence["delegated"]}
    block,status=evidence["block"],evidence["status"]
    canonical_block(block,status,META)
    query_coordinate=reward_query_coordinate(block,evidence.get("rootProof"))
    require([r["pubkey"] for r in evidence["rewards"]]==[n["pubkey"] for n in nodes["initialNodes"]],
            "native reward readback roster differs")
    live_rewards=set()
    for r in evidence["rewards"]:
        body=r["body"];response=r["response"];data=response["data"];output=data["data"]
        require(launcher.p9_bech32_decode(body["scAddress"])==bytes([0]*9+[1]+[0]*20+[255,255]) and
                body["funcName"]=="getRewardAddress" and body["args"]==[r["pubkey"]] and body["value"]=="0" and
                response["code"]=="successful" and response["error"]=="" and
                data["blockInfo"]==query_coordinate and
                output["returnCode"]=="ok" and output["returnMessage"]=="" and len(output["returnData"])==1 and
                native_bytes(output["returnData"][0]).decode()==launcher.p9_bech32_decode(r["address"]).hex(),
                "native reward readback differs")
        live_rewards.add(r["address"])
    require(staked and all(direct.get(a,0)>0 or delegated.get(a,0)>0 for a in staked) and
            not set(addresses)&(owners|rewards|live_rewards|set(direct)|set(delegated)),"fresh wallet stake/reward ownership differs")


def check_restart_completion(final, partial, part):
    restart_check(final,ROLE_PARTS[part])
    require(final["checks"][:-1]==partial["checks"] and
            final["checks"][-1]["id"]=="replacement_shutdown" and
            final["checks"][-1]["status"]=="PASS","complete OP05 replacement shutdown missing")

def role_mode_check(step, row, manifest, network):
    """Bind each actual role status to its own sealed binary/config member.

    The two arms have different source and config hashes; those hashes are
    authenticated per arm, while only the native ordinary mode projection is
    compared between arms.
    """
    role = step["role"]
    require(row.get("role") == role and row.get("binary_sha256") ==
            manifest["members"]["node/node"]["sha256"], "role binary identity differs")
    if role == "selected-config":
        expected = {kind: manifest["members"][f"node/config/config_{kind}.toml"]["sha256"]
                    for kind in ("observer", "validator")}
        require(row.get("config_sha256") == expected and
                row.get("network") == {key: network[key] for key in
                ("erd_chain_id", "erd_min_gas_price", "erd_max_gas_per_transaction",
                 "erd_min_transaction_version", "selectedGuardianDelay")},
                "selected native configuration differs")
        return {"role": role, "network": row["network"]}
    require(role in ROLE_SLOTS, "unknown role-mode slot")
    kind = "observer" if role.startswith("observer") else "validator"
    require(row.get("config_sha256") ==
            manifest["members"][f"node/config/config_{kind}.toml"]["sha256"],
            "role config identity differs")
    metrics = row.get("metrics")
    require(isinstance(metrics, dict) and metrics.get("erd_chain_id") == "local-testnet" and
            metrics.get("erd_is_syncing") == 0 and
            metrics.get("erd_shard_id") in SHARDS and
            type(metrics.get("erd_shard_id")) is int, "native role mode unavailable")
    return {"role": role, "shard": metrics["erd_shard_id"],
            "chain_id": metrics["erd_chain_id"], "syncing": metrics["erd_is_syncing"]}


def validator_placement(role, metrics):
    require(role in {f"validator{i}" for i in range(8)} and isinstance(metrics, dict),
            "validator placement unavailable")
    key = metrics.get("erd_public_key_block_sign")
    require(metrics.get("erd_node_type") == "validator" and
            metrics.get("erd_is_syncing") == 0 and isinstance(key, str) and
            re.fullmatch(r"[0-9a-fA-F]{192}", key), "validator identity unavailable")
    fields = {name: metrics.get(field) for name, field in (
        ("epoch", "erd_epoch_number"), ("shard", "erd_shard_id"),
        ("round", "erd_current_round"), ("nonce", "erd_nonce"),
        ("final", "erd_highest_final_nonce"))}
    require(all(type(v) is int and v >= 0 for v in fields.values()) and
            fields["shard"] in SHARDS and 0 < fields["final"] <= fields["nonce"],
            "validator placement unavailable")
    return {"identity": hashlib.sha256(bytes.fromhex(key)).hexdigest(), **fields}


def reassignment_check(row):
    """Require a genuine fixed-topology validator move and OP-10 continuation.

    A placement label alone is never ordinary recovery credit. The same
    public validator key crosses adjacent epochs, then its new shard observer
    independently agrees with the validator at a later final block.
    """
    before, after = row.get("before"), row.get("after")
    require(isinstance(before, dict) and isinstance(after, dict) and
            before and set(before) == set(after), "reassignment role roster differs")
    previous = {role: validator_placement(role, value) for role, value in before.items()}
    current = {role: validator_placement(role, value) for role, value in after.items()}
    require(len({p["identity"] for p in previous.values()}) == len(previous) and
            len({p["identity"] for p in current.values()}) == len(current),
            "ambiguous validator identity")
    changes = {}
    for role in previous:
        old, new = previous[role], current[role]
        require(old["identity"] == new["identity"] and new["epoch"] == old["epoch"]+1 and
                new["round"] > old["round"], "reassignment is not an adjacent native epoch")
        if old["shard"] != new["shard"]:
            changes[role] = (old, new)
    require(changes, "no native validator reassignment observed")
    records = row.get("reconciled")
    require(isinstance(records, list) and len(records) == len(changes) and
            {record.get("role") for record in records} == set(changes),
            "reassignment continuation roster differs")
    for record in records:
        role = record["role"]
        new = changes[role][1]
        latest = validator_placement(role, record.get("validator"))
        observer = record.get("observer")
        require(record.get("shard") == new["shard"] and
                latest["identity"] == new["identity"] and latest["shard"] == new["shard"] and
                latest["epoch"] >= new["epoch"] and latest["round"] >= new["round"] and
                isinstance(observer, dict) and observer.get("erd_shard_id") == new["shard"] and
                observer.get("erd_is_syncing") == 0 and
                type(observer.get("erd_highest_final_nonce")) is int,
                "reassigned validator or observer unavailable")
        common = min(latest["final"], observer["erd_highest_final_nonce"])
        require(common > new["final"], "reassigned validator did not progress")
        blocks = (record.get("validator_block"), record.get("observer_block"))
        require(all(isinstance(block, dict) and
                    block.get("shard") == new["shard"] and block.get("nonce") == common and
                    type(block.get("round")) is int and hash64(block.get("hash")) and
                    hash64(block.get("stateRootHash")) for block in blocks) and
                blocks[0] == blocks[1], "reassigned observer does not agree at final block")
    return sorted((role, old["shard"], new["shard"]) for role, (old, new) in changes.items())

def verify_segment_steps(selected, observed, bindings, network, wallets, restart_record=None, guardian_verifier=None, manifest=None):
    require([r["id"] for r in observed] == [step["id"] for step in selected["steps"]], "segment step roster differs")
    results=[];history=[];checkpoint=None;pending={}
    for step,entry in zip(selected["steps"],observed):
        row=entry["row"]
        if step["kind"]=="transaction":
            original_bindings = dict(bindings)
            result=verify_step(step,row,bindings,network,wallets,guardian_verifier)
            remember_pending(step,result,pending)
            history.append((step,row,original_bindings));results.append((step["id"],result))
        elif step["kind"]=="submission-refusal":
            results.append((step["id"],verify_submission_refusal(step,row,bindings,network,wallets)))
        elif step["kind"] in ("checkpoint","wait"):
            value=compare_reads(step["reads"],row["observations"],bindings)
            require(value==row["value"],"ordinary readback projection differs")
            if step["kind"] == "wait": check_activation(step,value,pending,bindings)
            if step["id"] in ("before_restart","before_reassignment","before_constraints"):
                checkpoint=value
            elif step["id"] in ("after_restart","after_reassignment","rollback"):
                require(checkpoint==value and len(row["retained"])==len(history),"restart state/history differs")
                retained = [revalidate_retained(prior_step, previous, actual, original_bindings, network, wallets, guardian_verifier)
                            for (prior_step, previous, original_bindings), actual in zip(history,row["retained"])]
                # The paired verifier must compare the independently
                # reconstructed observations from BOTH runs after restart.
                results.append((step["id"]+".retained",retained))
            results.append((step["id"],value))
        elif step["kind"]=="restart":
            restart_check(row,ROLE_PARTS[selected["op05_part"]])
            require(restart_record is not None,"full OP05 record missing")
            check_restart_completion(restart_record,row,selected["op05_part"])
        elif step["kind"]=="role-mode":
            require(manifest is not None,"sealed role-mode manifest missing")
            results.append((step["id"],role_mode_check(step,row,manifest,network)))
        elif step["kind"]=="reassignment":
            require(step["roles"]==list(ALL_ROLES) and
                    set(row.get("before",{}))=={f"validator{i}" for i in range(8)},
                    "reassignment selected role roster differs")
            results.append((step["id"],reassignment_check(row)))
    return results


def verify_segment_transcript(records, manifest_bytes, launcher, restart_record=None, manifest_path=None):
    manifest=selected_manifest(manifest_path, manifest_bytes)
    selected=segment(manifest["sp218_observation_segment"])
    mh=hashlib.sha256(manifest_bytes).hexdigest()
    funding,observed,terminal=transcript_rows(records,selected,mh)
    prestate=[row for row in records if row.get("kind")=="sp218-prestate"]
    u_prestate=(manifest.get("sp218_account_mode")=="unmarked" and
                manifest.get("sp218_feature_mode") is not None)
    require(len(prestate)==int(u_prestate),"paired native prestate roster differs")
    if prestate:
        paired_prestate_projection(prestate[0],manifest_bytes,selected["wallets"])
    require(funding["manifest_sha256"]==mh and funding["segment"]==selected["name"] and
            funding["native_identity"]==manifest["native_package_identity"]["sha256"] and
            funding["binary_sha256"]==manifest["members"]["node/node"]["sha256"] and
            funding["node_commit"]==manifest["node"]["commit"],"ordinary manifest/binary identity differs")
    check_role_status(funding["rolesBefore"]);check_role_status(terminal["rolesAfter"])
    package=Path(manifest["package_root"])
    verify_feature_activation_record(manifest, package, funding)
    setup_accounts, setup_token = setup_prestate_for_funding(manifest, selected, mh, funding)
    guardian_verifier = None
    if any(step["id"] == IMMEDIATE_GUARDIAN for step in selected["steps"]):
        guardian_verifier = guardian_verifier_path(package.parent, manifest)
    if selected.get("finalized_v3"):
        candidate = manifest["schema"] == "f3-sealed-localnet-manifest-v1"
        require(candidate or manifest["schema"] == "sp218-upstream-reference-v1", "finalized V3 arm differs")
        files = V3_CONFIG_FILES + (("drwa.toml",) if candidate else ())
        activation = v3_config({name: sealed_member(manifest, package, "node/config/"+name).decode()
                                for name in files}, candidate)
        floor = finalized_v3_floor(records[0]["rows"], activation)
        for item in (funding["stakeBefore"], funding["stakeAfter"], terminal["stakeFinal"]):
            verify_v3_read(item, activation, floor)
        for item in funding["funding"]:
            for phase in ("before", "after"):
                verify_v3_read(item[phase]["observed"], activation, floor)
        for item in observed:
            for phase in ("before", "after"):
                for row in item["row"][phase]:
                    verify_v3_read(row, activation, floor)
    genesis=json.loads(sealed_member(manifest,package,"node/config/genesis.json"))
    nodes=json.loads(sealed_member(manifest,package,"node/config/nodesSetup.json"))
    cost=tomllib.loads(sealed_member(manifest,package,"node/config/systemSmartContractsConfig.toml").decode())["ESDTSystemSCConfig"]["BaseIssuingCost"]
    bindings=selected_bindings(funding["bindings"])
    wallets=selected["wallets"]
    addresses=[bindings["$wallet:"+w] for w in wallets]
    require(len(set(addresses))==len(wallets) and set(bindings)==
            {"$issue_cost","$metadata_hash","$wallet:esdt-system","$shard:esdt-system"}|
            {f"${kind}:{w}" for kind in ("wallet","address","shard") for w in wallets},
            "fresh wallet binding roster differs")
    require(bindings["$issue_cost"]==cost and bindings["$metadata_hash"]==hashlib.sha256(b"ordinary metadata").digest() and
            launcher.p9_bech32_decode(bindings["$wallet:esdt-system"])==bytes([0]*9+[1]+[0]*19+[2,255,255]) and
            bindings["$shard:esdt-system"]==META,"sealed native issue operands differ")
    expected_shards={"issuer":0,"same":0,"remote1":1,"remote2":2}
    for w,a in zip(wallets,addresses):
        require(launcher.p9_bech32_decode(a)==bindings["$address:"+w] and
                launcher.p9_shard_of(a)==bindings["$shard:"+w]==expected_shards[w],"fresh wallet shard differs")
    owners={x["address"] for x in genesis}
    for evidence in (funding["stakeBefore"],funding["stakeAfter"],terminal["stakeFinal"]):
        check_stake_evidence(evidence,addresses,genesis,nodes,launcher)
    network=funding["network"]
    require(network["erd_chain_id"]=="local-testnet","native chain differs")
    for role in ("observer","validator"):
        # Upstream config contains multiline inline tables accepted by its Go
        # loader but not TOML 1.0 tomllib. Read the same unique native field.
        cfg=sealed_member(manifest,package,"node/config/config_"+role+".toml").decode()
        if guardian_verifier is not None:
            guardian_proof_config(cfg)
        require(guardian_config_delay(cfg)==network["selectedGuardianDelay"],
                "sealed guardian delay differs")
    reserve=(amount(cost)+number(network["erd_max_gas_per_transaction"])*number(network["erd_min_gas_price"]))*(len(selected["steps"])+1)
    economics=tomllib.loads(sealed_member(manifest,package,"node/config/economics.toml").decode())
    minimum_gas=max(amount(x["MinGasLimit"]) for x in economics["FeeSettings"]["GasLimitSettings"])
    funding_fee=minimum_gas*number(network["erd_min_gas_price"])
    selected_donors=selected_genesis_donors(genesis,wallets,reserve,funding_fee,launcher.p9_shard_of)
    require([x["name"] for x in funding["funding"]]==wallets,"ordinary funding roster differs")
    for w,item in zip(wallets,funding["funding"]):
        row=item["row"];h=row["history"];sh=expected_shards[w]
        require(h["sender"]==selected_donors[w] and launcher.p9_shard_of(h["sender"])==sh and
                h["receiver"]==bindings["$wallet:"+w] and h["sourceShard"]==h["destinationShard"]==sh and
                h["status"]==row["process_status"]["status"]=="success" and amount(h["value"])==reserve and
                len(row["canonical_legs"])==1 and row["request"]["gasLimit"]==minimum_gas and
                row["request"]["gasPrice"]==number(network["erd_min_gas_price"]),
                "same-shard funding differs")
        require(row["request"]["sender"]==h["sender"] and row["request"]["receiver"]==h["receiver"] and
                row["request"]["value"]==h["value"] and row["request"]["signature"],"funding signed request differs")
        commitment=canonical_leg(row["canonical_legs"][0],h["hash"],sh)
        require(row["receipt_commitments"][0]==commitment,"funding receipt differs")
        spec=account(w)
        before=item["before"]["observed"];after=item["after"]["observed"]
        b,a=compare_reads([spec],[before],bindings)[0],compare_reads([spec],[after],bindings)[0]
        check_read_window([before],[after],row["canonical_legs"])
        expected = setup_accounts[w]
        require(b["nonce"]==a["nonce"]==expected["nonce"] and
                amount(b["balance"])==amount(expected["balance"]) and
                amount(a["balance"])==amount(expected["balance"])+reserve,
                "fresh funding delta differs")
    results=verify_segment_steps(selected,observed,bindings,network,wallets,restart_record,guardian_verifier,manifest)
    # Funding is also ordinary execution, not an ignorable fixture. Compare
    # the actually signed request, native output/fees, receipts and state.
    funding_results=[]
    for item in funding["funding"]:
        row=item["row"]
        funding_results.append({"name":item["name"],"request":row["request"],
            "history":{k:row["history"].get(k) for k in ("hash","status","returnMessage","gasUsed","fee",
                "initiallyPaidFee","receipt","sender","receiver","nonce","data","value")},
            "ordered_results":row["ordered_results"],"ordered_logs":row["ordered_logs"],
            "receipt_commitments":row["receipt_commitments"],
            "before":compare_reads([account(item["name"])],[item["before"]["observed"]],bindings),
            "after":compare_reads([account(item["name"])],[item["after"]["observed"]],bindings)})
    return {"segment":selected["name"],"wallets":addresses,"network":{k:network[k] for k in ("erd_chain_id","erd_min_gas_price","erd_max_gas_per_transaction","erd_min_transaction_version","selectedGuardianDelay")},
            "setup_token_state_sha256":setup_token,"funding":funding_results,"results":results}


def verify_segment_pair(reference, candidate, reference_manifest, candidate_manifest, launcher,
                        reference_restart=None, candidate_restart=None, reference_path=None, candidate_path=None):
    r,c=json.loads(reference_manifest),json.loads(candidate_manifest)
    require(r["schema"]=="sp218-upstream-reference-v1" and c["schema"]=="f3-sealed-localnet-manifest-v1" and
            r["node"]=={"commit":REFERENCE,"tree":"d25f0246d6904754fee4b9270c7baec495366a2d"} and
            c["node"]["commit"]!=REFERENCE and hash64(r.get("matched_input_sha256")) and
            r["candidate_manifest_sha256"]==hashlib.sha256(candidate_manifest).hexdigest(),
            "pinned ordinary reference or exact candidate binding missing")
    require(r["sp218_observation_segment"]==c["sp218_observation_segment"] and
            r["clock"]==c["clock"] and r["ordinary_runtime_sha256"]==c["ordinary_runtime_sha256"],
            "paired segment/clock/runtime differs")
    before=verify_segment_transcript(reference,reference_manifest,launcher,reference_restart,reference_path)
    after=verify_segment_transcript(candidate,candidate_manifest,launcher,candidate_restart,candidate_path)
    return compare_segment_results(before, after)


def prefix_projection(records, manifest_bytes, launcher, restart_record=None, manifest_path=None):
    """Independently project the native prefix before releasing the next step.

    The final transcript verifier still runs on both complete arms; this
    smaller gate prevents a known paired difference from being followed by a
    second signed original in either world.
    """
    manifest=selected_manifest(manifest_path, manifest_bytes)
    selected=segment(manifest["sp218_observation_segment"])
    mh=hashlib.sha256(manifest_bytes).hexdigest()
    funding=[r for r in records if r.get("kind")=="sp218-funding"]
    observed=[r for r in records if r.get("kind")=="sp218-observation"]
    require(len(funding)==1 and len(observed)<=len(selected["steps"]) and
            [r.get("id") for r in observed]==[s["id"] for s in selected["steps"][:len(observed)]],
            "paired prefix roster differs")
    funding=funding[0]
    require(funding.get("manifest_sha256")==mh and funding.get("segment")==selected["name"] and
            funding.get("native_identity")==manifest["native_package_identity"]["sha256"] and
            funding.get("binary_sha256")==manifest["members"]["node/node"]["sha256"] and
            funding.get("node_commit")==manifest["node"]["commit"],
            "paired prefix manifest/binary differs")
    check_role_status(funding["rolesBefore"])
    package=Path(manifest["package_root"])
    verify_feature_activation_record(manifest, package, funding)
    setup_accounts, setup_token = setup_prestate_for_funding(manifest, selected, mh, funding)
    genesis=json.loads(sealed_member(manifest,package,"node/config/genesis.json"))
    nodes=json.loads(sealed_member(manifest,package,"node/config/nodesSetup.json"))
    cost=tomllib.loads(sealed_member(manifest,package,"node/config/systemSmartContractsConfig.toml").decode())["ESDTSystemSCConfig"]["BaseIssuingCost"]
    bindings=selected_bindings(funding["bindings"])
    wallets=selected["wallets"]
    addresses=[bindings["$wallet:"+w] for w in wallets]
    require(len(set(addresses))==len(wallets) and bindings["$issue_cost"]==cost and
            bindings["$metadata_hash"]==hashlib.sha256(b"ordinary metadata").digest(),
            "paired prefix wallet/issue operands differ")
    expected_shards={"issuer":0,"same":0,"remote1":1,"remote2":2}
    for w,a in zip(wallets,addresses):
        require(launcher.p9_bech32_decode(a)==bindings["$address:"+w] and
                launcher.p9_shard_of(a)==bindings["$shard:"+w]==expected_shards[w],
                "paired prefix signer shard differs")
    for stake in (funding["stakeBefore"],funding["stakeAfter"]):
        check_stake_evidence(stake,addresses,genesis,nodes,launcher)
    network=funding["network"]
    require(network["erd_chain_id"]=="local-testnet","paired prefix chain differs")
    reserve=(amount(cost)+number(network["erd_max_gas_per_transaction"])*number(network["erd_min_gas_price"]))*(len(selected["steps"])+1)
    economics=tomllib.loads(sealed_member(manifest,package,"node/config/economics.toml").decode())
    minimum_gas=max(amount(x["MinGasLimit"]) for x in economics["FeeSettings"]["GasLimitSettings"])
    funding_fee=minimum_gas*number(network["erd_min_gas_price"])
    selected_donors=selected_genesis_donors(genesis,wallets,reserve,funding_fee,launcher.p9_shard_of)
    require([x["name"] for x in funding["funding"]]==wallets,"paired prefix funding roster differs")
    funding_results=[]
    for w,item in zip(wallets,funding["funding"]):
        row=item["row"];history=row["history"];shard=expected_shards[w]
        require(history["sender"]==selected_donors[w] and
                launcher.p9_shard_of(history["sender"])==shard and
                history["receiver"]==bindings["$wallet:"+w] and
                history["sourceShard"]==history["destinationShard"]==shard and
                history["status"]==row["process_status"]["status"]=="success" and
                amount(history["value"])==reserve and len(row["canonical_legs"])==1 and
                row["request"]["gasLimit"]==minimum_gas and
                row["request"]["gasPrice"]==number(network["erd_min_gas_price"]),
                "paired prefix funding differs")
        before=compare_reads([account(w)],[item["before"]["observed"]],bindings)
        after=compare_reads([account(w)],[item["after"]["observed"]],bindings)
        expected = setup_accounts[w]
        require(before[0]["nonce"]==after[0]["nonce"]==expected["nonce"] and
                amount(before[0]["balance"])==amount(expected["balance"]) and
                amount(after[0]["balance"])==amount(expected["balance"])+reserve,
                "paired prefix funding state differs")
        funding_results.append({"name":w,"request":row["request"],
            "history":{k:history.get(k) for k in ("hash","status","returnMessage","gasUsed","fee",
                "initiallyPaidFee","receipt","sender","receiver","nonce","data","value")},
            "ordered_results":row["ordered_results"],"ordered_logs":row["ordered_logs"],
            "receipt_commitments":row["receipt_commitments"],"before":before,"after":after})
    guardian_verifier=None
    if any(s["id"]==IMMEDIATE_GUARDIAN for s in selected["steps"][:len(observed)]):
        guardian_verifier=guardian_verifier_path(package.parent,manifest)
    selected_prefix={**selected,"steps":selected["steps"][:len(observed)]}
    results=verify_segment_steps(selected_prefix,observed,bindings,network,wallets,
                                 restart_record,guardian_verifier,manifest)
    return {"segment":selected["name"],"wallets":addresses,
            "network":{k:network[k] for k in ("erd_chain_id","erd_min_gas_price",
                "erd_max_gas_per_transaction","erd_min_transaction_version",
                "selectedGuardianDelay")},
            "setup_token_state_sha256":setup_token,"funding":funding_results,"results":results}


def compare_segment_results(before, after):
    plain = before.get("segment") == PLAIN_ESDT_TRANSFER or after.get("segment") == PLAIN_ESDT_TRANSFER
    label = "plain unguarded ESDTTransfer" if plain else "matched ordinary segment"
    if plain:
        expected = ["A", "plain.esdt.same", "plain.esdt.cross"]
        def identities(value):
            rows = value.get("results")
            require(isinstance(rows, list) and all(isinstance(row, (list, tuple)) and len(row) == 2
                                                   for row in rows), label + " step roster differs")
            return [row[0] for row in rows]
        require(before.get("segment") == after.get("segment") == PLAIN_ESDT_TRANSFER and
                identities(before) == identities(after) == expected,
                label + " step roster differs")
    for key in ("segment","wallets","network","funding","results"):
        require(key in before and key in after and before[key]==after[key],
                label + " equivalence differs: " + key)
    require(before.get("setup_token_state_sha256")==after.get("setup_token_state_sha256"),
            label + " setup token state differs")
    return True

def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("plan")
    commands.add_parser("segments")
    commands.add_parser("select-segment").add_argument("name")
    commands.add_parser("rpc")
    guardian_config=commands.add_parser("configure-guardian")
    guardian_config.add_argument("config_dir",type=Path)
    transcript=commands.add_parser("verify-segment")
    transcript.add_argument("manifest",type=Path)
    transcript.add_argument("transcript",type=Path)
    transcript.add_argument("--launcher",type=Path,required=True)
    check = commands.add_parser("verify")
    check.add_argument("bundle", type=Path)
    check.add_argument("--launcher", type=Path, required=True)
    check.add_argument("--mode", action="append", required=True)
    args = parser.parse_args()
    if args.command == "plan":
        print(json.dumps(plan(), indent=2))
        return
    if args.command == "segments":
        print(json.dumps(segments(), indent=2))
        return
    if args.command == "select-segment":
        try:
            segment(args.name)
        except ObservationFailure as error:
            parser.exit(2, str(error)+"\n")
        return
    if args.command == "configure-guardian":
        # Both candidate and native reference invoke this exact command
        # after native generation, with the shared upstream shard rule.
        path = Path(__file__).resolve().parents[2] / "launch_startup_view.py"
        spec = importlib.util.spec_from_file_location("native_shard_rule", path)
        launcher = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(launcher)
        configure_sp218(args.config_dir, launcher.p9_shard_of)
        return
    if args.command == "rpc":
        print(json.dumps(runner_rpc(json.load(__import__("sys").stdin))))
        return
    if args.command=="verify-segment":
        try:
            spec=importlib.util.spec_from_file_location("sealed_launcher",args.launcher)
            launcher=importlib.util.module_from_spec(spec);spec.loader.exec_module(launcher)
            records=[json.loads(line) for line in args.transcript.read_text().splitlines()]
            restart_path=args.transcript.parent/"OP05_RESTART.json"
            result=verify_segment_transcript(records,args.manifest.read_bytes(),launcher,
                                             json.loads(restart_path.read_text()) if restart_path.is_file() else None,
                                             manifest_path=args.manifest)
            print(json.dumps({"status":"PASS","segment":result["segment"]}))
        except (ObservationFailure,KeyError,ValueError,TypeError,OSError,IndexError) as error:
            print(json.dumps({"status":"FAIL","reason":str(error)}));raise SystemExit(1) from None
        return
    # The producer supplies the frozen launcher and exact local artefacts.
    # No network request or subprocess is made by this evidence checker.
    try:
        loader = importlib.util.spec_from_file_location("sealed_launcher", args.launcher)
        launcher = importlib.util.module_from_spec(loader)
        loader.loader.exec_module(launcher)
        bundle = json.loads(args.bundle.read_text())
        require(set(bundle["pairs"]) == set(args.mode) and len(set(args.mode)) == len(args.mode),
                "selected mode roster incomplete")
        pairs = {}
        for mode, pair in bundle["pairs"].items():
            reference_manifest, reference_bindings = package_bindings(Path(pair["reference_manifest"]),
                bundle["wallets"], bundle["esdt_system_address"], launcher)
            candidate_manifest, bindings = package_bindings(Path(pair["candidate_manifest"]),
                bundle["wallets"], bundle["esdt_system_address"], launcher)
            require(reference_bindings == bindings, "sealed wallet/configuration inputs differ")
            pairs[mode] = dict(reference=json.loads(Path(pair["reference"]).read_text()),
                               candidate=json.loads(Path(pair["candidate"]).read_text()),
                               reference_manifest=reference_manifest, candidate_manifest=candidate_manifest,
                               reference_prestate=Path(pair["reference_prestate"]).read_bytes(),
                               candidate_prestate=Path(pair["candidate_prestate"]).read_bytes(),
                               reference_effective_receipt=Path(pair["reference_effective_receipt"]).read_bytes(),
                               candidate_effective_receipt=Path(pair["candidate_effective_receipt"]).read_bytes(),
                               bindings=bindings)
        verify_selected_modes(pairs, args.mode)
    except (ObservationFailure, KeyError, ValueError, TypeError, OSError) as error:
        print(json.dumps({"status": "FAIL", "reason": str(error)}))
        raise SystemExit(1) from None
    print(json.dumps({"status": "PASS", "modes": args.mode}))


if __name__ == "__main__":
    main()
