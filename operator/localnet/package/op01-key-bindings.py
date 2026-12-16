"""Derive OP01 system-account keys from admitted inputs and checked captures.

This module selects no private material and makes no network request. The
runner reads each derived key with a proof at its receipt-committed root.
"""
import importlib.util
from pathlib import Path


SOURCE = Path(__file__).with_name("op01-record-common.py")
spec = importlib.util.spec_from_file_location("op01_record_common_bindings", SOURCE)
records = importlib.util.module_from_spec(spec)
spec.loader.exec_module(records)

PROGRAMME = b"synthetic-sp2-03-programme-2"
OWNER = bytes.fromhex("12eff44d4da30629b00b85d8cc5f3617412ba3cdfd520402dd25d8ed4e400575")
ISSUER = bytes.fromhex("aecd002b95ecd650653321fd24ccfc638f1d7f0e3681b2752d4fbe4a87aee273")
ADMISSION_ROLE = b"programme-scoped Issuer/Program Admission Authority"
LABELS = {"01A": ("primary", "version"),
          "01B": ("primary", "head", "version", "standing"),
          "01C": ("primary",),
          "01D": ("primary", "intent", "activation")}


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def descriptor(step, label):
    need(label in LABELS.get(step, ()), "OP01 key label differs")
    return {"binding": step.lower() + "-" + label}


def domain_scope(plan):
    choice = plan.get("breg_selection", {})
    domain = records.raw(choice.get("domain_hex"), "selected deployment domain")
    need(len(domain) == 32 and plan.get("programme_hex") == PROGRAMME.hex(),
         "OP01 domain or admitted programme differs")
    return domain, records.frame(domain, OWNER, PROGRAMME)


def current_key(domain, scope):
    purpose = records.digest(domain, b"SCOPE", scope, b"REGISTER_TOKEN_ADMISSION")
    return records.SCOPED + b"current@" + purpose


def genesis_key():
    # InitializeProgrammeGenesis writes frame(owner, programme) under initial@.
    return records.SCOPED + b"initial@" + records.frame(OWNER, PROGRAMME)


def token_bytes(plan):
    token = plan.get("target_token")
    need(type(token) is str and records.TOKEN.fullmatch(token),
         "OP01 selected creator token absent")
    return token.encode("ascii")


def derive(step, label, selected, plan, earlier, capture, primary=None, related=None):
    need(selected == descriptor(step, label), "OP01 native key binding differs")
    domain, scope = domain_scope(plan)
    related = related or {}
    if step == "01A":
        if label == "primary":
            key = current_key(domain, scope)
        else:
            need(type(primary) is dict, "01A current pointer not proved")
            pointer = records.fields(records.raw(primary.get("value"), "01A pointer"), 2)
            need(pointer[0] == scope and len(pointer[1]) == 32,
                 "01A current pointer differs")
            key = records.SCOPED + b"version@" + pointer[1]
    elif step == "01B":
        if label == "primary":
            args = records.arguments(capture, "DRWAAdmitIssuer", 6)
            need(args[0] == OWNER and args[1] == PROGRAMME and len(args[2]) == 32,
                 "01B selected admission version differs")
            key = records.SCOPED + b"decision@" + records.digest(
                domain, b"DECISION", scope, ISSUER, args[2])
        elif label == "head":
            key = current_key(domain, scope)
        elif label == "version":
            need(type(related.get("head")) is dict, "01B current head not proved")
            pointer = records.fields(records.raw(related["head"].get("value"), "01B head"), 2)
            need(pointer[0] == scope and len(pointer[1]) == 32,
                 "01B current head differs")
            key = records.SCOPED + b"version@" + pointer[1]
        else:
            key = records.SCOPED + b"standing@" + records.digest(
                domain, b"STANDING", scope, ISSUER)
    elif step == "01C":
        args = records.arguments(capture, "DRWARegisterBootstrapIntent", 2)
        body, _, intent_id = records.intent_identity(args[0])
        need(body[:3] == [domain, ISSUER, PROGRAMME],
             "01C selected intent scope differs")
        key = records.REG + b"intent@" + intent_id
    else:
        token = token_bytes(plan)
        if label == "primary":
            key = records.REG + b"token@" + token
        elif label == "activation":
            key = records.REG + b"activation@" + token
        else:
            prior = earlier.get("01C", {}).get("decoded_record", {}).get("record", {})
            intent_id = records.raw(prior.get("intent_id"), "checked OPEN intent ID")
            need(len(intent_id) == 32 and prior.get("status") == "OPEN",
                 "01D checked OPEN intent absent")
            key = records.REG + b"intent@" + intent_id
    return key.hex()


def expected_context(step, plan):
    domain, _ = domain_scope(plan)
    context = {"domain_hex": domain.hex(), "owner_hex": OWNER.hex(),
               "programme_hex": PROGRAMME.hex(), "issuer_hex": ISSUER.hex(),
               "admission_role_hex": ADMISSION_ROLE.hex(),
               "owner_address": "erd1zthlgn2d5vrznvqtshvvchekzaqjhg7dl4fqgqkayhvw6njqq46strkq9h",
               "issuer_address": "erd14mxsq2u4ant9qefny87jfn8uvw836lcwx6qmyafdf7ly4pawufesx5g574"}
    if step == "01D":
        context["token"] = token_bytes(plan).decode("ascii")
    return context
