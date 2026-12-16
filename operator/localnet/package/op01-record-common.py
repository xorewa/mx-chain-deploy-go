"""Strict offline decoders for the native OP01 candidate records.

The runner supplies records only after checking their account and data-trie
proofs at one finalized native root. These decoders check the stored bytes,
identities and step-specific relationships; they grant no authority.
"""
import base64
import hashlib
import re

PREFIX = b"ELRONDDRWA@"
SCOPED = PREFIX + b"scopedAdmission@"
REG = PREFIX + b"registration@"
HEX = re.compile(r"(?:[0-9a-f]{2})+\Z")
TOKEN = re.compile(r"[A-Z0-9]+-[0-9a-f]{6}\Z")


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def raw(value, label, empty=False):
    need(type(value) is str and ((empty and value == "") or HEX.fullmatch(value)),
         "invalid hex: " + label)
    return bytes.fromhex(value)


def varint(number):
    need(type(number) is int and number >= 0, "invalid frame length")
    out = bytearray()
    while number >= 128:
        out.append((number & 127) | 128)
        number >>= 7
    out.append(number)
    return bytes(out)


def frame(*fields):
    return b"".join(b"\x0a" + varint(len(x)) + x for x in fields)


def parse_fields(encoded):
    need(type(encoded) is bytes and encoded and len(encoded) <= 1_048_576,
         "native Batch absent or over record bound")
    out, at = [], 0
    while at < len(encoded):
        need(encoded[at] == 10, "native Batch field tag differs")
        at += 1
        length, shift = 0, 0
        while True:
            need(at < len(encoded) and shift <= 28, "native Batch length malformed")
            byte = encoded[at]
            at += 1
            length |= (byte & 127) << shift
            if byte < 128:
                break
            shift += 7
        need(length <= len(encoded) - at, "native Batch truncated")
        out.append(encoded[at:at + length])
        at += length
        need(len(out) <= 1024, "native Batch has excess fields")
    need(frame(*out) == encoded, "native Batch canonical encoding differs")
    return out


def fields(encoded, count):
    out = parse_fields(encoded)
    need(len(out) == count, "native Batch field count differs")
    return out


def digest(domain, kind, *parts):
    return hashlib.blake2b(frame(b"DRWA/SCOPED_ADMISSION/" + kind + b"/candidate1",
                                 domain, *parts), digest_size=32).digest()


def head(scope, domain, pointer, version, expected_role):
    purpose = b"REGISTER_TOKEN_ADMISSION"
    pointer_key = SCOPED + b"current@" + digest(domain, b"SCOPE", scope, purpose)
    p = fields(raw(pointer["value"], "admission pointer"), 2)
    need(p[0] == scope and len(p[1]) == 32 and
         raw(pointer["key"], "admission pointer key") == pointer_key,
         "admission head pointer differs")
    v = fields(raw(version["value"], "admission VERSION"), 3)
    need(raw(version["key"], "admission VERSION key") == SCOPED + b"version@" + p[1] and
         v[0] == scope and len(v[1]) in (0, 32) and
         digest(domain, b"VERSION", *v) == p[1],
         "admission VERSION identity differs")
    body = fields(v[2], 9)
    need(body[0] == b"DRWA/AUTHORITY_SET_VERSION/candidate1" and
         len(body[2]) == 8 and body[3] == b"ED25519_M_OF_N" and
         len(body[4]) == 8 and (len(body[7]) == 0) == (len(body[8]) == 0),
         "admission authority body malformed")
    role, owner, programme = fields(body[6], 3)
    need(role == expected_role and scope == frame(domain, owner, programme) and
         len(owner) == 32 and len(programme) > 0 and
         body[7] == b"" and v[1] == b"",
         "admission authority scope, role or initial predecessor differs")
    members = fields_variable(body[5])
    threshold = int.from_bytes(body[4], "big")
    minimum = (len(members) // 5) * 3 + ((len(members) % 5) * 3 + 4) // 5
    need(len(members) >= 5 and all(len(x) == 32 for x in members) and
         len(set(members)) == len(members) and
         minimum <= threshold <= len(members), "admission authority roster malformed")
    return {"version_id": p[1].hex(), "owner": owner.hex(),
            "programme": programme.hex(), "role": role.hex()}


def fields_variable(encoded):
    return parse_fields(encoded)


def selected(capture):
    need(type(capture) is dict and type(capture.get("native_record")) is dict and
         type(capture.get("record_context")) is dict and
         capture["native_record"].get("proof_verified") is True,
         "rooted native record proof absent")
    primary = capture["native_record"]
    related = primary.get("related")
    need(type(related) is dict and all(type(x) is dict and
         x.get("proof_verified") is True and x.get("block_info") == primary.get("block_info")
         for x in related.values()), "related native record proof/root differs")
    return primary, related, capture["record_context"]


def arguments(capture, function, count):
    tx = capture.get("tx", {})
    encoded = tx.get("data")
    need(type(encoded) is str, "native original data absent")
    try:
        call = base64.b64decode(encoded, validate=True).decode("ascii")
        parts = call.split("@")
        need(parts[0] == function and len(parts) == count + 1,
             "native original call differs")
        return [raw(x, "native argument") for x in parts[1:]]
    except (ValueError, UnicodeError) as exc:
        raise ValueError("native original data malformed") from exc


def context_bytes(context, name):
    return raw(context.get(name), name)


def result(record):
    return {"verified": True, "record": record}


def decode_01a(capture):
    pointer, related, c = selected(capture)
    args = arguments(capture, "DRWAEnrolProgrammeAuthorities", 4)
    domain, owner, programme = (context_bytes(c, x) for x in
                                ("domain_hex", "owner_hex", "programme_hex"))
    need(len(owner) == 32 and capture["tx"].get("sender") == c.get("owner_address") and
         args[0] == programme and "version" in related,
         "enrolment scope/caller or VERSION absent")
    decoded = head(frame(domain, owner, programme), domain, pointer, related["version"],
                   context_bytes(c, "admission_role_hex"))
    need(decoded["owner"] == owner.hex() and decoded["programme"] == programme.hex(),
         "enrolment current head differs")
    return result(decoded)


def decode_01b(capture):
    primary, related, c = selected(capture)
    args = arguments(capture, "DRWAAdmitIssuer", 6)
    domain, owner, programme, issuer = (context_bytes(c, x) for x in
                                         ("domain_hex", "owner_hex", "programme_hex", "issuer_hex"))
    scope = frame(domain, owner, programme)
    need(args[0] == owner and args[1] == programme and
         args[2] and args[3] and len(args[4]) == 8 and
         capture["tx"].get("sender") == c.get("issuer_address") and
         {"head", "version", "standing"} <= related.keys(),
         "issuer decision scope, caller or currentness evidence absent")
    current = head(scope, domain, related["head"], related["version"],
                   context_bytes(c, "admission_role_hex"))
    d = fields(raw(primary["value"], "issuer decision"), 6)
    need(d[:4] == [scope, issuer, args[2], args[3]] and
         d[4] == bytes.fromhex(current["version_id"]) and d[5] == args[4] and
         int.from_bytes(d[5], "big") >= primary["block"].get("timestampMs", -1),
         "issuer decision body, authority or expiry differs")
    key = SCOPED + b"decision@" + digest(domain, b"DECISION", scope, issuer, args[2])
    standing_key = SCOPED + b"standing@" + digest(domain, b"STANDING", scope, issuer)
    need(raw(primary["key"], "issuer decision key") == key and
         raw(related["standing"]["key"], "issuer standing key") == standing_key and
         raw(related["standing"]["value"], "issuer standing") == bytes(8),
         "issuer decision key or standing differs")
    return result({"decision_id": key[len(SCOPED + b"decision@"):].hex(),
                   "authority_version": current["version_id"], "issuer": issuer.hex(),
                   "valid_until_ms": int.from_bytes(d[5], "big")})


def intent_identity(body):
    f = fields(body, 16)
    bodies, hashes = fields_variable(f[11]), fields_variable(f[12])
    need(all(f) and len(f[1]) == 32 and len(f[15]) == 8 and
         f[4] in (b"FungibleESDT", b"NonFungibleESDTv2", b"SemiFungibleESDT",
                  b"MetaESDT", b"DynamicNonFungibleESDT",
                  b"DynamicSemiFungibleESDT", b"DynamicMetaESDT") and
         f[13] in (b"burn-and-retire", b"preserve-and-close") and
         len(bodies) == len(hashes) and all(len(x) == 32 for x in hashes),
         "bootstrap intent body malformed")
    payload = hashlib.blake2b(frame(b"DRWA/BOOTSTRAP_INTENT_PAYLOAD/v1", body),
                              digest_size=32).digest()
    ident = hashlib.blake2b(frame(b"DRWA/BOOTSTRAP_INTENT/v1", f[0], f[1], f[2], f[3], payload),
                           digest_size=32).digest()
    return f, payload, ident


def decode_01c(capture):
    primary, _, c = selected(capture)
    args = arguments(capture, "DRWARegisterBootstrapIntent", 2)
    domain, issuer, programme = (context_bytes(c, x) for x in
                                 ("domain_hex", "issuer_hex", "programme_hex"))
    r = fields(raw(primary["value"], "bootstrap intent"), 3)
    f, payload, ident = intent_identity(r[0])
    need(r[0] == args[0] and r[1] == b"OPEN" and r[2] == b"" and
         int.from_bytes(f[15], "big") >= primary["block"].get("timestampMs", -1) and
         f[0] == domain and f[1] == issuer and f[2] == programme and
         raw(primary["key"], "bootstrap intent key") == REG + b"intent@" + ident and
         capture["tx"].get("sender") == c.get("issuer_address"),
         "bootstrap intent identity, status or issuer differs")
    return result({"intent_id": ident.hex(), "payload_digest": payload.hex(),
                   "status": "OPEN", "body_hex": r[0].hex()})


def decode_01d(capture):
    primary, related, c = selected(capture)
    args = arguments(capture, "DRWARegisterToken", 3)
    token = c.get("token")
    need(type(token) is str and TOKEN.fullmatch(token) and
         {"intent", "activation"} <= related.keys(),
         "selected token or consumed records absent")
    token_bytes = token.encode("ascii")
    a = fields(raw(primary["value"], "registration association"), 5)
    i = fields(raw(related["intent"]["value"], "consumed intent"), 3)
    body, payload, intent_id = intent_identity(i[0])
    activation = fields(raw(related["activation"]["value"], "activation gate"), 3)
    need(raw(primary["key"], "association key") == REG + b"token@" + token_bytes and
         raw(related["intent"]["key"], "consumed intent key") == REG + b"intent@" + intent_id and
         raw(related["activation"]["key"], "activation key") == REG + b"activation@" + token_bytes and
         a[:4] == [token_bytes, intent_id, payload, i[0]] and len(a[4]) == 32 and
         i[1:] == [b"CONSUMED", token_bytes] and
         int.from_bytes(body[15], "big") >= primary["block"].get("timestampMs", -1) and
         activation == [token_bytes, intent_id, b"BootstrapDeny"] and
         args[0] == intent_id and body[1] == context_bytes(c, "issuer_hex") and
         capture["tx"].get("sender") == c.get("issuer_address"),
         "registration token, association or consumed intent differs")
    return result({"token": token, "intent_id": intent_id.hex(),
                   "payload_digest": payload.hex(), "manager": a[4].hex(),
                   "status": "CONSUMED"})
