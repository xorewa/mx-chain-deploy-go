"""In-process native Batch fixtures and one malformed/mismatched refusal per step."""
import base64
import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("op01_common", HERE / "op01-record-common.py")
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)


def tx(call, args, sender):
    return {"data": base64.b64encode((call + "@" + "@".join(x.hex() for x in args)).encode()).decode(),
            "sender": sender}


def native(key, value):
    return {"key": key.hex(), "value": value.hex(), "proof_verified": True,
            "block_info": {"hash": "ab" * 32, "rootHash": "cd" * 32, "nonce": 3},
            "block": {"timestampMs": 100}, "related": {}}


def wrapper(step, capture):
    run = subprocess.run([sys.executable, "-B", str(HERE / f"op01-{step}-record.py")],
                         input=json.dumps(capture), text=True, capture_output=True,
                         check=True, timeout=5)
    return json.loads(run.stdout)


class Records(unittest.TestCase):
    def setUp(self):
        self.domain, self.owner, self.issuer = b"domain", bytes([1]) * 32, bytes([2]) * 32
        self.programme, self.role = b"programme", b"REGISTER_TOKEN_ADMISSION"
        self.scope = r.frame(self.domain, self.owner, self.programme)
        self.owner_address, self.issuer_address = "scope-owner", "issuer"
        members = [bytes([i]) * 32 for i in range(3, 8)]
        self.authority_body = r.frame(b"DRWA/AUTHORITY_SET_VERSION/candidate1", b"set-id",
                                      (1).to_bytes(8, "big"), b"ED25519_M_OF_N",
                                      (3).to_bytes(8, "big"), r.frame(*members),
                                      r.frame(self.role, self.owner, self.programme), b"", b"")
        self.version_body = r.frame(self.scope, b"", self.authority_body)
        self.version_id = r.digest(self.domain, b"VERSION", self.scope, b"", self.authority_body)
        self.pointer_key = r.SCOPED + b"current@" + r.digest(
            self.domain, b"SCOPE", self.scope, b"REGISTER_TOKEN_ADMISSION")
        self.pointer = native(self.pointer_key, r.frame(self.scope, self.version_id))
        self.version = native(r.SCOPED + b"version@" + self.version_id, self.version_body)
        self.common_context = {"domain_hex": self.domain.hex(), "owner_hex": self.owner.hex(),
                               "programme_hex": self.programme.hex(),
                               "issuer_hex": self.issuer.hex(),
                               "admission_role_hex": self.role.hex(),
                               "owner_address": self.owner_address,
                               "issuer_address": self.issuer_address}

    def test_01a_head_and_wrong_version(self):
        c = {"tx": tx("DRWAEnrolProgrammeAuthorities", [self.programme, b"a", b"b", b"c"],
                      self.owner_address), "record_context": self.common_context,
             "native_record": copy.deepcopy(self.pointer)}
        c["native_record"]["related"] = {"version": copy.deepcopy(self.version)}
        self.assertEqual(r.decode_01a(c)["record"]["version_id"], self.version_id.hex())
        self.assertEqual(wrapper("01a", c)["record"]["version_id"], self.version_id.hex())
        c["native_record"]["related"]["version"]["value"] = r.frame(
            self.scope, b"", self.authority_body + b"x").hex()
        with self.assertRaisesRegex(ValueError, "VERSION identity"):
            r.decode_01a(c)

    def test_01b_decision_and_wrong_current_head(self):
        version, commitment, until = b"v1", b"commitment", (1000).to_bytes(8, "big")
        key = r.SCOPED + b"decision@" + r.digest(self.domain, b"DECISION",
                                                  self.scope, self.issuer, version)
        decision = native(key, r.frame(self.scope, self.issuer, version, commitment,
                                       self.version_id, until))
        decision["related"] = {"head": copy.deepcopy(self.pointer),
                               "version": copy.deepcopy(self.version),
                               "standing": native(r.SCOPED + b"standing@" +
                                                  r.digest(self.domain, b"STANDING", self.scope,
                                                           self.issuer), bytes(8))}
        c = {"tx": tx("DRWAAdmitIssuer", [self.owner, self.programme, version,
                                         commitment, until, b"proof"], self.issuer_address),
             "record_context": self.common_context, "native_record": decision}
        self.assertEqual(r.decode_01b(c)["record"]["authority_version"], self.version_id.hex())
        self.assertEqual(wrapper("01b", c)["record"]["authority_version"], self.version_id.hex())
        stale = copy.deepcopy(c)
        stale["native_record"]["block"]["timestampMs"] = 1001
        with self.assertRaisesRegex(ValueError, "expiry differs"):
            r.decode_01b(stale)
        withdrawn = copy.deepcopy(c)
        withdrawn["native_record"]["related"]["standing"]["value"] = (1).to_bytes(8, "big").hex()
        with self.assertRaisesRegex(ValueError, "standing differs"):
            r.decode_01b(withdrawn)
        c["native_record"]["related"]["head"]["value"] = r.frame(
            self.scope, bytes([9]) * 32).hex()
        with self.assertRaisesRegex(ValueError, "VERSION identity|pointer differs"):
            r.decode_01b(c)

    def intent(self):
        body = r.frame(self.domain, self.issuer, self.programme, b"nonce", b"FungibleESDT",
                       b"profile", b"name", b"ticker", b"property", b"schema",
                       b"decision", r.frame(b"authority"), r.frame(bytes([4]) * 32),
                       b"burn-and-retire", b"network", (1000).to_bytes(8, "big"))
        _, payload, ident = r.intent_identity(body)
        return body, payload, ident

    def test_01c_open_intent_and_wrong_status(self):
        body, _, ident = self.intent()
        record = native(r.REG + b"intent@" + ident, r.frame(body, b"OPEN", b""))
        c = {"tx": tx("DRWARegisterBootstrapIntent", [body, b"proof"],
                      self.issuer_address), "record_context": self.common_context,
             "native_record": record}
        self.assertEqual(r.decode_01c(c)["record"]["intent_id"], ident.hex())
        self.assertEqual(wrapper("01c", c)["record"]["intent_id"], ident.hex())
        foreign = copy.deepcopy(c)
        foreign["record_context"]["programme_hex"] = (b"foreign programme").hex()
        with self.assertRaisesRegex(ValueError, "issuer differs"):
            r.decode_01c(foreign)
        c["native_record"]["value"] = r.frame(body, b"CANCELLED", b"").hex()
        with self.assertRaisesRegex(ValueError, "status"):
            r.decode_01c(c)

    def test_01d_association_and_foreign_token(self):
        body, payload, ident = self.intent()
        token = b"TOKEN-a45040"
        manager = bytes([3]) * 32
        association = native(r.REG + b"token@" + token,
                             r.frame(token, ident, payload, body, manager))
        association["related"] = {"intent": native(r.REG + b"intent@" + ident,
                                                   r.frame(body, b"CONSUMED", token)),
                                  "activation": native(r.REG + b"activation@" + token,
                                                       r.frame(token, ident, b"BootstrapDeny"))}
        c = {"tx": tx("DRWARegisterToken", [ident, b"type", b"proof"],
                      self.issuer_address),
             "record_context": {**self.common_context, "token": token.decode()},
             "native_record": association}
        self.assertEqual(r.decode_01d(c)["record"]["status"], "CONSUMED")
        self.assertEqual(wrapper("01d", c)["record"]["status"], "CONSUMED")
        c["native_record"]["related"]["intent"]["value"] = r.frame(
            body, b"CONSUMED", b"TOKEN-bbbbbb").hex()
        with self.assertRaisesRegex(ValueError, "consumed intent"):
            r.decode_01d(c)


if __name__ == "__main__":
    unittest.main()
