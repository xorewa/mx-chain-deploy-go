#!/usr/bin/env python3
"""Offline association of independently supplied D16 public receipts only."""
import argparse
import base64
import hashlib
import json
import sys
from pathlib import Path

from launch_startup_view import d16_role_log_handoff
from package.public_receipts import unique_object


PREFIX = b"DRWA_D16_QUALIFICATION_V1 "
FRESH_REQUESTS = {
    "fresh-ceb-request": ("fresh_ceb_disposition", "CEB"),
    "fresh-restriction-request": ("fresh_restriction_disposition", "restriction"),
    "fresh-inventory-request": ("fresh_inventory_disposition", "inventory"),
}


def read_public_input(path, expected_sha256, prefix):
    """Read an explicit public input, never a role log or discovered path."""
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError("public input unavailable")
    with path.open("rb") as stream:
        start = stream.read(len(prefix))
        if start != prefix:
            raise ValueError("not a narrowed public input")
        raw = start + stream.read()
    if hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise ValueError("public input digest differs")
    return raw


def native_public_payload(message):
    """The already-selected logger message, not a formatted log record."""
    if not message.startswith(PREFIX):
        raise ValueError("not a D16 public message")
    payload = message[len(PREFIX):]
    # The native message is Prefix + json.Marshal(Observation). When the
    # entitled owner retains PlainFormatter's exact separator, it is one
    # space, with the formatter's terminating LF if retained. Never strip
    # arbitrary text, find a prefix in a line, or scan multiple messages.
    if payload.endswith(b" \n"):
        payload = payload[:-2]
    elif payload.endswith(b" "):
        payload = payload[:-1]
    if (not payload.startswith(b"{") or not payload.endswith(b"}")
            or b"\n" in payload or b"\r" in payload):
        raise ValueError("not one narrowed native public observation")
    return payload


def operator_handoff(role, role_log_sha256, grant_summary, log_receipt, message, bound):
    summary = json.loads(grant_summary, object_pairs_hook=unique_object)
    issuance = summary["d16_role_grant_issuance"]
    if (issuance["schema"] != "drwa-d16-operator-grant-issuance-v1"
            or issuance["scope"] != "GRANT-ISSUANCE-ONLY"
            or any(issuance[name] is not False for name in (
                "native_grant_acceptance_established",
                "aggregate_output_origin_established", "qualification_claim"))):
        raise ValueError("not a qualification-only public grant summary")
    # The existing pure operator owner performs the association. The
    # separately native-bound receipt is passed unchanged, never generated here.
    return d16_role_log_handoff(issuance, role, role_log_sha256, log_receipt,
                               native_public_payload(message), bound)


def fresh_disposition_request(operation, manifest, manifest_sha256, native_identity,
                              grant_summary, log_receipt, observations):
    """Prepare native stdin only for the existing allowlisted public aggregate operations."""
    if operation not in {request[0] for request in FRESH_REQUESTS.values()}:
        raise ValueError("unsupported public fresh disposition")
    if hashlib.sha256(manifest).hexdigest() != manifest_sha256:
        raise ValueError("public manifest digest differs")
    selected = json.loads(manifest, object_pairs_hook=unique_object)
    subject = {"manifest_sha256": manifest_sha256,
               "native_package_sha256": native_identity,
               "node_commit": selected["node"]["commit"],
               "node_tree": selected["node"]["tree"],
               "deploy_commit": selected["frozen_operator"]["canonical_deploy_commit"]}
    roles = [row["id"] for row in selected["roles"]]
    if (selected["schema"] != "f3-sealed-localnet-manifest-v1"
            or selected["native_package_identity"]["sha256"] != native_identity
            or not roles or len(roles) != len(set(roles))):
        raise ValueError("selected public manifest identity unavailable")
    required = {(role, phase) for role in roles for phase in (
        "pre_genesis_original_store", "pre_genesis_account")}
    seen = set()
    payloads = []
    for role, log_sha256, message, bound in observations:
        associated = operator_handoff(role, log_sha256, grant_summary,
                                      log_receipt, message, bound)
        payload = native_public_payload(message)
        observation = json.loads(payload, object_pairs_hook=unique_object)
        coordinate = (role, observation["phase"])
        if (any(associated[key] != value for key, value in subject.items())
                or coordinate not in required or coordinate in seen):
            raise ValueError("public role/phase association differs")
        seen.add(coordinate)
        payloads.append(base64.b64encode(payload).decode("ascii"))
    if seen != required:
        raise ValueError("complete public role/phase associations unavailable")
    # The native tool owns the disposition and all count/root semantics.
    # This is a request, neither a native result nor an attribution claim.
    return {"operation": operation,
            "manifest_bytes_base64": base64.b64encode(manifest).decode("ascii"),
            "expected_manifest_sha256": manifest_sha256,
            "expected_native_identity": native_identity,
            "observations_bytes_base64": payloads}


def fresh_ceb_request(manifest, manifest_sha256, native_identity, grant_summary,
                      log_receipt, observations):
    """Preserve the existing CEB request helper and exact wire contract."""
    return fresh_disposition_request("fresh_ceb_disposition", manifest, manifest_sha256,
                                     native_identity, grant_summary, log_receipt, observations)


def fresh_disposition_main(argv, mode):
    operation, label = FRESH_REQUESTS[mode]
    parser = argparse.ArgumentParser(description=f"Prepare offline native fresh {label} request only")
    for name in ("manifest", "grant-summary", "public-role-log-receipt"):
        parser.add_argument("--" + name, required=True)
        parser.add_argument("--" + name + "-sha256", required=True)
    parser.add_argument("--expected-native-identity", required=True)
    parser.add_argument("--observation", action="append", nargs=6, required=True,
                        metavar=("ROLE", "LOG_SHA256", "PUBLIC_MESSAGE", "MESSAGE_SHA256",
                                 "BOUND_JSON", "BOUND_SHA256"))
    args = parser.parse_args(argv)
    try:
        manifest = read_public_input(args.manifest, args.manifest_sha256, b"")
        grant = read_public_input(args.grant_summary, args.grant_summary_sha256, b"{")
        logs = read_public_input(args.public_role_log_receipt, args.public_role_log_receipt_sha256, b"{")
        rows = ((role, log_sha, read_public_input(message, message_sha, PREFIX),
                 read_public_input(bound, bound_sha, b"{"))
                for role, log_sha, message, message_sha, bound, bound_sha in args.observation)
        request = fresh_disposition_request(operation, manifest, args.manifest_sha256,
                                            args.expected_native_identity, grant, logs, rows)
    except (AttributeError, IndexError, KeyError, OSError, TypeError, ValueError):
        parser.exit(1, f"D16 public fresh {label} request unavailable\n")
    print(json.dumps(request, sort_keys=True, indent=2))
    return 0


def fresh_ceb_main(argv):
    return fresh_disposition_main(argv, "fresh-ceb-request")


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == "fresh-ceb-request":
        return fresh_ceb_main(argv[1:])
    if argv and argv[0] in FRESH_REQUESTS:
        return fresh_disposition_main(argv[1:], argv[0])
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--role", required=True)
    parser.add_argument("--role-log-sha256", required=True,
                        help="digest from the supplied public role-log receipt; no log path")
    for name in ("grant-summary", "public-role-log-receipt", "logger-message",
                 "native-bound-observation"):
        parser.add_argument("--" + name, required=True)
        parser.add_argument("--" + name + "-sha256", required=True)
    args = parser.parse_args(argv)
    try:
        grant = read_public_input(args.grant_summary, args.grant_summary_sha256, b"{")
        logs = read_public_input(args.public_role_log_receipt, args.public_role_log_receipt_sha256, b"{")
        message = read_public_input(args.logger_message, args.logger_message_sha256, PREFIX)
        bound = read_public_input(args.native_bound_observation, args.native_bound_observation_sha256, b"{")
        handoff = operator_handoff(args.role, args.role_log_sha256, grant, logs, message, bound)
    except (AttributeError, IndexError, KeyError, OSError, TypeError, ValueError):
        # No paths or receipt contents are emitted on failure.
        parser.exit(1, "D16 public operator handoff unavailable\n")
    print(json.dumps(handoff, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
