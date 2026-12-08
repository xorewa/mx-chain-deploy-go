"""Offline source and manifest tests; never execute the operator or a network."""

import ast
import base64
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from launch_startup_view import (d16_role_grant_issuance, d16_role_log_handoff,
                                 private_lifecycle_source, publish_private_source_manifest)

from frozen_operator_manifest import (
    DIRECTORY,
    MEMBERS,
    record_frozen_operator,
    verify_frozen_operator,
)

SOURCE = Path(__file__).resolve().parent
COMMIT = "0123456789abcdef0123456789abcdef01234567"


class FrozenOperatorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.package = Path(self.tmp.name) / "package with spaces"
        self.operator = self.package / DIRECTORY
        self.operator.mkdir(parents=True)
        self.manifest = self.package / "manifest.json"
        for name in MEMBERS:
            shutil.copy2(SOURCE / name, self.operator / name)

    def write_manifest(self, record):
        # Existing package data stays separate; the operator record is additive.
        self.manifest.write_text(json.dumps({
            "member_count": 1,
            "members": {"node/config/example.json": {"sha256": "0" * 64}},
            "frozen_operator": record,
        }), encoding="utf-8")

    def test_private_lifecycle_source_is_scoped_to_exact_sealed_runtime(self):
        root = self.package.parent
        script = root / "runner-source/scripts/drwa-localnet-admin-ack-only.mjs"
        script.parent.mkdir(parents=True)
        script.write_text("// fixed ordinary unit fixture")
        runtime = root / "runner-node.txt"
        runtime.write_text(str(Path("/usr/bin/python3").resolve()) + "\n")
        supervisor = root / "lifecycle-proof.py"
        supervisor.write_text("# ordinary unit fixture")
        index = root / "lifecycle-runtime.sha256"
        index.write_text("".join(hashlib.sha256(f.read_bytes()).hexdigest() + "  " +
                                 str(f.relative_to(root)) + "\n" for f in (script, runtime, supervisor)))
        manifest = root / "manifest.json"
        man = {"package_root": str(self.package), "lifecycle_runtime_sha256": hashlib.sha256(index.read_bytes()).hexdigest()}
        manifest.write_text(json.dumps(man))
        digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
        self.assertIsNone(private_lifecycle_source(man, manifest, digest, "preflight"))
        self.assertIsNone(private_lifecycle_source({"package_root": str(self.package)}, manifest, digest, "session"))
        source = private_lifecycle_source(man, manifest, digest, "session")
        self.assertEqual(source["script"], str(script))
        self.assertEqual(source["command_sha256"], hashlib.sha256(script.read_bytes()).hexdigest())
        admission = root / "admission"
        admission.mkdir()
        publish_private_source_manifest(admission, manifest, digest)
        self.assertEqual(json.loads((admission / "manifest.json").read_text()),
                         {"path": str(manifest), "sha256": digest})
        with self.assertRaises(FileExistsError):
            publish_private_source_manifest(admission, manifest, digest)
        # F34-04: the runtime list is complete records only: without its final newline it is refused, even sealed.
        complete = index.read_bytes()
        for cut in (complete[:-1], complete + b"\n", complete.replace(b"  ", b" ", 1)):
            index.write_bytes(cut)
            sealed = dict(man, lifecycle_runtime_sha256=hashlib.sha256(cut).hexdigest())
            with self.subTest(cut=cut[-20:]), self.assertRaisesRegex(ValueError, "runtime entry is invalid"):
                private_lifecycle_source(sealed, manifest, digest, "session")
        index.write_bytes(complete)
        # Missing actual runtime is an ordinary unavailable dependency.
        script.unlink()
        with self.assertRaises((FileNotFoundError, ValueError)):
            private_lifecycle_source(man, manifest, digest, "session")

    def d16_issuance_fixture(self):
        # Inert owner facts, never a deployment, process, admission or native observation.
        root = "/synthetic/package"
        binary = {"sha256": "1" * 64, "bytes": 11}
        source = {"commit": "2" * 40, "tree": "3" * 40}
        facts = {"startup_record_sha256": "4" * 64, "identity_sha256": "5" * 64,
                 "chain_id": "synthetic"}
        man = {"package_root": root, "node": source,
               "native_package_identity": {"sha256": "6" * 64},
               "frozen_operator": {"canonical_deploy_commit": "7" * 40},
               "members": {"node/node": binary,
                           "node/config/drwa-startup-record.json": {
                               "sha256": facts["startup_record_sha256"], "bytes": 20}},
               "roles": [],
               "node_build_selection": {"build_tag": "drwa_d16_qualification",
                                        "scope": "QUALIFICATION-ONLY-NOT-ADMITTED",
                                        "node": source, "executable": binary}}
        roles, record, issued = [], {"Roles": []}, {}
        for role, kind, digit in (("validator1", "validator", "8"), ("observer2", "observer", "9")):
            wd = root + "/node_working_dirs/" + role
            db = wd + "/db/synthetic"
            relative = "node/config/config_" + kind + ".toml"
            path = root + "/" + relative
            roles.append({"id": role, "working_directory": wd, "database": db,
                          "writer_leaves": [wd + "/logs"]})
            man["roles"].append({"id": role,
                                 "argv": ["./node", "-log-save", "-working-directory", wd, "-config", path],
                                 "writer_leaves": ["logs"]})
            main = {"Path": path, "SHA256": digit * 64, "Bytes": 30}
            record["Roles"].append({"WorkingDirectory": wd, "MainConfig": main})
            man["members"][relative] = {"sha256": main["SHA256"], "bytes": main["Bytes"]}
            grant = {"role": role, "backing_path": db,
                     "startup_record_sha256": facts["startup_record_sha256"],
                     "deployment_identity_sha256": facts["identity_sha256"],
                     "chain_id": facts["chain_id"],
                     "subject": {"pid": 123, "private_fixture": "not public"}}
            raw = (json.dumps(grant, indent=2) + "\n").encode()
            issued[role] = {"host_pid": 321, "grant": grant, "bytes": len(raw)}
        return man, "a" * 64, facts, roles, record, issued

    def test_d16_role_grant_issuance_uses_existing_publisher_result_only(self):
        man, digest, facts, roles, record, issued = self.d16_issuance_fixture()
        source = man["node"]
        result = d16_role_grant_issuance(man, digest, "session", facts, roles, record, issued)
        self.assertEqual(result, {
            "schema": "drwa-d16-operator-grant-issuance-v1",
            "scope": "GRANT-ISSUANCE-ONLY",
            "status": "PUBLISHED-GRANT-ROSTER",
            "native_grant_acceptance_established": False,
            "aggregate_output_origin_established": False,
            "qualification_claim": False,
            "manifest_sha256": digest, "native_package_sha256": "6" * 64,
            "node": source, "deploy_commit": "7" * 40,
            "selected_release_binary_sha256": "1" * 64, "published_grant_count": 2,
            "role_grants": [
                {"role": role, "startup_record_sha256": "4" * 64,
                 "selected_main_config_sha256": digit * 64,
                 "selected_release_binary_sha256": "1" * 64,
                 "role_log_selection": {"sink": "native-role-file-logger",
                                        "selected_role_log_leaf": "node_working_dirs/" + role + "/logs"},
                 "publisher_grant_sha256": hashlib.sha256(
                     (json.dumps(issued[role]["grant"], indent=2) + "\n").encode()).hexdigest()}
                for role, digit in (("observer2", "9"), ("validator1", "8"))]})
        partial = d16_role_grant_issuance(man, digest, "session", facts, roles, record,
                                          {"validator1": issued["validator1"]})
        self.assertEqual((partial["published_grant_count"], partial["role_grants"]),
                         (1, result["role_grants"][1:]))
        empty = d16_role_grant_issuance(man, digest, "session", facts, roles, record, {})
        self.assertEqual((empty["published_grant_count"], empty["role_grants"]), (0, []))
        self.assertFalse(empty["aggregate_output_origin_established"])
        unavailable = d16_role_grant_issuance(man, digest, "session", facts, roles, record, None)
        self.assertEqual((unavailable["status"], unavailable["published_grant_count"],
                          unavailable["role_grants"]), ("UNAVAILABLE", None, None))
        self.assertEqual(unavailable["manifest_sha256"], digest)
        self.assertFalse(unavailable["qualification_claim"])
        self.assertIsNone(d16_role_grant_issuance(man, digest, "diagnose", facts, roles, record, issued))
        ordinary = {k: v for k, v in man.items() if k != "node_build_selection"}
        self.assertIsNone(d16_role_grant_issuance(ordinary, digest, "session", facts, roles, record, issued))
        # An otherwise valid role with the ordinary no-log selection still has
        # its grant issuance, but no selected file-log leaf.
        man["roles"][0]["argv"].remove("-log-save")
        no_log = d16_role_grant_issuance(man, digest, "session", facts, roles, record, issued)
        self.assertEqual(no_log["published_grant_count"], 2)
        self.assertIsNone(no_log["role_grants"][1]["role_log_selection"])

    def d16_public_handoff_fixture(self):
        man, digest, facts, roles, record, issued = self.d16_issuance_fixture()
        issuer = d16_role_grant_issuance(man, digest, "session", facts, roles, record, issued)
        log_receipt = {"manifest_sha256": digest, "native_identity": "6" * 64,
                       "sources": {"node": "2" * 40, "builder": "7" * 40},
                       "issued_role_count": 2,
                       "role_log_sha256": {"observer2": ["b" * 64], "validator1": ["c" * 64]}}
        log_raw = json.dumps(log_receipt).encode()
        # Synthetic public data only, never a log read or native state observation.
        observation = {"schema": "drwa-d16-native-owner-qualification-v1",
                       "phase": "pre_genesis_original_store", "observed_unix_ms": 123,
                       "binding": {"role": "observer2", "startup_record_sha256": "4" * 64,
                                   "main_config_sha256": "9" * 64, "release_binary_sha256": "1" * 64},
                       "original_directory_entries": {"availability": "observed", "count": 0, "present": False},
                       "classes": {name: {"availability": "unavailable", "count": None, "present": None}
                                   for name in ("intents", "CEBs", "authority_versions_and_threshold_effectivity",
                                                "immutable_creation_properties", "pending_work", "restrictions",
                                                "ACKs", "replay", "parser_references", "continuation_entitlements")}}
        native_raw = json.dumps(observation, separators=(",", ":")).encode()
        subject = {"manifest_sha256": digest, "native_package_sha256": "6" * 64,
                   "node_commit": "2" * 40, "node_tree": "3" * 40, "deploy_commit": "7" * 40}
        bound_raw = json.dumps({**subject, "observation": observation}, sort_keys=True).encode()
        grant = issuer["role_grants"][0]
        expected = {
            "schema": "drwa-d16-operator-role-log-handoff-v1",
            "scope": "PUBLIC-AGGREGATE-ASSOCIATION-ONLY",
            **subject, "role": "observer2", "role_log_selection": grant["role_log_selection"],
            "publisher_grant_sha256": grant["publisher_grant_sha256"],
            "public_role_log_receipt_sha256": hashlib.sha256(log_raw).hexdigest(),
            "declared_role_log_sha256": "b" * 64,
            "native_public_observation_sha256": hashlib.sha256(native_raw).hexdigest(),
            "bound_observation_sha256": hashlib.sha256(bound_raw).hexdigest(),
            "native_grant_acceptance_established": False,
            "aggregate_output_origin_established": False, "qualification_claim": False}
        return issuer, log_raw, native_raw, bound_raw, expected

    def test_d16_public_role_log_handoff_binds_exact_inert_owner_bytes_without_origin_claim(self):
        issuer, log_raw, native_raw, bound_raw, expected = self.d16_public_handoff_fixture()
        got = d16_role_log_handoff(issuer, "observer2", "b" * 64, log_raw, native_raw, bound_raw)
        self.assertEqual(got, expected)

    def test_d16_offline_cli_uses_exact_public_inputs_and_plain_formatter_separator(self):
        issuer, log_raw, native_raw, bound_raw, expected = self.d16_public_handoff_fixture()
        # This independently declared native binder-shaped fixture is not a
        # native tool result. Actual cross-owner checks are separate.
        grant = json.dumps({"d16_role_grant_issuance": issuer}).encode()
        script = SOURCE / "d16_public_role_log_handoff.py"
        for index, suffix in enumerate((b"", b" ", b" \n")):
            with self.subTest(suffix=suffix):
                message = b"DRWA_D16_QUALIFICATION_V1 " + native_raw + suffix
                args = [sys.executable, str(script), "--role", "observer2", "--role-log-sha256", "b" * 64]
                for name, raw in (("grant-summary", grant), ("public-role-log-receipt", log_raw),
                                  ("logger-message", message), ("native-bound-observation", bound_raw)):
                    path = Path(self.tmp.name) / (str(index) + "-" + name)
                    path.write_bytes(raw)
                    args += ["--" + name, str(path), "--" + name + "-sha256", hashlib.sha256(raw).hexdigest()]
                completed = subprocess.run(args, capture_output=True)
                self.assertEqual(completed.returncode, 0, completed.stderr)
                self.assertEqual(completed.stderr, b"")
                self.assertEqual(json.loads(completed.stdout), expected)
                self.assertEqual(completed.stdout, (json.dumps(expected, sort_keys=True, indent=2) + "\n").encode())

    def test_d16_fresh_ceb_request_preserves_complete_public_role_phase_bytes(self):
        self.assert_d16_complete_public_request("fresh-ceb-request", "fresh_ceb_disposition")

    def test_d16_original_ownership_public_transport_preserves_additive_native_fields(self):
        # Actual detached synthetic native hook output (Node b2c4ac5).
        # Only its binding is adapted to this independent test's manifest;
        # the native owner declaration and unknowns must remain untouched.
        fixture = json.loads((SOURCE / "testdata/d16_original_ownership.synthetic.json").read_bytes())
        self.assertEqual(len(fixture["original_ownership"]["origins"]), 6)
        self.assertEqual(len(fixture["original_ownership"]["classes"]), 10)
        for name in ("authority_versions_and_threshold_effectivity", "pending_work",
                     "replay", "parser_references", "continuation_entitlements"):
            row = fixture["classes"][name]
            self.assertEqual((row["availability"], row["count"], row["present"]),
                             ("unavailable", None, None))
        self.assert_d16_complete_public_request("fresh-inventory-request",
                                                "fresh_inventory_disposition", fixture)

    def assert_d16_complete_public_request(self, mode, operation, owner_fixture=None):
        # This is request assembly only; synthetic binder-shaped rows are not
        # native evidence. The native tool owns the actual disposition.
        man, _, facts, roles, record, issued = self.d16_issuance_fixture()
        man["schema"] = "f3-sealed-localnet-manifest-v1"
        manifest = ("  " + json.dumps(man, indent=2) + "\n").encode()
        digest = hashlib.sha256(manifest).hexdigest()
        issuer = d16_role_grant_issuance(man, digest, "session", facts, roles, record, issued)
        grant_summary = json.dumps({"d16_role_grant_issuance": issuer}).encode()
        native = man["native_package_identity"]["sha256"]
        logs = {"manifest_sha256": digest, "native_identity": native,
                "sources": {"node": man["node"]["commit"],
                            "builder": issuer["deploy_commit"]},
                "issued_role_count": 2,
                "role_log_sha256": {"observer2": ["b" * 64], "validator1": ["c" * 64]}}
        args = [sys.executable, str(SOURCE / "d16_public_role_log_handoff.py"),
                mode, "--expected-native-identity", native]

        def supplied(name, raw):
            p = Path(self.tmp.name) / name
            p.write_bytes(raw)
            return str(p), hashlib.sha256(raw).hexdigest()

        for name, raw in (("manifest", manifest), ("grant-summary", grant_summary),
                          ("public-role-log-receipt", json.dumps(logs).encode())):
            path, sha = supplied(name, raw)
            args += ["--" + name, path, "--" + name + "-sha256", sha]
        expected = []
        owner_used = False
        for entry in reversed(issuer["role_grants"]):
            role = entry["role"]
            for phase in ("pre_genesis_account", "pre_genesis_original_store"):
                observation = {"schema": "drwa-d16-native-owner-qualification-v1",
                               "phase": phase, "observed_unix_ms": 123,
                               "binding": {"role": role,
                                           "startup_record_sha256": entry["startup_record_sha256"],
                                           "main_config_sha256": entry["selected_main_config_sha256"],
                                           "release_binary_sha256": entry["selected_release_binary_sha256"]}}
                use_owner = (owner_fixture is not None
                             and role == owner_fixture["binding"]["role"]
                             and phase == owner_fixture["phase"])
                if use_owner:
                    self.assertFalse(owner_used)
                    owner_used = True
                    observation = dict(owner_fixture, binding=observation["binding"])
                payload = json.dumps(observation, separators=(", ", ": ")).encode()
                bound = json.dumps({"manifest_sha256": digest, "native_package_sha256": native,
                                    "node_commit": man["node"]["commit"], "node_tree": man["node"]["tree"],
                                    "deploy_commit": issuer["deploy_commit"],
                                    "observation": observation}).encode()
                m = supplied(role + phase + "-message", b"DRWA_D16_QUALIFICATION_V1 " + payload + b" \n")
                b = supplied(role + phase + "-bound", bound)
                args += ["--observation", role, logs["role_log_sha256"][role][0], *m, *b]
                expected.append(base64.b64encode(payload).decode("ascii"))
                if use_owner:
                    handoff = d16_role_log_handoff(issuer, role, logs["role_log_sha256"][role][0],
                                                   json.dumps(logs).encode(), payload, bound)
                    self.assertEqual(handoff["native_public_observation_sha256"],
                                     hashlib.sha256(payload).hexdigest())
                    self.assertEqual(handoff["bound_observation_sha256"], b[1])
                    self.assertEqual(handoff["manifest_sha256"], digest)
                    self.assertEqual(handoff["role"], role)
                    self.assertFalse(handoff["aggregate_output_origin_established"])
        self.assertEqual(owner_used, owner_fixture is not None)
        completed = subprocess.run(args, capture_output=True)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stderr, b"")
        self.assertEqual(json.loads(completed.stdout), {
            "operation": operation,
            "manifest_bytes_base64": base64.b64encode(manifest).decode("ascii"),
            "expected_manifest_sha256": digest, "expected_native_identity": native,
            "observations_bytes_base64": expected})

    def test_source_compiles_and_paths_relocate(self):
        source = (SOURCE / "launch_startup_view.py").read_text(encoding="utf-8")
        compile(source, "launch_startup_view.py", "exec")
        tree = ast.parse(source)
        expected = {
            "NODE_RUNTIME": "inputs/node-runtime/bin/node",
            "SDK_CHECKOUT": "inputs/sdk",
            "SDK_DRIVER": "sdk_read_l8.cjs",
            "PLATFORM_ROOT": "inputs/platform",
        }
        allowed = set(expected) | {"OPERATOR_ROOT"}
        selected = [
            n for n in tree.body
            if isinstance(n, ast.Assign) and isinstance(n.targets[0], ast.Name)
            and n.targets[0].id in allowed
        ]
        trusted = ast.parse("""
OPERATOR_ROOT = Path(__file__).resolve().parent
NODE_RUNTIME = str(OPERATOR_ROOT / "inputs" / "node-runtime" / "bin" / "node")
SDK_CHECKOUT = str(OPERATOR_ROOT / "inputs" / "sdk")
SDK_DRIVER = str(Path(__file__).resolve().parent / "sdk_read_l8.cjs")
PLATFORM_ROOT = str(OPERATOR_ROOT / "inputs" / "platform")
""").body
        self.assertEqual([ast.dump(n) for n in selected], [ast.dump(n) for n in trusted])
        for root in (self.operator, Path(self.tmp.name) / "second location"):
            root.mkdir(exist_ok=True)
            script = root / "launch_startup_view.py"
            scope = {"Path": Path, "__file__": str(script)}
            # Evaluate only the five selected path assignments, never the module.
            for item in trusted:
                exec(compile(ast.Module(body=[item], type_ignores=[]),
                             "<path bindings>", "exec"), scope)
            self.assertEqual(scope["OPERATOR_ROOT"], root.resolve())
            for name, relative in expected.items():
                self.assertEqual(Path(scope[name]), root.resolve() / relative)

    def test_linux_mountinfo_path_representation(self):
        # Pure text fixtures only: neither module nor stand-in is executed.
        import re
        tree = ast.parse((SOURCE / "launch_startup_view.py").read_text(encoding="utf-8"))
        # CHECKER is STRICT_PROC + its own text (F34-04): both literals, read from the source, never executed.
        literals = {n.targets[0].id: n.value for n in tree.body if isinstance(n, ast.Assign)
                    and isinstance(n.targets[0], ast.Name) and n.targets[0].id in ("STRICT_PROC", "CHECKER")}
        joined = literals["CHECKER"]
        self.assertIsInstance(joined, ast.BinOp)
        self.assertEqual((joined.left.id, type(joined.op)), ("STRICT_PROC", ast.Add))
        checker = literals["STRICT_PROC"].value + joined.right.value
        def helper(t):
            return next(n for n in t.body if isinstance(n, ast.FunctionDef)
                        and n.name == "mountinfo_path")
        host, inside = helper(tree), helper(ast.parse(checker))
        self.assertEqual(ast.dump(host), ast.dump(inside))
        for node in (host, inside):
            scope = {"re": re}
            exec(compile(ast.Module(body=[node], type_ignores=[]), "<mountinfo text helper>", "exec"), scope)
            decode = scope["mountinfo_path"]
            with self.subTest(consumer=node.lineno):
                self.assertEqual(decode("/plain/localnet"), "/plain/localnet")
                self.assertEqual(decode(r"/package\040with\040spaces"), "/package with spaces")
                self.assertEqual(decode(r"/tab\011directory"), "/tab\tdirectory")
                self.assertEqual(decode(r"/line\012directory"), "/line\ndirectory")
                self.assertEqual(decode(r"/back\134slash"), r"/back\slash")
                self.assertEqual(decode(r"/literal\134040"), r"/literal\040")

    def test_record_is_source_bound_and_package_relative(self):
        record = record_frozen_operator(COMMIT, SOURCE, self.manifest)
        self.assertEqual(record["canonical_deploy_commit"], COMMIT)
        self.assertEqual(record["directory"], DIRECTORY)
        self.assertEqual(set(record["members"]), set(MEMBERS))
        for name in MEMBERS:
            data = (SOURCE / name).read_bytes()
            self.assertEqual(record["members"][name],
                             {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)})
        self.write_manifest(record)
        self.assertEqual(verify_frozen_operator(self.manifest), record)
        relocated = self.package.rename(Path(self.tmp.name) / "relocated package")
        self.assertEqual(verify_frozen_operator(relocated / self.manifest.name), record)

    def test_record_rejects_different_source_copy(self):
        (self.operator / "README.md").write_text("different operator procedure")
        with self.assertRaisesRegex(ValueError, "differs from selected source"):
            record_frozen_operator(COMMIT, SOURCE, self.manifest)

    def test_verify_reports_ordinary_missing_member(self):
        record = record_frozen_operator(COMMIT, SOURCE, self.manifest)
        self.write_manifest(record)
        (self.operator / "sdk_read_l8.cjs").unlink()
        with self.assertRaisesRegex(ValueError, "missing or non-regular"):
            verify_frozen_operator(self.manifest)

    def test_record_requires_full_deploy_identity(self):
        with self.assertRaisesRegex(ValueError, "full canonical deploy commit"):
            record_frozen_operator("0123", SOURCE, self.manifest)

    def test_verify_reports_missing_manifest_record(self):
        self.manifest.write_text(json.dumps({"members": {}}))
        with self.assertRaisesRegex(ValueError, "frozen operator manifest record"):
            verify_frozen_operator(self.manifest)

    def test_verify_reports_incomplete_inventory(self):
        record = record_frozen_operator(COMMIT, SOURCE, self.manifest)
        del record["members"]["README.md"]
        self.write_manifest(record)
        with self.assertRaisesRegex(ValueError, "member inventory"):
            verify_frozen_operator(self.manifest)

    def test_verify_reports_invalid_metadata(self):
        record = record_frozen_operator(COMMIT, SOURCE, self.manifest)
        del record["members"]["README.md"]["bytes"]
        self.write_manifest(record)
        with self.assertRaisesRegex(ValueError, "member metadata"):
            verify_frozen_operator(self.manifest)

    def test_verify_reports_missing_operator_directory(self):
        record = record_frozen_operator(COMMIT, SOURCE, self.manifest)
        self.write_manifest(record)
        self.operator.rename(self.package / "previous operator")
        with self.assertRaisesRegex(ValueError, "frozen operator directory"):
            verify_frozen_operator(self.manifest)

    def test_verify_requires_manifest_object(self):
        self.manifest.write_text("[]")
        with self.assertRaisesRegex(ValueError, "invalid package manifest"):
            verify_frozen_operator(self.manifest)

    def test_verify_reports_ordinary_digest_mismatch(self):
        record = record_frozen_operator(COMMIT, SOURCE, self.manifest)
        self.write_manifest(record)
        with (self.operator / "README.md").open("ab") as member:
            member.write(b"\n")
        with self.assertRaisesRegex(ValueError, "member mismatch"):
            verify_frozen_operator(self.manifest)


if __name__ == "__main__":
    unittest.main()
