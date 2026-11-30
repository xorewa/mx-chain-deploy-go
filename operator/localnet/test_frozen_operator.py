"""Offline source and manifest tests; never execute the operator or a network."""

import ast
import hashlib
import json
import shutil
import tempfile
import unittest
from pathlib import Path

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
        checker = next(n.value.value for n in tree.body if isinstance(n, ast.Assign)
                       and isinstance(n.targets[0], ast.Name) and n.targets[0].id == "CHECKER")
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
