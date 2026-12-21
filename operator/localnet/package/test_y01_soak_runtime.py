import importlib.util
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import shutil
import tempfile
import unittest

PATH = Path(__file__).with_name("y01_soak_runtime.py")
SPEC = importlib.util.spec_from_file_location("y01_soak_runtime", PATH)
RUNTIME = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RUNTIME)


class SoakRuntime(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "manifest.json").write_text(json.dumps({"frozen": True}))
        (self.root / "local-overrides.sh").write_text("export LOCALNET_MAX_SECONDS=600\n")

    def sealed(self):
        digest = RUNTIME.create(self.root)
        self.assertEqual(RUNTIME.verify(self.root, digest)["seconds"], 21279)
        self.assertEqual((self.root / "local-overrides.sh").read_text(),
                         "export LOCALNET_MAX_SECONDS=600\n")
        return digest

    def test_separate_profile_preserves_ordinary_and_refuses_rebuild(self):
        self.sealed()
        with self.assertRaises(ValueError):
            RUNTIME.create(self.root)

    def test_cap_plus_one_and_ordinary_profile_change_refuse(self):
        with self.assertRaises(ValueError):
            RUNTIME.create(self.root, 21280)
        with self.assertRaises(ValueError):
            RUNTIME.create(self.root, 4471)
        (self.root / "local-overrides.sh").write_text("export LOCALNET_MAX_SECONDS=601\n")
        with self.assertRaises(ValueError):
            RUNTIME.create(self.root)

    def test_every_sealed_member_refuses_tamper(self):
        for name in ("manifest.json", "local-overrides.sh", "soak/runtime-seconds", "soak/runtime-scope",
                     "soak/local-overrides.sh", "soak/profile.json"):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                (root / "manifest.json").write_text("{}\n")
                (root / "local-overrides.sh").write_text("export LOCALNET_MAX_SECONDS=600\n")
                digest = RUNTIME.create(root)
                path = root / name
                path.write_bytes(path.read_bytes() + b"tampered\n")
                with self.assertRaises((ValueError, json.JSONDecodeError)):
                    RUNTIME.verify(root, digest)

    def test_missing_digest_and_extra_member_refuse(self):
        digest = self.sealed()
        for absent in (None, "", "a" * 64):
            with self.subTest(absent=absent), self.assertRaises(ValueError):
                RUNTIME.verify(self.root, absent)
        (self.root / "soak/extra").write_text("extra")
        with self.assertRaises(ValueError):
            RUNTIME.verify(self.root, digest)


class SealedAssembly(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.package = self.root / "package"
        self.package.mkdir()
        self.base = "export NATIVE_CONFIG_PREFLIGHT=1\nexport LOCALNET_MAX_SECONDS=600\n"

    def seal(self):
        text = RUNTIME.prepare_package_overrides(self.package, self.base)
        (self.package / "local-overrides.sh").write_text(text)
        members = {}
        for name in ("local-overrides.sh", "soak/runtime-seconds", "soak/runtime-scope"):
            content = (self.package / name).read_bytes()
            members[name] = {"sha256": RUNTIME.digest(content), "bytes": len(content)}
        selection = RUNTIME.validate_sealed_selection(self.package, members)
        record = {"schema": "f3-sealed-localnet-manifest-v1",
                  "package_root": str(self.package), "members": members,
                  "y01_soak_runtime": selection}
        raw = json.dumps(record, sort_keys=True).encode()
        (self.root / "manifest.json").write_bytes(raw)
        return RUNTIME.digest(raw)

    def test_preseal_profile_binds_native_manifest(self):
        sha = self.seal()
        self.assertEqual(RUNTIME.verify_sealed_assembly(self.root, sha)["seconds"], 21279)
        self.assertEqual((self.package / "soak/runtime-seconds").read_bytes(), b"21279\n")
        self.assertIn("export LOCALNET_RUNTIME_PROFILE=soak\n",
                      (self.package / "local-overrides.sh").read_text())
        self.assertIn("export LOCALNET_RUNTIME_SCOPE_SHA256=" +
                      RUNTIME.digest(b"soak\n"),
                      (self.package / "local-overrides.sh").read_text())

    def test_public_relative_manifest_resolves_only_after_resolver_pin(self):
        self.seal()
        source = PATH.parent.parent / 'public_manifest_paths.py'
        shutil.copy2(source, self.root / 'public_manifest_paths.py')
        spec = importlib.util.spec_from_file_location('soak_fixture_public_paths', source)
        paths = importlib.util.module_from_spec(spec); spec.loader.exec_module(paths)
        record = json.loads((self.root / 'manifest.json').read_bytes())
        record['public_path_resolver_sha256'] = hashlib.sha256(source.read_bytes()).hexdigest()
        public = paths.public_manifest(record, self.root)
        (self.root / 'manifest.json').write_text(json.dumps(public))
        digest = RUNTIME.digest((self.root / 'manifest.json').read_bytes())
        self.assertEqual(RUNTIME.verify_sealed_assembly(self.root, digest)['seconds'], 21279)
        public['public_path_resolver_sha256'] = '0' * 64
        (self.root / 'manifest.json').write_text(json.dumps(public))
        digest = RUNTIME.digest((self.root / 'manifest.json').read_bytes())
        with self.assertRaisesRegex(ValueError, 'resolver differs'):
            RUNTIME.verify_sealed_assembly(self.root, digest)

    def test_scope_member_symlink_and_override_census_refuse(self):
        self.seal()
        manifest = json.loads((self.root / 'manifest.json').read_bytes())
        members = manifest['members']
        with self.assertRaisesRegex(ValueError, 'soak member seal differs'):
            RUNTIME.validate_sealed_selection(self.package,
                {k: v for k, v in members.items() if k != 'soak/runtime-scope'})
        scope = self.package / 'soak/runtime-scope'
        content = scope.read_bytes()
        scope.unlink()
        outside = self.root / 'same-scope'
        outside.write_bytes(content)
        scope.symlink_to(outside)
        with self.assertRaisesRegex(ValueError, 'soak selection missing or symlink'):
            RUNTIME.validate_sealed_selection(self.package, members)
        scope.unlink(); scope.write_bytes(content)
        override = self.package / 'local-overrides.sh'
        override.write_text(override.read_text() +
            'export LOCALNET_RUNTIME_SCOPE_FILE=/another/scope\n')
        changed = dict(members)
        changed['local-overrides.sh'] = {'sha256': RUNTIME.digest(override.read_bytes()),
                                         'bytes': override.stat().st_size}
        with self.assertRaisesRegex(ValueError, 'soak override seal differs'):
            RUNTIME.validate_sealed_selection(self.package, changed)

    def test_profile_bytes_use_soak_scope_digest(self):
        text = RUNTIME.profile_bytes(21279, RUNTIME.digest(b'21279\n')).decode()
        self.assertIn('export LOCALNET_RUNTIME_SCOPE_SHA256=' +
                      RUNTIME.digest(b'soak\n') + '\n', text)

    def test_write_overrides_cli_prepares_selected_member(self):
        subprocess.run([sys.executable, "-B", str(PATH.with_name("write-overrides.py")),
                        str(self.root), "--y01-soak"], check=True, capture_output=True)
        runtime = self.package / "soak/runtime-seconds"
        self.assertEqual(runtime.read_bytes(), b"21279\n")
        override = (self.package / "local-overrides.sh").read_text()
        self.assertIn("export LOCALNET_RUNTIME_PROFILE=soak\n", override)
        self.assertIn("export LOCALNET_SOAK_PROFILE_SHA256=" + RUNTIME.digest(runtime.read_bytes()), override)

    def test_refuses_changed_or_missing_member_and_manifest(self):
        for name in ("local-overrides.sh", "soak/runtime-seconds", "soak/runtime-scope", "manifest.json"):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                package = root / "package"
                package.mkdir()
                text = RUNTIME.prepare_package_overrides(package, self.base)
                (package / "local-overrides.sh").write_text(text)
                members = {}
                for member in ("local-overrides.sh", "soak/runtime-seconds", "soak/runtime-scope"):
                    raw = (package / member).read_bytes()
                    members[member] = {"sha256": RUNTIME.digest(raw), "bytes": len(raw)}
                record = {"schema": "f3-sealed-localnet-manifest-v1", "package_root": str(package),
                          "members": members, "y01_soak_runtime": RUNTIME.validate_sealed_selection(package, members)}
                raw = json.dumps(record, sort_keys=True).encode()
                (root / "manifest.json").write_bytes(raw)
                sha = RUNTIME.digest(raw)
                target = root / name if name == "manifest.json" else package / name
                target.write_bytes(target.read_bytes() + b"changed")
                with self.assertRaises((ValueError, json.JSONDecodeError)):
                    RUNTIME.verify_sealed_assembly(root, sha)

    def test_wrong_preseal_base_and_duplicate_profile_refuse(self):
        for base in ("", "export LOCALNET_MAX_SECONDS=601\n",
                     self.base + "export LOCALNET_MAX_SECONDS=600\n"):
            with self.subTest(base=base), self.assertRaises(ValueError):
                RUNTIME.prepare_package_overrides(self.package, base)
        self.seal()
        with self.assertRaises(ValueError):
            RUNTIME.prepare_package_overrides(self.package, self.base)

    def test_wrong_selector_and_missing_manifest_binding_refuse(self):
        sha = self.seal()
        override = self.package / "local-overrides.sh"
        override.write_text(override.read_text().replace("PROFILE=soak", "PROFILE=ordinary"))
        with self.assertRaises(ValueError):
            RUNTIME.verify_sealed_assembly(self.root, sha)
        self.assertIsNotNone(sha)


if __name__ == "__main__":
    unittest.main()
