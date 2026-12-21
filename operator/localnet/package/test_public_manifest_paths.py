import json
from pathlib import Path
import tempfile
import unittest
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from public_manifest_paths import public_manifest, runtime_manifest, require_public_paths, public_run_result, public_publisher_record, selected_runtime_manifest


class PublicManifestPathsTest(unittest.TestCase):
    def test_projection_is_relative_and_runtime_round_trip_is_exact(self):
        with tempfile.TemporaryDirectory() as tmp:
            assembly = Path(tmp).resolve() / "assembly"
            assembly.mkdir()
            package = assembly / "package"
            original = {
                "package_root": str(package),
                "frozen_operator": {"directory": "operator"},
                "tmux_socket": str(package / "operator.sock"),
                "gas_schedule": {"active_file": str(package / "node/config/gas.toml")},
                "operator_env": {
                    "LOCAL_OVERRIDES": str(package / "local-overrides.sh"),
                    "NATIVE_DRWA_STARTUP_RECORD": "a" * 64 + ":123:" + str(package / "node/config/startup.json"),
                },
                "operator_argv": {"preflight": {"argv": ["/bin/bash", str(assembly / "pinned/preflight.sh")],
                                                 "cwd": str(package)}},
                "roles": [{"cwd": str(package / "node"),
                           "argv": ["-working-directory", str(package / "node_working_dirs/validator0")]}],
            }
            public = public_manifest(original, assembly)
            require_public_paths(public)
            self.assertEqual("package", public["package_root"])
            self.assertEqual("@system/bash", public["operator_argv"]["preflight"]["argv"][0])
            self.assertNotIn(str(Path.home()), json.dumps(public))
            self.assertEqual(original, runtime_manifest(public, assembly))

    def test_unexpected_absolute_and_home_paths_refuse(self):
        with tempfile.TemporaryDirectory() as tmp:
            assembly = Path(tmp).resolve() / "assembly"
            assembly.mkdir()
            for value in ("/etc/unselected", str(Path.home() / "unselected"),
                          {"nested": ["sha:1:" + str(Path.home() / "unselected")]}):
                with self.subTest(value_type=type(value).__name__):
                    with self.assertRaises(ValueError):
                        public_manifest({"unexpected": value}, assembly)

    def test_relative_escape_and_unselected_system_command_refuse(self):
        with tempfile.TemporaryDirectory() as tmp:
            assembly = Path(tmp).resolve() / "assembly"
            assembly.mkdir()
            for value in ("package/../elsewhere", "@system/unknown"):
                with self.subTest(value=value), self.assertRaises(ValueError):
                    runtime_manifest({"package_root": value}, assembly)

    def test_public_run_result_omits_private_paths_and_retains_operands(self):
        with tempfile.TemporaryDirectory() as tmp:
            assembly = Path(tmp) / "assembly"
            work = Path(tmp) / "work"
            output = work / "output"
            for path in (assembly, output):
                path.mkdir(parents=True)
            raw = {"results": [{"name": "gascheck", "argv": ["/usr/bin/python3", "-c",
                    "print('private code')", str(work / "gascheck.json"),
                    str(assembly / "package/node/node")], "cwd": str(assembly / "package")}]}
            public = public_run_result(raw, assembly, work, output)
            self.assertEqual("package", public["results"][0]["cwd"])
            self.assertEqual("package/node/node", public["results"][0]["argv"][4])
            self.assertEqual("work/gascheck.json", public["results"][0]["argv"][3])
            self.assertTrue(public["results"][0]["argv"][2].startswith("@code/"))
            require_public_paths(public)
            with self.assertRaises(ValueError):
                public_run_result({"results": [], "diagnostic": str(Path.home() / "secret")},
                                  assembly, work, output)

    def test_public_publisher_has_grant_digest_without_private_subject(self):
        private = {"issued": {"validator0": {"grant": {
            "backing_path": str(Path.home() / "private-db"), "subject": {"pid": 123}},
            "bytes": 42}}, "skipped": [{"error": str(Path.home() / "private-error")}]}
        public = public_publisher_record(private)
        self.assertEqual(list(public["issued"]), ["validator0"])
        self.assertEqual(public["skipped_count"], 1)
        require_public_paths(public)
        self.assertNotIn(str(Path.home()), json.dumps(public))

    def test_selected_projection_pin_refuses_wrong_resolver(self):
        with tempfile.TemporaryDirectory() as tmp:
            assembly = Path(tmp)
            manifest = assembly / 'manifest.json'
            manifest.write_text(json.dumps({'schema': 'f3-sealed-localnet-manifest-v1',
                                            'package_root': 'package',
                                            'public_path_resolver_sha256': '0' * 64}))
            with self.assertRaisesRegex(ValueError, 'resolver differs'):
                selected_runtime_manifest(manifest)


if __name__ == "__main__":
    unittest.main()
