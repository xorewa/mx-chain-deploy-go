import importlib.util
import json
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

SOURCE = Path(__file__).with_name("prestage_sp210_r58.py")
SPEC = importlib.util.spec_from_file_location("prestage_sp210_r58", SOURCE)
stage = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(stage)
NODE = "a" * 40
DEPLOY = "b" * 40


class StageAResealTests(unittest.TestCase):
    def assert_public_path_refused_everywhere(self, path):
        for public in ({"member": path}, {"members": {path: {}}},
                       {"note": "source=" + path}):
            with self.subTest(public=public), self.assertRaisesRegex(ValueError, "public manifest"):
                stage.checked_public(public, "/sandbox-user-dir")

    def test_single_slash_absolute_refuses(self):
        self.assert_public_path_refused_everywhere("/synthetic/private")

    def test_double_slash_absolute_refuses(self):
        self.assert_public_path_refused_everywhere("//synthetic/private")

    def test_windows_root_and_unc_absolute_refuse(self):
        for path in (r"\synthetic\private", r"\\synthetic\private"):
            self.assert_public_path_refused_everywhere(path)

    def test_drive_absolute_refuses(self):
        for path in (r"C:\synthetic\private", "D:/synthetic/private"):
            self.assert_public_path_refused_everywhere(path)

    def test_tilde_absolute_refuses(self):
        for path in ("~/synthetic/private", r"~\synthetic\private", "~user/synthetic/private"):
            self.assert_public_path_refused_everywhere(path)

    def test_file_uri_absolute_refuses(self):
        for path in ("file:///synthetic/private", "FILE://synthetic/private"):
            self.assert_public_path_refused_everywhere(path)

    def make_packet(self, root, deploy=DEPLOY):
        packet = root / ("pair-" + NODE[:12] + "-" + DEPLOY[:12] + "-built-test")
        packet.mkdir()
        rows = []
        for label in ("D16", "E05"):
            name = label + "_DERIVATION_SEAL.json"
            member = packet / name
            member.write_text(json.dumps({"status": "BUILT_UNADMITTED", "node": {"commit": NODE},
                                          "deploy": {"commit": deploy}}) + "\n")
            rows.append(stage.sha(member.read_bytes()) + "  " + name + "\n")
        (packet / "SHA256SUMS").write_text("".join(rows))
        return packet

    @contextmanager
    def fixture(self, deploy=DEPLOY):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            build = root / "build"
            evidence = root / "evidence"
            node_checkout = root / "node"
            deploy_checkout = root / "deploy"
            for path in (build, evidence, node_checkout, deploy_checkout):
                path.mkdir()
            gate = root / "selected-gate.sh"
            gate.write_text("#!/bin/sh\nexit 1\n")
            yield SimpleNamespace(root=root, build=build, evidence=evidence, gate=gate,
                                  gate_sha256=stage.sha(gate.read_bytes()),
                                  node_checkout=node_checkout, deploy_checkout=deploy_checkout,
                                  packet=self.make_packet(evidence, deploy),
                                  admission=root / "admission.json",
                                  destination=build / "fresh-package", output=evidence / "fresh-seal")

    def invoke(self, f, **overrides):
        args=dict(node=NODE, deploy=DEPLOY, packet=f.packet, admission=f.admission,
                  destination=f.destination, output=f.output, gate=f.gate,
                  gate_sha256=f.gate_sha256, programme_root=f.root,
                  build_root=f.build, evidence_root=f.evidence,
                  node_checkout=f.node_checkout, deploy_checkout=f.deploy_checkout)
        args.update(overrides)
        return stage.run(**args)

    def test_mismatched_deploy_pair_refuses_before_builder(self):
        with self.fixture("c" * 40) as f, patch.object(stage, "checked_source_commit"):
            with patch.object(stage.subprocess, "run") as builder:
                with self.assertRaisesRegex(ValueError, "D16 derivation seal names a different pair"):
                    self.invoke(f)
                builder.assert_not_called()

    def test_public_manifest_rejects_absolute_path_at_any_depth(self):
        for value in ({"package_root": "/private/build/package"},
                      {"nested": ["/private/build/member"]},
                      {"member": "/sandbox-user-dir/secret"},
                      {"member": "C:\\private\\member"},
                      {"members": {"/synthetic/private": {"sha256": "a" * 64}}},
                      {"note": "source=/synthetic/private"},
                      {"note": "source=C:\\private\\member"}):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "public manifest"):
                stage.checked_public(value, "/sandbox-user-dir")
        stage.checked_public({"package_root": ".", "members": ["package/node/node"]},
                             "/sandbox-user-dir")

    def test_unsigned_node_and_deploy_refuse_before_gate(self):
        with self.fixture() as f:
            for label, commit, checkout in (("Node", NODE, f.node_checkout),
                                            ("Deploy", DEPLOY, f.deploy_checkout)):
                with self.subTest(label=label), patch.object(stage.subprocess, "run", side_effect=[
                        SimpleNamespace(returncode=0, stdout=commit + "\n"),
                        SimpleNamespace(returncode=0, stdout="N\n")]) as calls:
                    with self.assertRaisesRegex(ValueError, "not verified signed"):
                        stage.checked_source_commit(checkout, commit, label)
                    self.assertEqual(calls.call_count, 2)

    def test_wrong_source_commit_refuses_before_gate(self):
        with self.fixture() as f, patch.object(stage.subprocess, "run", return_value=SimpleNamespace(
                returncode=0, stdout="c" * 40 + "\n")) as calls:
            with self.assertRaisesRegex(ValueError, "different commit"):
                stage.checked_source_commit(f.node_checkout, NODE, "Node")
            calls.assert_called_once()

    def test_changed_selected_gate_refuses_before_builder(self):
        with self.fixture() as f:
            f.gate.write_text(f.gate.read_text() + "# changed\n")
            with patch.object(stage.subprocess, "run") as builder:
                with self.assertRaisesRegex(ValueError, "gate missing or digest differs"):
                    self.invoke(f)
                builder.assert_not_called()

    def test_changed_packet_member_refuses_before_builder(self):
        with self.fixture() as f, patch.object(stage, "checked_source_commit"):
            (f.packet / "E05_DERIVATION_SEAL.json").write_text(
                (f.packet / "E05_DERIVATION_SEAL.json").read_text() + " ")
            with patch.object(stage.subprocess, "run") as builder:
                with self.assertRaisesRegex(ValueError, "built packet member differs"):
                    self.invoke(f)
                builder.assert_not_called()

    def test_mocked_builder_wrong_manifest_pair_or_hash_refuses(self):
        for case in ("pair", "hash"):
            with self.subTest(case=case), self.fixture() as f, patch.object(stage, "checked_source_commit"):
                def fake_assemble(*args, **kwargs):
                    self.assertEqual(args[0][1], str(f.gate))
                    self.assertEqual(kwargs["cwd"], f.root)
                    f.destination.mkdir()
                    raw = (json.dumps({"node": {"commit": NODE}, "frozen_operator": {
                        "canonical_deploy_commit": "c" * 40 if case == "pair" else DEPLOY}}) + "\n").encode()
                    (f.destination / "manifest.json").write_bytes(raw)
                    return SimpleNamespace(returncode=0, stderr="", stdout=json.dumps({
                        "status": "ASSEMBLED_UNRUN", "destination": str(f.destination.relative_to(f.root)),
                        "manifest_sha256": "0" * 64 if case == "hash" else stage.sha(raw)}) + "\n")

                with patch.object(stage.subprocess, "run", side_effect=fake_assemble):
                    with self.assertRaisesRegex(ValueError, "public manifest"):
                        self.invoke(f)
                self.assertFalse(f.output.exists())

    def test_mocked_assembly_reseals_exact_pair_and_manifest_hash(self):
        with self.fixture() as f, patch.object(stage, "checked_source_commit") as checked:
            manifest = {"node": {"commit": NODE},
                        "frozen_operator": {"canonical_deploy_commit": DEPLOY},
                        "package_root": ".", "members": {"node/node": {"path": "package/node/node"}}}

            def fake_assemble(*args, **kwargs):
                self.assertEqual(args[0][1], str(f.gate))
                self.assertEqual(kwargs["cwd"], f.root)
                self.assertEqual(kwargs["env"]["DRWA_SP210_ASSEMBLY_DESTINATION"], str(f.destination))
                f.destination.mkdir()
                raw = (json.dumps(manifest, sort_keys=True) + "\n").encode()
                (f.destination / "manifest.json").write_bytes(raw)
                return SimpleNamespace(returncode=0, stderr="", stdout=json.dumps({
                    "status": "ASSEMBLED_UNRUN", "destination": str(f.destination.relative_to(f.root)),
                    "manifest_sha256": stage.sha(raw)}) + "\n")

            with patch.object(stage.subprocess, "run", side_effect=fake_assemble) as builder:
                result = self.invoke(f)
            builder.assert_called_once()
            self.assertEqual(checked.call_count, 2)
            self.assertEqual(result["status"], "ASSEMBLED_UNRUN")
            self.assertEqual(result["manifest_sha256"], stage.sha((f.destination / "manifest.json").read_bytes()))
            self.assertEqual((f.output / "SHA256SUMS").read_text(),
                             stage.sha((f.output / "STAGE_A_RESEAL.json").read_bytes()) +
                             "  STAGE_A_RESEAL.json\n")


if __name__ == "__main__":
    unittest.main()
