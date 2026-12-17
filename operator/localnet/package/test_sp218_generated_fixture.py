"""The selected native key set must survive assembly byte for byte."""
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("fixture", HERE / "sp218_generated_fixture.py")
FIXTURE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FIXTURE)


class FixtureTests(unittest.TestCase):
    def test_selected_issuer_cannot_be_replaced_by_stale_private_fixture(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            package = root / "package"
            config = package / "node/config"
            config.mkdir(parents=True)
            selected = "erd1selected"
            (config / "drwa-sp218-issuer.json").write_text(json.dumps({"schema":"sp218-synthetic-issuer-v1","issuer":selected}))
            for rel in FIXTURE.MATERIAL:
                path = package / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"old")
            archive = root / "fixture.tar"
            with tarfile.open(archive, "w") as tar:
                for rel in FIXTURE.MEMBERS:
                    data = (json.dumps({"Issuer":"erd1stale"}).encode()
                            if rel == "synthetic-authority-private.json" else b"material")
                    info = tarfile.TarInfo(rel)
                    info.size = len(data)
                    tar.addfile(info, io.BytesIO(data))
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            with self.assertRaisesRegex(ValueError, "selected issuer"):
                FIXTURE.install(root, archive, digest, "material")
            self.assertEqual((package / "synthetic-authority-private.json").read_bytes(), b"old")

    def test_exact_archive_replaces_only_selected_generated_inputs(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            package = root / "package"
            content = {}
            for rel in FIXTURE.MEMBERS:
                path = package / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"old")
                content[rel] = (b'InitialPeerList = ["/ip4/127.0.0.1/tcp/9999/p2p/peer"]\n'
                                if rel == "node/config/p2p.toml" else rel.encode())
            (package / "node/config/genesis.json").write_bytes(b"old")
            (package / "node/config/nodesSetup.json").write_bytes(b"old")
            (package / "node/config/validatorKey.pem").write_bytes(b"old")
            (package / "node/config/walletKey.pem").write_bytes(b"old")
            (package / "proxy/config").mkdir(parents=True)
            (package / "proxy/config/walletKey.pem").write_bytes(b"old")
            archive = root / "fixture.tar"
            with tarfile.open(archive, "w") as tar:
                for rel in FIXTURE.MEMBERS:
                    info = tarfile.TarInfo(rel)
                    info.size = len(content[rel])
                    tar.addfile(info, io.BytesIO(content[rel]))
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            FIXTURE.install(root, archive, digest, "generation")
            for rel in FIXTURE.MATERIAL:
                self.assertEqual((package / rel).read_bytes(), b"old")
            FIXTURE.install(root, archive, digest, "material")
            for rel, data in content.items():
                self.assertEqual((package / rel).read_bytes(), data)
            for name in ("genesis.json", "nodesSetup.json", "validatorKey.pem", "walletKey.pem"):
                self.assertEqual((package / "node/config" / name).read_bytes(),
                                 content["filegen/output/" + name])
            self.assertEqual((package / "proxy/config/walletKey.pem").read_bytes(),
                             content["filegen/output/walletKey.pem"])
            self.assertEqual((root / "sp218-generation-fixture.sha256").read_text(), digest + "\n")
            with self.assertRaisesRegex(ValueError, "hash"):
                FIXTURE.install(root, archive, "0" * 64, "material")


if __name__ == "__main__":
    unittest.main()
