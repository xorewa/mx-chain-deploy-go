import hashlib
import importlib.util
import io
from pathlib import Path
import tarfile
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("p7_install", Path(__file__).with_name("p7-install-procedures.py"))
installer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer)


class InstallTest(unittest.TestCase):
    def test_only_pinned_regular_basename_is_installed(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            archive = base / "procedures.tar"
            with tarfile.open(archive, "w") as out:
                item = tarfile.TarInfo("receipt-fault.py")
                body = b"print('source-bound fault')\n"
                item.size = len(body)
                out.addfile(item, io.BytesIO(body))
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            package = base / "package"
            installer.install(archive, digest, package)
            self.assertEqual((package / "p7/procedures/receipt-fault.py").read_bytes(), body)
            with self.assertRaisesRegex(ValueError, "differs from pin"):
                installer.install(archive, "0" * 64, base / "other")

    def test_path_escape_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            archive = base / "procedures.tar"
            with tarfile.open(archive, "w") as out:
                item = tarfile.TarInfo("../escape.py")
                item.size = 1
                out.addfile(item, io.BytesIO(b"x"))
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            with self.assertRaisesRegex(ValueError, "unique regular"):
                installer.install(archive, digest, base / "package")
            self.assertFalse((base / "escape.py").exists())


if __name__ == "__main__":
    unittest.main()
