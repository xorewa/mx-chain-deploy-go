"""Measurement receipts are not qualification manifests or admissions."""
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("reference", HERE / "upstream-reference.py")
reference = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reference)


class MeasurementBoundaryTest(unittest.TestCase):
    def test_measurement_only_receipt_is_rejected_by_sealed_readers(self):
        # Deliberately no timing claims, native material, or admission identity.
        # The fixture exercises real sealed readers without launching anything.
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "measurement"
            directory.mkdir()
            for pin in ("reference", "candidate"):
                with self.subTest(pin=pin):
                    path = directory / f"MEASUREMENT-ONLY-{pin}.json"
                    receipt = {
                        "schema": "MEASUREMENT-ONLY",
                        "pin": pin,
                        "segment": "guardian-delayed-activation",
                        "observation_seconds": 338,
                        "runtime_seconds": 600,
                        "status": "NOT-RUN",
                    }
                    path.write_text(json.dumps(receipt) + "\n")
                    digest = hashlib.sha256(path.read_bytes()).hexdigest()

                    # The full candidate launcher refuses at the manifest
                    # schema gate, before any package operand or execution.
                    result = subprocess.run(
                        [sys.executable, "-I", "-B", str(HERE.parent / "sp218_launch.py"),
                         str(path), digest, str(directory / "unused"), "session"],
                        capture_output=True, text=True, timeout=10,
                    )
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("SP2-18 candidate ordinary manifest differs", result.stderr)
                    self.assertFalse((directory / "unused").exists())

                    # Both native and candidate identity readers reject it.
                    with self.assertRaisesRegex(ValueError, "explicit native reference source"):
                        reference.verify_native(directory, receipt, None, None)
                    with self.assertRaisesRegex(ValueError, "candidate ordinary manifest differs"):
                        reference.verify_candidate(directory, receipt)

                    # Neither receipt can substitute for an admission record.
                    # Even with the real expected digest and an independent
                    # expected package identity, the admission reader refuses.
                    with self.assertRaisesRegex(ValueError, "ambiguous admission record"):
                        reference.admitted(path, {"native_package_identity": {"sha256": "a"*64}}, digest)
                    self.assertTrue(path.is_file())


if __name__ == "__main__":
    unittest.main()
