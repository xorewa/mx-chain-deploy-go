"""MEASUREMENT-ONLY entry point: its records never pass a sealed reader."""
import hashlib
import io
import contextlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


measure = load("measure", HERE / "sp218-measure.py")
reference = load("reference", HERE / "upstream-reference.py")


def transcript(epochs=(1, 1, 2, 2, 3), status="PASS"):
    """Synthetic transcript with the exact runner row shapes, no native material."""
    point = lambda epoch, ts: {"block": {"epoch": epoch, "round": ts, "nonce": ts, "shard": 0, "timestamp": ts}}
    guardian = lambda epoch, ts, pending: dict(point(epoch, ts), response={"data": {"guardianData": {
        "pendingGuardian": {"activationEpoch": pending}}}})
    account = lambda epoch, ts: dict(point(epoch, ts), response={"data": {"account": {}}})
    funded = {"after": {"observed": point(epochs[0], 5)}}
    rows = [{"kind": "sp218-submitted"}] * 3 + [{"kind": "sp218-funding", "funding": [funded] * 3}]
    rows += [{"kind": "sp218-submitted"},
             {"kind": "sp218-observation", "id": "guardian.set", "row": {"history": {"epoch": epochs[1], "timestamp": 10},
              "after": [account(epochs[1], 11), guardian(epochs[1], 11, epochs[1] + 1)]}},
             {"kind": "sp218-observation", "id": "guardian.activate", "row": {"observations": [point(epochs[2], 20)]}},
             {"kind": "sp218-submitted"},
             {"kind": "sp218-observation", "id": "guardian.delayed_replace", "row": {
              "history": {"epoch": epochs[3], "timestamp": 30}, "after": [guardian(epochs[3], 31, epochs[3] + 1)]}},
             {"kind": "sp218-observation", "id": "guardian.delayed_activate", "row": {"observations": [point(epochs[4], 40)]}},
             {"kind": "sp218-segment", "status": status}]
    times = [1003, 1006, 1009, 1012, 1015, 1020, 1080, 1085, 1090, 1150, 1152]
    arrivals = [{"kind": r["kind"], "unix": t} for r, t in zip(rows, times)]
    inner = {"session_began_unix": 1000, "session_ended_unix": 1153, "session_exit": 0}
    return rows, arrivals, inner


class MeasurementEntryTest(unittest.TestCase):
    def test_measurement_records_are_rejected_by_sealed_readers(self):
        # Each record type the entry point writes: its startup record
        # (manifest.json of a measurement assembly), the run, inner and timing
        # receipts. None may pass a launcher, sealed reader or admission reader.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "measurement"; root.mkdir()
            startup = {"schema": measure.SCHEMA, "pin": "candidate",
                       "native_package_identity": {"sha256": "a" * 64}, "node": {"commit": "b" * 40},
                       "scope": "owner-entry-154-synthetic-localnet-only", "sp218_observation_segment": measure.SEGMENT,
                       "sp218_observation_seconds": 338, "roles": [], "members": {}, "member_count": 0}
            rows, arrivals, inner = transcript()
            records = {"manifest.json": startup,
                       measure.MARK + "-run.json": {"pin": "candidate", "bwrap_exit": 0},
                       measure.MARK + "-inner.json": inner,
                       measure.MARK + "-candidate-timing.json": measure.timing(rows, arrivals, inner)}
            for name, data in records.items():
                with self.subTest(record=name):
                    work = root / name.replace(".", "-")
                    work.mkdir()
                    if name == "manifest.json":
                        data = dict(data, package_root=str(work / "package"))
                    measure.write_record(work / name, data)
                    path = work / name
                    written = json.loads(path.read_text())
                    self.assertEqual((written["marker"], written["schema"]), (measure.MARK, measure.SCHEMA))
                    sha = hashlib.sha256(path.read_bytes()).hexdigest()
                    result = subprocess.run([sys.executable, "-I", "-B", str(HERE.parent / "sp218_launch.py"),
                                             str(path), sha, str(work / "unused"), "session", "--owner-sealed", "a" * 64],
                                            capture_output=True, text=True, timeout=10)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("SP2-18 candidate ordinary manifest differs", result.stderr)
                    self.assertFalse((work / "unused").exists())
                    with self.assertRaisesRegex(ValueError, "explicit native reference source"):
                        reference.verify_native(work, written, None, None)
                    with self.assertRaisesRegex(ValueError, "candidate ordinary manifest differs"):
                        reference.verify_candidate(work, written)
                    with self.assertRaisesRegex(ValueError, "ambiguous admission record"):
                        reference.admitted(path, {"native_package_identity": {"sha256": "a" * 64}}, sha)
                    if name == "manifest.json":
                        with self.assertRaisesRegex(ValueError, "sealed candidate ordinary segment required"):
                            reference.seal(Path(tmp) / "unused", work, None, None)

    def test_records_only_under_measurement_with_marker_and_never_overwritten(self):
        with tempfile.TemporaryDirectory() as tmp:
            outside = Path(tmp) / "qualification"; outside.mkdir()
            with self.assertRaisesRegex(ValueError, "directory named measurement"):
                measure.write_record(outside / (measure.MARK + "-run.json"), {})
            inside = Path(tmp) / "measurement"; inside.mkdir()
            with self.assertRaisesRegex(ValueError, "lacks marker"):
                measure.write_record(inside / "RESULT.json", {})
            measure.write_record(inside / (measure.MARK + "-run.json"), {"x": 1})
            with self.assertRaises(FileExistsError):
                measure.write_record(inside / (measure.MARK + "-run.json"), {"x": 2})
            with self.assertRaisesRegex(ValueError, "directory named measurement"):
                measure.prepare_candidate(outside / "candidate", None, None, "", None, "")

    def test_reuses_only_unchanged_preparation_text_and_never_the_seal(self):
        prepare = measure.source_prefix(HERE / "prepare.sh", measure.PREPARE_SHA256, measure.PREPARE_CUT)
        seal = measure.source_prefix(HERE / "seal-package.py", measure.SEAL_SHA256, measure.SEAL_CUT)
        full = (HERE / "prepare.sh").read_text()
        self.assertTrue(full.startswith(prepare))
        for statement in ("seal-package.py", "staged-window.py", "public-loader-receipt", "manifest_digest=", '"$a/manifest.json"'):
            self.assertNotIn(statement, prepare)
        self.assertIn('lifecycle/sp218_observations.py" configure-guardian "$cfg"', prepare)
        self.assertIn('python3 "$here/configure.py" "$cfg"', prepare)
        self.assertTrue((HERE / "seal-package.py").read_text().startswith(seal))
        self.assertIn("package contains a nonregular member", seal)
        self.assertIn("DRWA active storage width differs", seal)
        for statement in ("manifest_path", "assembly/'manifest.json'", "record_frozen_operator", "native_package_identity", "operator.mkdir"):
            self.assertNotIn(statement, seal)
        self.assertIn("record.write_text(content)", seal)
        with tempfile.TemporaryDirectory() as tmp:
            changed = Path(tmp) / "prepare.sh"
            changed.write_bytes((HERE / "prepare.sh").read_bytes().replace(b"umask 077", b"umask 022"))
            with self.assertRaisesRegex(ValueError, "differs from the reviewed bytes"):
                measure.source_prefix(changed, measure.PREPARE_SHA256, measure.PREPARE_CUT)
            missing = Path(tmp) / "seal-package.py"
            missing.write_bytes((HERE / "seal-package.py").read_bytes())
            with self.assertRaisesRegex(ValueError, "not found exactly once"):
                measure.source_prefix(missing, measure.SEAL_SHA256, "# absent statement\n")

    def test_run_refuses_sealed_or_other_pin_manifest_before_any_process(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "measurement"; assembly = root / "assembly"; assembly.mkdir(parents=True)
            for manifest in ({"schema": "f3-sealed-localnet-manifest-v1", "pin": "candidate"},
                             {"schema": "sp218-upstream-reference-v1", "pin": "candidate"},
                             {"schema": measure.SCHEMA, "pin": "reference"}):
                with self.subTest(manifest=manifest), patch.object(measure.subprocess, "Popen") as popen:
                    (assembly / "manifest.json").write_text(json.dumps(manifest))
                    with self.assertRaisesRegex(ValueError, "measurement manifest required"):
                        measure.run("candidate", assembly, root / "work")
                    popen.assert_not_called()
                    self.assertFalse((root / "work").exists())

    def test_measurement_selects_only_existing_ordinary_nonrestart_segments(self):
        self.assertEqual(measure.measurement_segment("ac-supply")["name"], "ac-supply")
        self.assertEqual(measure.measurement_segment("guardian-transfer")["seconds"], 338)
        self.assertEqual(measure.measurement_segment("nft-metadata")["name"], "nft-metadata")
        for invalid in ("B", "invented", "restart-same", "restart-cross", "restart-relay"):
            with self.subTest(segment=invalid), self.assertRaises(ValueError):
                measure.measurement_segment(invalid)
        with self.assertRaisesRegex(ValueError, "^unknown ordinary measurement segment$"):
            measure.measurement_segment("allsft-roles-finalized-v3")

    def test_ordinary_timing_records_each_observed_step(self):
        rows, arrivals, inner = transcript()
        rows = [*rows[:4], {"kind": "sp218-submitted"},
                {"kind": "sp218-observation", "id": "A", "row": {}},
                {"kind": "sp218-segment", "status": "PASS"}]
        arrivals = [{"kind": r["kind"], "unix": 1000+i*2} for i,r in enumerate(rows)]
        result = measure.timing(rows, arrivals, inner)
        self.assertEqual(result["steps"], [{"id":"A","observed_unix":1010,"seconds":4}])
        self.assertTrue(result["within_budget"])
        self.assertEqual(result["replacements"], [])
        rows[-1]["status"]="FAIL"
        self.assertFalse(measure.timing(rows, arrivals, inner)["within_budget"])

    def test_inner_refuses_any_non_loopback_interface_before_any_process(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "measurement"; root.mkdir()
            raw = json.dumps({"schema": measure.SCHEMA, "package_root": str(root)}).encode()
            (root / "manifest.json").write_bytes(raw)
            sha = hashlib.sha256(raw).hexdigest()
            for seen in (["lo", "eth0"], ["eth0"], []):
                with self.subTest(seen=seen), patch.object(measure, "interfaces", return_value=seen), \
                        patch.object(measure.subprocess, "Popen") as popen:
                    with self.assertRaisesRegex(ValueError, "loopback-only namespace"):
                        measure.inner("candidate", root, sha, root)
                    popen.assert_not_called()

    def test_timing_is_derived_from_raw_rows_and_reports_budget(self):
        rows, arrivals, inner = transcript()
        result = measure.timing(rows, arrivals, inner)
        self.assertEqual(result["funding"]["seconds"], 12)
        first, second = result["replacements"]
        self.assertEqual((first["set_seconds"], first["wait_seconds"]), (8, 60))
        self.assertEqual((second["set_seconds"], second["wait_seconds"]), (10, 60))
        self.assertEqual((first["pending_observed"]["epoch"], first["activation_epoch"], first["active_readback"]["epoch"]),
                         (1, 2, 2))
        self.assertEqual((second["pending_observed"]["epoch"], second["activation_epoch"], second["active_readback"]["epoch"]),
                         (2, 3, 3))
        self.assertEqual(result["observation_seconds"], 152)
        self.assertTrue(result["within_budget"])
        self.assertFalse(measure.timing(rows, arrivals, inner, budget=151)["within_budget"])
        rows, arrivals, inner = transcript(status="FAIL")
        failed = measure.timing(rows, arrivals, inner)
        self.assertEqual(failed["segment_status"], "FAIL")
        self.assertFalse(failed["within_budget"])
        with self.assertRaisesRegex(ValueError, "does not match the raw runner transcript"):
            measure.timing(rows, arrivals[:-1], inner)
        # An incomplete session reports the steps it reached and never passes.
        rows, arrivals, inner = transcript()
        partial = measure.timing(rows[:6], arrivals[:6], inner)
        self.assertEqual(partial["segment_status"], "FAIL")
        self.assertFalse(partial["within_budget"])
        self.assertEqual(len(partial["replacements"]), 1)
        self.assertNotIn("wait_seconds", partial["replacements"][0])
        self.assertIsNone(measure.timing(rows[:2], arrivals[:2], inner)["funding"])

    def test_epoch_boundaries_from_native_log_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / "measurement"; work.mkdir()
            (work / (measure.MARK + "-observer3.log")).write_text(
                "INFO [2026-12-09 01:00:00.250] [epochStart/metachain] # EPOCH 1 BEGINS IN ROUND (15) ##\n"
                "INFO [2026-12-09 01:01:00.500] [epochStart/metachain] # EPOCH 2 BEGINS IN ROUND (30) ##\n")
            (work / (measure.MARK + "-observer0.log")).write_text(
                "INFO [2026-12-09 01:00:01.000] [epochStart/shardchain] # EPOCH 1 BEGINS IN ROUND (16) ##\n")
            epochs = measure.epoch_boundaries(work)
            self.assertEqual(sorted(epochs), ["1", "2"])
            self.assertEqual(epochs["1"]["round"], 15)
            self.assertAlmostEqual(epochs["2"]["unix"] - epochs["1"]["unix"], 60.25)


class MeasurementStartRecordTests(unittest.TestCase):
    """prepare_candidate runs the pinned node launcher's start-time refusals on the measurement candidate it built
    (start-record-check.sh) and refuses before reporting the candidate prepared."""

    def prepare(self, root, roles):
        from test_start_record_check import make_assembly
        dest = root / "measurement" / "candidate"
        real_run = subprocess.run
        calls = []

        def fake_run(argv, **kwargs):
            calls.append(argv)
            if argv[0] == "unshare":  # the reviewed prepare.sh prefix: lay out the fixture package instead
                a = make_assembly(dest, roles)
                (a / "manifest.json").unlink()
                cfg = a / "package/node/config"
                (cfg / "nodesSetup.json").write_text('{"startTime": 2000000000}')
                (cfg / "release.json").write_text(json.dumps({"native_source": {"node": {"commit": "a" * 40}}}))
                for name in ("ordinary-runtime.sha256", "monitor.py", "sp218-measure.py"):
                    (a / name).write_text("fixture")
                return subprocess.CompletedProcess(argv, 0)
            if argv[:3] == [sys.executable, "-I", "-B"]:  # the seal-package prefix: the record it built
                record = dest / "package/node/config/drwa-startup-record.json"
                anchor = "0" * 64 + ":" + str(record.stat().st_size) + ":" + str(record)
                return subprocess.CompletedProcess(argv, 0, stdout=json.dumps({"anchor": anchor, "roles": []}) + "\n")
            return real_run(argv, **kwargs)  # start-record-check.sh itself, unmocked

        with patch.object(measure, "source_prefix", return_value=""), \
                patch.object(measure, "measurement_segment",
                             return_value={"name": "fixture", "seconds": 1, "op05_part": None}), \
                patch.object(measure, "observations", return_value={}), \
                patch.object(measure, "package_members", return_value=({}, "0" * 64)), \
                patch.object(measure, "guardian_readback", return_value={}), \
                patch.object(measure.shutil, "copy2"), \
                patch.object(measure.subprocess, "run", side_effect=fake_run):
            measure.prepare_candidate(dest, None, None, "", None, "")
        return calls

    def test_candidate_with_admitted_native_history_on_every_role_is_prepared(self):
        with tempfile.TemporaryDirectory() as tmp:
            calls = self.prepare(Path(tmp), [{"Bytes": 8388608, "Entries": 32768}] * 12)
            self.assertEqual(calls[-1][:2], ["bash", str(HERE / "start-record-check.sh")])

    def test_candidate_the_pinned_launcher_refuses_is_not_prepared(self):
        with tempfile.TemporaryDirectory() as tmp, io.StringIO() as out, contextlib.redirect_stdout(out):
            with self.assertRaises(subprocess.CalledProcessError):
                self.prepare(Path(tmp), [{"Bytes": 8388608, "Entries": 32768}, None])
            self.assertNotIn("MEASUREMENT-ONLY candidate prepared", out.getvalue())


if __name__ == "__main__":
    unittest.main()
