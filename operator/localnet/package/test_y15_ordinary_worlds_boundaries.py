"""Offline boundary tests for the ordinary-world capture tool."""

from contextlib import redirect_stdout
import hashlib
import io
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

import y15_ordinary_worlds as worlds


FIXTURES = Path(__file__).parent / "testdata" / "y15_ordinary_worlds"
CODEC = Path(__file__).parent / "p7-hash-original.mjs"


def sealed_sdk(directory):
    assembly = Path(directory) / "sdk"
    payloads = {worlds.SDK_MEMBERS[0]: b"fixture lock\n",
                worlds.SDK_MEMBERS[1]: CODEC.read_bytes(),
                worlds.SDK_MEMBERS[2]: b"fixture dist\n"}
    for name, payload in payloads.items():
        member = assembly / name
        member.parent.mkdir(parents=True, exist_ok=True)
        member.write_bytes(payload)
    return assembly, reseal(assembly)


def reseal(assembly):
    rows = []
    for name in worlds.SDK_MEMBERS:
        rows.append(f"{worlds.digest((assembly / name).read_bytes())}  {name}\n")
    listing = "".join(rows).encode("ascii")
    (assembly / "p7-runtime.sha256").write_bytes(listing)
    return worlds.digest(listing)


def recorded_plan():
    return worlds.parse_json((FIXTURES / "plan.json").read_bytes())


def fixture_native_hash(signed, _):
    plan = recorded_plan()
    known = {worlds.canonical(worlds.parse_json(bytes.fromhex(flow["encoded_transaction_hex"]))):
             flow["tx_hash"] for flow in plan["flows"] if "encoded_transaction_hex" in flow}
    return known.get(worlds.canonical(signed), hashlib.sha256(worlds.canonical(signed)).hexdigest())


class Response:
    def __init__(self, url, payload, status=200):
        self.url = url
        self.payload = payload
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def geturl(self):
        return self.url

    def read(self, limit):
        assert limit == 64 * 1024 * 1024 + 1
        return self.payload


class OrdinaryWorldsBoundaryTest(unittest.TestCase):
    def test_native_codec_uses_sealed_members_and_signed_stdin(self):
        with tempfile.TemporaryDirectory() as directory:
            assembly, seal = sealed_sdk(directory)
            signed = {"nonce": 1, "signature": "ab" * 64}
            completed = subprocess.CompletedProcess(["node"], 0, b"a" * 64 + b"\n", b"")
            with mock.patch.dict(os.environ, {"DRWA_STEP4_SDK_ASSEMBLY": str(assembly)}), \
                    mock.patch.object(worlds.subprocess, "run", return_value=completed) as run:
                self.assertEqual(worlds.native_original_hash(signed, seal), "a" * 64)
            args, kwargs = run.call_args
            self.assertEqual(args[0], ["node", str(assembly / worlds.SDK_MEMBERS[1])])
            self.assertEqual(kwargs["input"], worlds.canonical(signed))
            self.assertEqual(kwargs["cwd"], (assembly / worlds.SDK_MEMBERS[1]).parent)
            self.assertEqual(kwargs["timeout"], 10)
            self.assertTrue(kwargs["capture_output"])

    def test_native_codec_refuses_unsealed_or_changed_runtime(self):
        signed = {"nonce": 1}
        with tempfile.TemporaryDirectory() as directory:
            assembly, seal = sealed_sdk(directory)
            with mock.patch.dict(os.environ, {"DRWA_STEP4_SDK_ASSEMBLY": str(assembly / "absent")}):
                with self.assertRaisesRegex(ValueError, "sealed SDK assembly unavailable"):
                    worlds.native_original_hash(signed, seal)
        for scenario, reason in (
            ("missing_manifest", "SDK runtime seal unavailable"),
            ("symlink_manifest", "SDK runtime seal unavailable"),
            ("wrong_seal", "SDK runtime seal differs"),
            ("duplicate_member", "SDK runtime member census differs"),
            ("missing_member", "SDK runtime member differs"),
            ("symlink_member", "SDK runtime member differs"),
            ("changed_member", "SDK runtime member differs"),
            ("changed_codec", "SDK hash codec differs"),
        ):
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as directory:
                assembly, seal = sealed_sdk(directory)
                manifest = assembly / "p7-runtime.sha256"
                if scenario == "missing_manifest":
                    manifest.unlink()
                elif scenario == "symlink_manifest":
                    manifest.rename(assembly / "saved.sha256")
                    manifest.symlink_to(assembly / "saved.sha256")
                elif scenario == "wrong_seal":
                    seal = "0" * 64
                elif scenario == "duplicate_member":
                    first = manifest.read_bytes().splitlines(keepends=True)[0]
                    listing = manifest.read_bytes() + first
                    manifest.write_bytes(listing)
                    seal = worlds.digest(listing)
                elif scenario == "missing_member":
                    (assembly / worlds.SDK_MEMBERS[0]).unlink()
                elif scenario == "symlink_member":
                    member = assembly / worlds.SDK_MEMBERS[0]
                    member.rename(assembly / "saved-lock")
                    member.symlink_to(assembly / "saved-lock")
                elif scenario == "changed_member":
                    (assembly / worlds.SDK_MEMBERS[0]).write_bytes(b"changed lock\n")
                elif scenario == "changed_codec":
                    (assembly / worlds.SDK_MEMBERS[1]).write_bytes(b"changed codec\n")
                    seal = reseal(assembly)
                with mock.patch.dict(os.environ, {"DRWA_STEP4_SDK_ASSEMBLY": str(assembly)}), \
                        mock.patch.object(worlds.subprocess, "run") as run:
                    with self.assertRaisesRegex(ValueError, reason):
                        worlds.native_original_hash(signed, seal)
                    run.assert_not_called()

    def test_native_codec_refuses_timeout_process_error_and_bad_output(self):
        signed = {"nonce": 1}
        failures = (
            subprocess.TimeoutExpired(["node"], 10),
            OSError("node unavailable"),
            subprocess.CompletedProcess(["node"], 1, b"a" * 64, b"failed"),
            subprocess.CompletedProcess(["node"], 0, b"invalid", b""),
        )
        with tempfile.TemporaryDirectory() as directory:
            assembly, seal = sealed_sdk(directory)
            with mock.patch.dict(os.environ, {"DRWA_STEP4_SDK_ASSEMBLY": str(assembly)}):
                for failure in failures:
                    with self.subTest(failure=type(failure).__name__), \
                            mock.patch.object(worlds.subprocess, "run",
                                              side_effect=failure if isinstance(failure, Exception) else None,
                                              return_value=None if isinstance(failure, Exception) else failure):
                        with self.assertRaisesRegex(ValueError, "native SDK hash unavailable"):
                            worlds.native_original_hash(signed, seal)

    def test_native_codec_refuses_manifest_and_member_read_errors(self):
        original_read = Path.read_bytes
        for member_name, reason in (("p7-runtime.sha256", "SDK runtime seal unavailable"),
                                    (worlds.SDK_MEMBERS[0], "SDK runtime member differs")):
            with self.subTest(member=member_name), tempfile.TemporaryDirectory() as directory:
                assembly, seal = sealed_sdk(directory)
                failed_path = assembly / member_name

                def read_or_fail(path):
                    if path == failed_path:
                        raise OSError("fixture read error")
                    return original_read(path)

                with mock.patch.dict(os.environ, {"DRWA_STEP4_SDK_ASSEMBLY": str(assembly)}), \
                        mock.patch.object(Path, "read_bytes", read_or_fail), \
                        mock.patch.object(worlds.subprocess, "run") as run:
                    with self.assertRaisesRegex(ValueError, reason):
                        worlds.native_original_hash({"nonce": 1}, seal)
                    run.assert_not_called()

    def test_fetch_world_refuses_redirect_timeout_and_wrong_response(self):
        base = "http://127.0.0.1:10000"
        requests = {"status": ("GET", "/node/status", None)}
        for scenario, reason in (("redirect", ValueError), ("timeout", TimeoutError),
                                 ("wrong_origin", ValueError), ("wrong_status", ValueError)):
            with self.subTest(scenario=scenario):
                opener = mock.Mock()
                if scenario == "redirect":
                    def redirect(*_, **__):
                        return builder.call_args.args[1].redirect_request(
                            None, None, 302, "moved", {}, "http://127.0.0.1:10001/")
                    opener.open.side_effect = redirect
                elif scenario == "timeout":
                    opener.open.side_effect = TimeoutError("fixture timeout")
                elif scenario == "wrong_origin":
                    opener.open.return_value = Response(base + "/other", b"{}")
                else:
                    opener.open.return_value = Response(base + "/node/status", b"{}", 503)
                with mock.patch.object(worlds, "build_opener", return_value=opener) as builder:
                    with self.assertRaises(reason):
                        worlds.fetch_world(base, requests)
                    self.assertIsInstance(builder.call_args.args[1], worlds.NoRedirect)
                    self.assertEqual(opener.open.call_args.kwargs["timeout"], 15)

    def test_fetch_world_records_fixture_bytes_and_refuses_oversize(self):
        base = "http://127.0.0.1:10000"
        key = "post_restart_transfer.status"
        record = worlds.parse_json((FIXTURES / "upstream.json").read_bytes())
        raw = bytes.fromhex(record["responses"][key])
        requests = {key: ("GET", "/node/status", None)}
        opener = mock.Mock()
        opener.open.return_value = Response(base + "/node/status", raw)
        with mock.patch.object(worlds, "build_opener", return_value=opener):
            self.assertEqual(worlds.fetch_world(base, requests), {key: raw.hex()})
        self.assertEqual(opener.open.call_args.args[0].get_method(), "GET")

        class Oversize:
            def __len__(self):
                return 64 * 1024 * 1024 + 1

        opener.open.return_value = Response(base + "/node/status", Oversize())
        with mock.patch.object(worlds, "build_opener", return_value=opener):
            with self.assertRaisesRegex(ValueError, "response exceeds capture bound"):
                worlds.fetch_world(base, requests)

    def test_main_compares_fixture_and_refuses_bad_inputs_without_collection(self):
        plan_file = FIXTURES / "plan.json"
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(worlds, "native_original_hash", side_effect=fixture_native_hash):
            output = Path(directory) / "sealed"
            stream = io.StringIO()
            with redirect_stdout(stream):
                worlds.main(["compare", str(plan_file), str(FIXTURES), str(output)])
            self.assertEqual(worlds.parse_json(stream.getvalue())["status"], "PASS")
            self.assertTrue((output / "SHA256SUMS").is_file())
            with self.assertRaisesRegex(ValueError, "usage"):
                worlds.main(["compare"])
            with self.assertRaisesRegex(ValueError, "collect takes"):
                worlds.main(["collect", str(plan_file), str(FIXTURES), str(Path(directory) / "bad")])
            with self.assertRaises(OSError):
                worlds.main(["compare", str(plan_file), str(Path(directory) / "absent"),
                             str(Path(directory) / "bad")])
            with mock.patch.object(worlds, "fetch_world", side_effect=TimeoutError("fixture timeout")) as fetch:
                with self.assertRaises(TimeoutError):
                    worlds.main(["collect", str(plan_file), "-", str(Path(directory) / "bad")])
                self.assertEqual(fetch.call_args.args[0], recorded_plan()["worlds"]["upstream"]["api"])
            self.assertFalse((Path(directory) / "bad").exists())


if __name__ == "__main__":
    unittest.main()
