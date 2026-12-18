"""Offline: the OP01 four-step seal checks refuse at seal time (entry 316 class).

seal-package.py judges a P7 package that carries any OP01 four-step member as an OP01 four-step package. It then
requires the admitted base profile, G6 genesis appointment, selected profile, F5 public selection, preseal template
and procedure inventory, and the reviewed procedure archive. When the composed four-step plan is present, it also
requires the plan to bind the sealed node tuple, proof inputs, X70 C04 packet and the immutable preseal template.
None of these checks had a behaviour test. These tests seal with the real seal-package.py on the
test_p7_package_gate fixture. They lay out the members in prepare.sh's four-step order and compose the plan with the
real p7-op01-compose.py from the composer's own offline fixture. No node, F5 material, key, operator or network."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
import unittest

import test_package
from test_package import HERE, run
import test_p7_op01_compose
import test_p7_package_gate
import test_reseal_receipts

import role_binding

DATA = HERE / "testdata/op01-r1"
PROFILE_SHA = "cb7056bf4d5a61248cd548176f478c659ff31dec825d1a2a076c38c1bfc9b69c"
# seal-package.py's OP01_FOUR_STEP_ONLY, written out independently: any one of them selects the OP01 checks.
FOUR_STEP_ONLY = ("op01-compose.py", "op01-exact-tuple.py", "op01-preseal-template.json",
                  "op01-procedure-inventory.json", "op01-select-f5.py", "op01-f5-signer.go", "op01-f5-main.go",
                  "op01-f5-seal-verify", "op01-f5-signer", "op01-base-profile.json", "op01-genesis-appointment.bin",
                  "op01-f5-public-manifest.json", "op01-f5-r1-selection.json", "op01-genesis-hashes.json",
                  "op01-node-tuple.json", "op01-c04.json", "op01-proof-inputs.json", "op01-four-step.json",
                  "op01-route-probe.py")
SELECTION = "OP01 sealed genesis/profile selection differs"
PLAN_MEMBERS = "OP01 selected tuple/proof/C04 members differ"
PLAN_TEMPLATE = "OP01 selected immutable input template differs"


class FourStepFixture:
    """An OP01 four-step P7 assembly laid out as prepare.sh lays it out, and the real seal."""
    setUp = test_package.PackageTests.setUp
    config_fixture = test_package.PackageTests.config_fixture
    prepared_fixture = test_reseal_receipts.ResealReceiptTests.prepared_fixture

    def four_step_fixture(self):
        """An unsealed OP01 four-step P7 assembly with every member prepare.sh lays out, in its order."""
        self.prepared_fixture(int(time.time()) + 86400)
        # prepare.sh: the admitted G6 and selected profile replace the generated ones, and the profile is built
        # from the pinned selection.
        shutil.copyfile(DATA / "selected-profile.json", self.cfg / "drwa-synthetic-inputs.json")
        shutil.copyfile(DATA / "initial-programme.bin", self.cfg / "initial-programme.bin")
        (self.pkg / "synthetic-authority-private.json").unlink(missing_ok=True)
        r = run("make-profile.py", self.pkg, self.root / "sources.json", PROFILE_SHA)
        self.assertEqual(r.returncode, 0, r.stderr)
        p7 = self.pkg / "p7"
        p7.mkdir()
        for name, source in test_p7_package_gate.P7_SOURCES.items():
            shutil.copyfile(HERE / source, p7 / name)
        for name, source in (("op01-compose.py", "p7-op01-compose.py"), ("op01-exact-tuple.py", "p7-op01-exact-tuple.py"),
                             ("op01-preseal-template.json", "OP01_PRESEAL_TEMPLATE.json"),
                             ("op01-procedure-inventory.json", "OP01_PROCEDURE_INVENTORY.json"),
                             ("op01-select-f5.py", "p7-op01-select-f5.py"), ("op01-f5-signer.go", "p7-op01-f5-signer.go"),
                             ("a1-genesis-credits.json", "A1_GENESIS_CREDITS.json"), ("role_binding.py", "role_binding.py"),
                             ("op01-route-probe.py", "p7-op01-route-probe.py"),
                             ("round49-http-contract.json", "ROUND49_OP01_HTTP.json")):
            shutil.copyfile(HERE / source, p7 / name)
        # The F5 builder source and the two binaries built from it come from the signed F5 builder and the
        # selected Go toolchain; the seal checks their presence only.
        for name in ("op01-f5-main.go", "op01-f5-seal-verify", "op01-f5-signer"):
            (p7 / name).write_bytes(b"isolated test fixture")
        for name, source in (("op01-genesis-appointment.bin", "initial-programme.bin"),
                             ("op01-base-profile.json", "round47-base-profile.json"),
                             ("op01-f5-public-manifest.json", "f5-public-manifest.json"),
                             ("op01-f5-r1-selection.json", "r1-selection.json")):
            shutil.copyfile(DATA / source, p7 / name)
        procedures = p7 / "procedures"
        procedures.mkdir()
        for name in json.loads((HERE / "OP01_PROCEDURE_INVENTORY.json").read_bytes())["members"]:
            shutil.copyfile(HERE / name, procedures / name)
        (p7 / "op01-genesis-hashes.json").write_text(json.dumps({"chain_id": "local-testnet"}) + "\n")
        node, c04, proofs = test_p7_op01_compose.fixture()
        # The tuple binds the sealed release and the configuration as the seal leaves it (role_binding).
        release = json.loads((self.cfg / "release.json").read_bytes())
        node.update(node_commit=release["native_source"]["node"]["commit"], source_tuple=release["native_source"],
                    binary_members=release["binary_members"],
                    config_sha256=role_binding.tuple_config_digests(self.cfg))
        for name, value in (("op01-node-tuple.json", node), ("op01-c04.json", c04), ("op01-proof-inputs.json", proofs)):
            (p7 / name).write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")
        composed = subprocess.run([sys.executable, "-B", str(HERE / "p7-op01-compose.py"), "compose",
                                   p7 / "op01-node-tuple.json", p7 / "op01-c04.json", p7 / "op01-proof-inputs.json",
                                   p7 / "op01-genesis-appointment.bin", p7 / "op01-f5-r1-selection.json",
                                   p7 / "op01-four-step.json"], capture_output=True, text=True)
        self.assertEqual(composed.returncode, 0, composed.stderr)
        (self.root / "p7-runtime.sha256").write_text("isolated test fixture\n")
        self.unsealed = {name: (self.cfg / name).read_bytes() for name in ("config_validator.toml", "config_observer.toml")}
        return p7

    def seal(self):
        return run("seal-package.py", self.root, self.root)

    def assert_refused(self, message):
        r = self.seal()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn(message.encode(), r.stderr)
        # Refused before anything is bound: no manifest, startup record or role configuration change.
        self.assertFalse((self.root / "manifest.json").exists())
        self.assertFalse((self.cfg / "drwa-startup-record.json").exists())
        self.assertEqual({name: (self.cfg / name).read_bytes() for name in self.unsealed}, self.unsealed)

    def plan(self):
        return json.loads((self.pkg / "p7/op01-four-step.json").read_bytes())


class FourStepSealTests(FourStepFixture, unittest.TestCase):
    def test_exact_four_step_package_seals_with_its_plan_bound(self):
        p7 = self.four_step_fixture()
        test_p7_op01_compose.runner.validate_plan(self.plan())
        r = self.seal()
        self.assertEqual(r.returncode, 0, r.stderr)
        members = json.loads((self.root / "manifest.json").read_text())["members"]
        plan = self.plan()
        for name, key in (("op01-node-tuple.json", "node_tuple_sha256"), ("op01-proof-inputs.json", "proof_inputs_sha256"),
                          ("op01-c04.json", "x70_c04_sha256"), ("op01-preseal-template.json", "preseal_template_sha256")):
            self.assertEqual(members["p7/" + name]["sha256"], plan[key], name)
        raw = (p7 / "op01-four-step.json").read_bytes()
        self.assertEqual(members["p7/op01-four-step.json"], {"sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)})

    def test_plan_must_bind_the_sealed_tuple_proof_and_c04_members(self):
        p7 = self.four_step_fixture()
        for name in ("op01-node-tuple.json", "op01-proof-inputs.json", "op01-c04.json"):
            original = (p7 / name).read_bytes()
            with self.subTest(member=name, change="altered"):
                (p7 / name).write_bytes(original + b"\n")
                self.assert_refused(PLAN_MEMBERS)
            with self.subTest(member=name, change="absent"):
                (p7 / name).unlink()
                self.assert_refused(PLAN_MEMBERS)
            (p7 / name).write_bytes(original)
        original = (p7 / "op01-four-step.json").read_bytes()
        for key in ("node_tuple_sha256", "proof_inputs_sha256", "x70_c04_sha256"):
            for value in ("0" * 64, None):
                with self.subTest(plan_field=key, value=value):
                    plan = json.loads(original)
                    if value is None:
                        del plan[key]
                    else:
                        plan[key] = value
                    (p7 / "op01-four-step.json").write_text(json.dumps(plan, sort_keys=True, indent=2) + "\n")
                    self.assert_refused(PLAN_MEMBERS)
        (p7 / "op01-four-step.json").write_bytes(original)
        self.assertEqual(self.seal().returncode, 0)

    def test_plan_must_name_the_immutable_preseal_template(self):
        p7 = self.four_step_fixture()
        original = (p7 / "op01-four-step.json").read_bytes()
        template = hashlib.sha256((p7 / "op01-preseal-template.json").read_bytes()).hexdigest()
        self.assertEqual(json.loads(original)["preseal_template_sha256"], template)
        for value in ("0" * 64, None):
            with self.subTest(value=value):
                plan = json.loads(original)
                if value is None:
                    del plan["preseal_template_sha256"]
                else:
                    plan["preseal_template_sha256"] = value
                (p7 / "op01-four-step.json").write_text(json.dumps(plan, sort_keys=True, indent=2) + "\n")
                self.assert_refused(PLAN_TEMPLATE)
        (p7 / "op01-four-step.json").write_bytes(original)
        self.assertEqual(self.seal().returncode, 0)

    def test_admitted_genesis_profile_and_f5_selection_are_required(self):
        p7 = self.four_step_fixture()

        def altered(path):
            def change():
                path.write_bytes(path.read_bytes() + b"\n")
            return change

        def absent(path):
            return path.unlink

        def profile_field(key, value):
            def change():
                profile = json.loads((self.cfg / "profile.json").read_bytes())
                profile[key] = value
                (self.cfg / "profile.json").write_text(json.dumps(profile))
            return change

        cases = {}
        for name in ("op01-base-profile.json", "op01-genesis-appointment.bin", "op01-preseal-template.json",
                     "op01-procedure-inventory.json", "op01-f5-public-manifest.json", "op01-f5-r1-selection.json"):
            cases[name + " altered"] = (p7 / name, altered(p7 / name))
        for name in ("op01-base-profile.json", "op01-genesis-appointment.bin", "op01-select-f5.py", "op01-compose.py",
                     "op01-exact-tuple.py", "op01-preseal-template.json", "op01-procedure-inventory.json",
                     "op01-f5-main.go", "op01-f5-public-manifest.json", "op01-f5-r1-selection.json"):
            cases[name + " absent"] = (p7 / name, absent(p7 / name))
        for name in ("initial-programme.bin", "drwa-synthetic-inputs.json"):
            cases["config " + name + " altered"] = (self.cfg / name, altered(self.cfg / name))
        private = self.pkg / "synthetic-authority-private.json"
        cases["private authority present"] = (private, lambda: private.write_text("{}"))
        cases["profile G6 differs"] = (self.cfg / "profile.json", profile_field("initial_programme_g6_sha256", "0" * 64))
        limits = json.loads((self.cfg / "profile.json").read_bytes())["initial_programme_limits"]
        cases["profile limits differ"] = (self.cfg / "profile.json",
                                          profile_field("initial_programme_limits", dict(limits, Records=limits["Records"] + 1)))
        for case, (path, change) in cases.items():
            original = path.read_bytes() if path.exists() else None
            with self.subTest(case=case):
                change()
                self.assert_refused(SELECTION)
            if original is None:
                path.unlink()
            else:
                path.write_bytes(original)
        self.assertEqual(self.seal().returncode, 0)

    def test_reviewed_procedure_archive_is_checked_at_seal(self):
        p7 = self.four_step_fixture()
        procedures = p7 / "procedures"
        breg = (procedures / "op01-breg.py").read_bytes()
        (procedures / "op01-breg.py").write_bytes(breg + b"\n# changed\n")
        self.assert_refused("OP01 reviewed procedure differs: op01-breg.py")
        (procedures / "op01-breg.py").write_bytes(breg)
        (procedures / "extra.py").write_text("")
        self.assert_refused("OP01 reviewed procedure members differ")
        (procedures / "extra.py").unlink()
        (procedures / "op01-breg.py").unlink()
        self.assert_refused("OP01 reviewed procedure members differ")
        (procedures / "op01-breg.py").write_bytes(breg)
        self.assertEqual(self.seal().returncode, 0)

    def test_any_one_four_step_member_selects_the_four_step_checks(self):
        p7 = self.four_step_fixture()
        held = self.root / "held-four-step-members"
        held.mkdir()
        for name in FOUR_STEP_ONLY:
            os.replace(p7 / name, held / name)
        for name in FOUR_STEP_ONLY:
            with self.subTest(member=name):
                shutil.copyfile(held / name, p7 / name)
                self.assert_refused(SELECTION)
                (p7 / name).unlink()
        # Without any of them the package is an ordinary P7 package and seals as one.
        self.assertEqual(self.seal().returncode, 0)


class FourStepLaunchLoadTests(FourStepFixture, unittest.TestCase):
    """The OP01 runner's launch-time load of the sealed four-step package (p7-op01-runner.py load_selected).

    The package is built as the R8 assembly built it: a provisional seal binds both role configurations, the exact
    tuple is captured from them, the plan is composed, and the final seal reproduces the provisional role binding
    byte for byte. Refusal cases change the sealed package and, where a self-consistent manifest is needed to
    reach the check, rewrite the manifest's member inventory and native identity as seal-package.py computes them."""

    def fresh(self, before_seal=None):
        self.setUp()
        p7 = self.four_step_fixture()
        # Static-review members: loopback P2P, proxy and seednode listeners, and the material tool.
        listen = '[Node.Transports.TCP]\nListenAddress = "/ip4/127.0.0.1/tcp/%d"\n'
        (self.cfg / "p2p.toml").write_text(listen)
        (self.pkg / "seednode/config/p2p.toml").write_text(listen)
        (self.pkg / "proxy/config/config.toml").write_text("[GeneralSettings]\nServerPort = 7950\n")
        with (self.pkg / "local-overrides.sh").open("a") as out:
            out.write("SEEDNODE_IP=127.0.0.1\n")
        (self.pkg / "synthetic-material-tool").write_bytes(b"isolated test fixture")
        r = run("make-profile.py", self.pkg, self.root / "sources.json", PROFILE_SHA)
        self.assertEqual(r.returncode, 0, r.stderr)
        sdk = self.root / "runner-source/packages/multiversx-execution-driver"
        (sdk / "dist").mkdir(parents=True)
        shutil.copyfile(HERE / "p7-op01-signing-bytes.mjs", sdk / "p7-op01-signing-bytes.mjs")
        shutil.copyfile(HERE / "p7-hash-original.mjs", sdk / "p7-hash-original.mjs")
        (sdk / "dist/index.js").write_text("// isolated test fixture\n")
        self.write_runtime(("p7-hash-original.mjs", "p7-op01-signing-bytes.mjs", "dist/index.js"))
        if before_seal:
            before_seal()
        # Provisional seal without the tuple, proofs and plan; then the exact tuple of the sealed configuration.
        held = self.root / "held"
        held.mkdir()
        for name in ("op01-node-tuple.json", "op01-proof-inputs.json", "op01-four-step.json"):
            os.replace(p7 / name, held / name)
        r = self.seal()
        self.assertEqual(r.returncode, 0, r.stderr)
        names = ("nodesSetup.json", "genesis.json", "profile.json", "release.json", "drwa-synthetic-inputs.json",
                 "initial-programme.bin", "deployment-identity.bin", "drwa.toml", "config_validator.toml",
                 "config_observer.toml")
        configs = {name: hashlib.sha256((self.cfg / name).read_bytes()).hexdigest() for name in names}
        marker = "\n[[GeneralSettings.DRWAInitialProgrammeInputs]]\n"
        for role in ("validator", "observer"):
            path = self.cfg / f"config_{role}.toml"
            text = path.read_text()
            self.assertEqual(text.count(marker), 1)
            path.write_text(text.split(marker)[0])
        (self.cfg / "drwa-startup-record.json").unlink()
        release = json.loads((self.cfg / "release.json").read_bytes())
        node = json.loads((held / "op01-node-tuple.json").read_bytes())
        node.update(node_commit=release["native_source"]["node"]["commit"], source_tuple=release["native_source"],
                    binary_members=release["binary_members"], config_sha256=configs)
        (p7 / "op01-node-tuple.json").write_text(json.dumps(node, sort_keys=True, indent=2) + "\n")
        os.replace(held / "op01-proof-inputs.json", p7 / "op01-proof-inputs.json")
        self.compose()
        r = self.seal()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual({name: hashlib.sha256((self.cfg / name).read_bytes()).hexdigest() for name in names}, configs)
        return hashlib.sha256((self.root / "manifest.json").read_bytes()).hexdigest()

    def write_runtime(self, names):
        prefix = "runner-source/packages/multiversx-execution-driver/"
        (self.root / "p7-runtime.sha256").write_text("".join(
            hashlib.sha256((self.root / prefix / name).read_bytes()).hexdigest() + "  " + prefix + name + "\n"
            for name in names))

    def compose(self):
        p7 = self.pkg / "p7"
        (p7 / "op01-four-step.json").unlink(missing_ok=True)
        composed = subprocess.run([sys.executable, "-B", str(HERE / "p7-op01-compose.py"), "compose",
                                   p7 / "op01-node-tuple.json", p7 / "op01-c04.json", p7 / "op01-proof-inputs.json",
                                   p7 / "op01-genesis-appointment.bin", p7 / "op01-f5-r1-selection.json",
                                   p7 / "op01-four-step.json"], capture_output=True, text=True)
        self.assertEqual(composed.returncode, 0, composed.stderr)

    def remanifest(self, **fields):
        """A self-consistent manifest for the package as it now is, as seal-package.py computes it."""
        path = self.root / "manifest.json"
        manifest = json.loads(path.read_bytes())
        files = sorted((p for p in self.pkg.rglob("*") if p.is_file()),
                       key=lambda p: os.fsencode("./" + str(p.relative_to(self.pkg))))
        members = {str(p.relative_to(self.pkg)): {"sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
                                                  "bytes": p.stat().st_size} for p in files}
        raw = b"".join(members[str(p.relative_to(self.pkg))]["sha256"].encode() + b"  " +
                       os.fsencode("./" + str(p.relative_to(self.pkg))) + b"\0" for p in files)
        manifest.update(members=members, member_count=len(members),
                        native_package_identity={"sha256": hashlib.sha256(raw).hexdigest()}, **fields)
        path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def runtime_sha(self):
        return hashlib.sha256((self.root / "p7-runtime.sha256").read_bytes()).hexdigest()

    def edit_json(self, path, change):
        value = json.loads(path.read_bytes())
        change(value)
        path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")

    def load(self, expected):
        return test_p7_op01_compose.runner.load_selected(self.root, expected)

    def test_exact_sealed_four_step_package_loads(self):
        expected = self.fresh()
        assembly, manifest, plan = self.load(expected)
        self.assertEqual(assembly, self.root.resolve())
        self.assertEqual(plan, self.plan())
        self.assertEqual(manifest["members"]["p7/op01-four-step.json"]["sha256"],
                         hashlib.sha256((self.pkg / "p7/op01-four-step.json").read_bytes()).hexdigest())

    def test_launch_refuses_a_package_that_differs_from_its_selection(self):
        p7 = lambda name: self.pkg / "p7" / name
        sdk = lambda name: self.root / "runner-source/packages/multiversx-execution-driver" / name

        def append(path):
            with path.open("ab") as out:
                out.write(b"\n")

        def plan_field(key, value):
            def change():
                self.edit_json(p7("op01-four-step.json"), lambda plan: plan.__setitem__(key, value))
                return self.remanifest()
            return change

        def codec_absent():
            self.write_runtime(("p7-hash-original.mjs", "dist/index.js"))
            return self.remanifest(p7_runtime_sha256=self.runtime_sha())

        def tuple_roles():
            self.edit_json(p7("op01-node-tuple.json"), lambda node: node.__setitem__("binary_members", {}))
            self.compose()
            return self.remanifest()

        def c04_schema():
            self.edit_json(p7("op01-c04.json"), lambda c04: c04.__setitem__("schema", "p7-op01-c04-v0"))
            digest = hashlib.sha256(p7("op01-c04.json").read_bytes()).hexdigest()
            self.edit_json(p7("op01-four-step.json"), lambda plan: plan.__setitem__("x70_c04_sha256", digest))
            return self.remanifest()

        def node_moved():
            # F-1: the static review compares the manifest's node only with the unsealed sources.json; a manifest
            # whose node moved together with sources.json reaches the plan's node check.
            path = self.root / "sources.json"
            sources = json.loads(path.read_bytes())
            sources["node"] = dict(sources["node"], commit="c" * 40)
            path.write_text(json.dumps(sources))
            return self.remanifest(node=sources["node"])

        def after(change, remanifest=True):
            def run_change():
                change()
                if remanifest:
                    return self.remanifest()
                return hashlib.sha256((self.root / "manifest.json").read_bytes()).hexdigest()
            return run_change

        seen = []
        cases = [
            ("selected manifest differs", lambda: "0" * 64),
            ("member differs: p7/op01-four-step.json", after(lambda: append(p7("op01-four-step.json")), False)),
            ("pinned P7 SDK runtime inventory differs",
             after(lambda: append(self.root / "p7-runtime.sha256"), False)),
            ("pinned P7 SDK runtime member differs", after(lambda: append(sdk("dist/index.js")), False)),
            ("native SDK signing/hash codec is not sealed", codec_absent),
            ("OP01 signer or seal-verifier member absent", after(lambda: p7("op01-f5-signer").unlink())),
            ("OP01 F5 public selection or private package boundary differs",
             after(lambda: (self.pkg / "synthetic-authority-private.json").write_text("{}"))),
            ("four-step selected packet is not sealed", after(lambda: p7("op01-four-step.json").unlink())),
            ("OP01 exact package or F5 identity differs", plan_field("scope", "SYNTHETIC-OTHER")),
            ("exact OP01 native key derivation is not sealed", plan_field("binding_schema", "op01-native-keys-v0")),
            ("OP01 selected procedure inventory differs",
             after(lambda: append(p7("op01-procedure-inventory.json")))),
            ("OP01 reviewed procedure differs: op01-breg.py", after(lambda: append(p7("procedures/op01-breg.py")))),
            ("OP01 immutable preseal template or composer absent", after(lambda: p7("op01-compose.py").unlink())),
            ("OP01 immutable preseal template or composer absent",
             after(lambda: append(p7("op01-preseal-template.json")))),
            ("OP01 exact tuple or proof member differs", after(lambda: append(p7("op01-proof-inputs.json")))),
            ("OP01 tuple differs from selected native topology/genesis", tuple_roles),
            ("OP01 tuple config bytes differ from sealed package", after(lambda: append(self.cfg / "genesis.json"))),
            ("genesis appointment is not the selected sealed member",
             plan_field("genesis_appointment_sha256", "0" * 64)),
            ("X70 numerical oracle is not the selected sealed member", plan_field("x70_c04_sha256", "0" * 64)),
            ("X70 four-step numerical packet differs", c04_schema),
            ("selected node tuple differs", node_moved),
        ]
        for message, change in cases:
            with self.subTest(refusal=message, case=len(seen)):
                seen.append(message)
                self.fresh()
                expected = change()
                with self.assertRaises(ValueError) as refused:
                    self.load(expected)
                self.assertEqual(str(refused.exception), message)

    def test_launch_refuses_every_reachable_load_selected_condition(self):
        """Entry 316 sweep after F-1: every load_selected condition a guard-removal mutant left alive and that a
        package can reach. Each case changes one thing and rewrites a self-consistent manifest, as seal-package.py
        writes it; the refusal is the exact message of that condition."""
        p7 = lambda name: self.pkg / "p7" / name
        sha = lambda path: hashlib.sha256(path.read_bytes()).hexdigest()

        def appended(name):
            def change():
                with p7(name).open("ab") as out:
                    out.write(b"\n")
                return self.remanifest()
            return change

        def absent(name):
            def change():
                p7(name).unlink()
                return self.remanifest()
            return change

        def tuple_edit(edit):
            # The plan still binds the exact edited tuple member; only the tuple's content differs from the plan.
            def change():
                self.edit_json(p7("op01-node-tuple.json"), edit)
                digest = sha(p7("op01-node-tuple.json"))
                self.edit_json(p7("op01-four-step.json"), lambda plan: plan.__setitem__("node_tuple_sha256", digest))
                return self.remanifest()
            return change

        def runtime_line(name):
            def change():
                extra = self.root / "p7-runtime-extra.txt"
                extra.write_text("isolated test fixture\n")
                with (self.root / "p7-runtime.sha256").open("a") as out:
                    out.write(sha(extra) + "  " + name + "\n")
                return self.remanifest(p7_runtime_sha256=self.runtime_sha())
            return change

        def configs(edit):
            def change_configs(node):
                node["config_sha256"] = edit(node["config_sha256"])
            return change_configs

        TOPOLOGY = "OP01 tuple differs from selected native topology/genesis"
        cases = [
            ("OP01 F5 public selection or private package boundary differs", appended("op01-f5-public-manifest.json")),
            ("OP01 F5 public selection or private package boundary differs", appended("op01-f5-r1-selection.json")),
            ("exact OP01 native key derivation is not sealed", absent("procedures/op01-key-bindings.py")),
            ("OP01 immutable preseal template or composer absent", absent("op01-preseal-template.json")),
            (TOPOLOGY, tuple_edit(lambda node: node.__setitem__("node_commit", "ab" * 20))),
            (TOPOLOGY, tuple_edit(lambda node: node.__setitem__("domain_hex", "00" * 32))),
            (TOPOLOGY, tuple_edit(lambda node: node.__setitem__("genesis_shard_hash", "00" * 32))),
            (TOPOLOGY, tuple_edit(lambda node: node.__setitem__("genesis_meta_hash", "00" * 32))),
            (TOPOLOGY, tuple_edit(lambda node: node.__setitem__("issuer_shard", 2))),
            (TOPOLOGY, tuple_edit(lambda node: node.__setitem__("roles", list(reversed(node["roles"]))))),
            (TOPOLOGY, tuple_edit(lambda node: node["source_tuple"].__setitem__("extra", {"commit": "ab" * 20}))),
            (TOPOLOGY, tuple_edit(configs(lambda digests: sorted(digests)))),
            (TOPOLOGY, tuple_edit(configs(lambda digests: {k: v for k, v in digests.items() if k != "drwa.toml"}))),
            (TOPOLOGY, tuple_edit(configs(lambda digests: dict(digests, **{"drwa.toml": "X" * 64})))),
            ("genesis appointment is not the selected sealed member", absent("op01-genesis-appointment.bin")),
            ("X70 numerical oracle is not the selected sealed member", absent("op01-c04.json")),
            ("OP01 exact tuple or proof member differs", absent("op01-proof-inputs.json")),
            ("pinned P7 SDK runtime member differs", runtime_line("p7-runtime-extra.txt")),
            ("pinned P7 SDK runtime member differs", runtime_line("runner-source/../p7-runtime-extra.txt")),
        ]
        for index, (message, change) in enumerate(cases):
            with self.subTest(refusal=message, case=index):
                self.fresh()
                expected = change()
                with self.assertRaises(ValueError) as refused:
                    self.load(expected)
                self.assertEqual(str(refused.exception), message)

    def test_launch_refuses_native_prices_that_differ_from_the_plan(self):
        # The plan's prices are the X65 tariff (compose and validate_plan require it); the tuple binds the sealed
        # overlay, so a sealed overlay with another price is refused when the plan is loaded.
        def price():
            path = self.cfg / "drwa.toml"
            text = path.read_text()
            self.assertEqual(text.count("\nIntentGas = 351000000 "), 1)
            path.write_text(text.replace("\nIntentGas = 351000000 ", "\nIntentGas = 351000001 "))
        expected = self.fresh(before_seal=price)
        with self.assertRaises(ValueError) as refused:
            self.load(expected)
        self.assertEqual(str(refused.exception), "selected synthetic native prices differ")


class FourStepSelectorTests(unittest.TestCase):
    """prepare.sh refuses OP01 four-step inputs unless the four-step selector is exactly 1."""

    INPUTS = ("DRWA_P7_OP01_FOUR_STEP_INPUT", "DRWA_P7_OP01_FOUR_STEP_SHA256", "DRWA_P7_F5_BUILDER_REPO",
              "DRWA_P7_F5_MATERIAL_DIR", "DRWA_P7_F5_R1_SELECTION_INPUT", "DRWA_P7_OP01_GENESIS_APPOINTMENT",
              "DRWA_P7_OP01_GENESIS_APPOINTMENT_SHA256", "DRWA_P7_OP01_BASE_INPUT", "DRWA_P7_OP01_BASE_SHA256",
              "DRWA_P7_OP01_C04_INPUT", "DRWA_P7_OP01_C04_SHA256", "DRWA_P7_OP01_NODE_TUPLE_INPUT",
              "DRWA_P7_OP01_NODE_TUPLE_SHA256", "DRWA_P7_OP01_PROOFS_INPUT", "DRWA_P7_OP01_PROOFS_SHA256",
              "DRWA_P7_OP01_EXPECTED_NODE_COMMIT")

    def prepare(self, **selected):
        env = {k: v for k, v in os.environ.items() if not k.startswith("DRWA_")}
        env.update(selected)
        return subprocess.run(["bash", str(HERE / "prepare.sh"), *["/nonexistent"] * 6],
                              capture_output=True, text=True, env=env)

    def test_op01_inputs_require_the_four_step_selector(self):
        for selector in ({}, {"DRWA_P7_OP01_FOUR_STEP": "0"}):
            for variable in self.INPUTS:
                with self.subTest(selector=selector, variable=variable):
                    r = self.prepare(**selector, **{variable: "/nonexistent"})
                    self.assertEqual(r.returncode, 2)
                    self.assertIn("OP01 inputs require four-step selector", r.stderr)

    def test_four_step_selector_is_zero_or_one(self):
        for selector in ("2", "yes", " 1"):
            with self.subTest(selector=selector):
                r = self.prepare(DRWA_P7_OP01_FOUR_STEP=selector)
                self.assertEqual(r.returncode, 2)
                self.assertIn("invalid OP01 four-step selector", r.stderr)


if __name__ == "__main__":
    unittest.main()
