"""Offline: an OP01 four-step package built in prepare.sh's own order loads at launch (R9 ordering defect).

prepare.sh captures the exact node tuple (p7-op01-exact-tuple.py) and composes the four-step plan before
seal-package.py appends its DRWA sections to both role configurations. The tuple bound the unsealed role
configurations, so the launch-time load (p7-op01-runner.py load_selected) refused the sealed package with "OP01 tuple
config bytes differ from sealed package"; R8 worked around it outside the repository with a provisional seal. These
tests build the package in prepare.sh's order with the real exact-tuple, composer and seal, then run the runner's own
launch-time load and the assembly-time load check. No node, F5 material, key, operator or network."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from test_package import HERE, run
import test_op01_four_step_seal
import test_p7_op01_compose

import role_binding

records = test_p7_op01_compose.composer.records
DOMAIN = bytes(range(32))


class PrepareOrderTests(test_op01_four_step_seal.FourStepFixture, unittest.TestCase):
    def prepare_order(self, before_tuple=None, after_tuple=None, seal=True, before_profile=None):
        """The members prepare.sh lays out, then its steps in its order: native genesis outputs, the exact tuple,
        the composed plan, the seal. Returns the seal's result."""
        p7 = self.four_step_fixture()
        # prepare.sh has neither the tuple nor the plan before its exact-tuple step.
        for name in ("op01-node-tuple.json", "op01-four-step.json"):
            (p7 / name).unlink()
        # Static-review members, as the launch-load fixture lays them out.
        listen = '[Node.Transports.TCP]\nListenAddress = "/ip4/127.0.0.1/tcp/%d"\n'
        (self.cfg / "p2p.toml").write_text(listen)
        (self.pkg / "seednode/config/p2p.toml").write_text(listen)
        (self.pkg / "proxy/config/config.toml").write_text("[GeneralSettings]\nServerPort = 7950\n")
        with (self.pkg / "local-overrides.sh").open("a") as out:
            out.write("SEEDNODE_IP=127.0.0.1\n")
        (self.pkg / "synthetic-material-tool").write_bytes(b"isolated test fixture")
        sdk = self.root / "runner-source/packages/multiversx-execution-driver"
        (sdk / "dist").mkdir(parents=True)
        shutil.copyfile(HERE / "p7-op01-signing-bytes.mjs", sdk / "p7-op01-signing-bytes.mjs")
        shutil.copyfile(HERE / "p7-hash-original.mjs", sdk / "p7-hash-original.mjs")
        (sdk / "dist/index.js").write_text("// isolated test fixture\n")
        FourStepLoad = test_op01_four_step_seal.FourStepLaunchLoadTests
        FourStepLoad.write_runtime(self, ("p7-hash-original.mjs", "p7-op01-signing-bytes.mjs", "dist/index.js"))
        # The native fresh-genesis outputs the exact tuple reads (derive-genesis in prepare.sh): eight validators,
        # the deployment identity record and the genesis hash inventory.
        setup = json.loads((self.cfg / "nodesSetup.json").read_bytes())
        setup["initialNodes"] = [{"pubkey": f"{i:02x}" * 96, "address": "erd1fixture"} for i in range(8)]
        (self.cfg / "nodesSetup.json").write_text(json.dumps(setup))
        header = b"isolated test fixture metachain genesis header"
        meta = hashlib.blake2b(header, digest_size=32).digest()
        (self.cfg / "deployment-identity.bin").write_bytes(
            records.frame(b"DRWA/DEPLOYMENT-IDENTITY/v1", b"local-testnet", bytes(4), header, meta, DOMAIN))
        (p7 / "op01-genesis-hashes.json").write_text(json.dumps({
            "chain_id": "local-testnet", "genesis_meta_hash": meta.hex(), "domain_hex": DOMAIN.hex(),
            "genesis_shard_hashes": {"0": "bc" * 32, "1": "cd" * 32, "2": "de" * 32}}) + "\n")
        if before_profile:
            before_profile()
        r = run("make-profile.py", self.pkg, self.root / "sources.json", test_op01_four_step_seal.PROFILE_SHA)
        self.assertEqual(r.returncode, 0, r.stderr)
        if before_tuple:
            before_tuple()
        commit = json.loads((self.cfg / "release.json").read_bytes())["native_source"]["node"]["commit"]
        captured = subprocess.run([sys.executable, "-B", str(HERE / "p7-op01-exact-tuple.py"), str(self.root), commit,
                                   str(p7 / "op01-node-tuple.json")], capture_output=True, text=True)
        self.assertEqual(captured.returncode, 0, captured.stderr)
        test_op01_four_step_seal.FourStepLaunchLoadTests.compose(self)
        if after_tuple:
            after_tuple()
        self.unsealed = {name: (self.cfg / name).read_bytes() for name in ("config_validator.toml", "config_observer.toml")}
        return self.seal() if seal else None

    def load(self):
        expected = hashlib.sha256((self.root / "manifest.json").read_bytes()).hexdigest()
        return test_p7_op01_compose.runner.load_selected(self.root, expected)

    def test_package_built_in_prepare_order_loads_at_launch(self):
        r = self.prepare_order()
        self.assertEqual(r.returncode, 0, r.stderr)
        # The launch-time load accepts the exact package (it refused it with "OP01 tuple config bytes differ from
        # sealed package" when the tuple bound the unsealed role configurations).
        assembly, manifest, plan = self.load()
        tuple_input = json.loads((self.pkg / "p7/op01-node-tuple.json").read_bytes())
        # The tuple binds the role configurations as sealed, not as they were when it was captured.
        for role in ("validator", "observer"):
            name = f"config_{role}.toml"
            self.assertNotEqual(hashlib.sha256(self.unsealed[name]).hexdigest(), tuple_input["config_sha256"][name])
            self.assertEqual(hashlib.sha256((self.cfg / name).read_bytes()).hexdigest(),
                             tuple_input["config_sha256"][name])
        self.assertEqual(plan["node_tuple_sha256"],
                         hashlib.sha256((self.pkg / "p7/op01-node-tuple.json").read_bytes()).hexdigest())
        # prepare.sh's assembly-time check runs the sealed runner's own load on the exact package.
        checked = subprocess.run([sys.executable, "-B", str(HERE / "p7-op01-load-check.py"), str(self.root)],
                                 capture_output=True, text=True)
        self.assertEqual(checked.returncode, 0, checked.stderr)
        self.assertIn("OP01 sealed package accepted by the launch-time load", checked.stdout)

    def test_seal_refuses_a_tuple_of_the_unsealed_role_configuration(self):
        # The defect itself: a tuple that binds the role configurations before the seal appends its sections.
        def unsealed_digests():
            path = self.pkg / "p7/op01-node-tuple.json"
            node = json.loads(path.read_bytes())
            for role in ("validator", "observer"):
                name = f"config_{role}.toml"
                node["config_sha256"][name] = hashlib.sha256((self.cfg / name).read_bytes()).hexdigest()
            path.write_text(json.dumps(node, sort_keys=True, indent=2) + "\n")
            test_op01_four_step_seal.FourStepLaunchLoadTests.compose(self)
        self.prepare_order(after_tuple=unsealed_digests, seal=False)
        self.assert_refused("OP01 tuple config digests differ from the sealed configuration")

    def test_seal_refuses_any_tuple_config_digest_that_differs(self):
        for name in role_binding.TUPLE_CONFIGS:
            with self.subTest(config=name):
                self.setUp()

                def other_digest():
                    path = self.pkg / "p7/op01-node-tuple.json"
                    node = json.loads(path.read_bytes())
                    node["config_sha256"][name] = "0" * 64
                    path.write_text(json.dumps(node, sort_keys=True, indent=2) + "\n")
                    test_op01_four_step_seal.FourStepLaunchLoadTests.compose(self)
                self.prepare_order(after_tuple=other_digest, seal=False)
                self.assert_refused("OP01 tuple config digests differ from the sealed configuration")

    def test_seal_refuses_a_configuration_changed_after_the_tuple(self):
        # A configuration member changed between the tuple and the seal (the R7/R8 reseal class).
        def changed():
            with (self.cfg / "genesis.json").open("ab") as out:
                out.write(b"\n")
        self.prepare_order(after_tuple=changed, seal=False)
        self.assert_refused("OP01 tuple config digests differ from the sealed configuration")

    def test_seal_refuses_a_tuple_of_another_release(self):
        for field, value in (("node_commit", "ef" * 20), ("source_tuple", {"proxy": {"commit": "ef" * 20}}),
                             ("binary_members", {})):
            with self.subTest(field=field):
                self.setUp()

                def other_release():
                    path = self.pkg / "p7/op01-node-tuple.json"
                    node = json.loads(path.read_bytes())
                    node[field] = dict(node[field], **value) if field == "source_tuple" else value
                    if field == "node_commit":
                        node["source_tuple"]["node"]["commit"] = value
                    path.write_text(json.dumps(node, sort_keys=True, indent=2) + "\n")
                    test_op01_four_step_seal.FourStepLaunchLoadTests.compose(self)
                self.prepare_order(after_tuple=other_release, seal=False)
                self.assert_refused("OP01 tuple differs from the sealed release")

    def test_seal_refuses_a_four_step_package_without_the_shared_role_binding(self):
        for change in ("absent", "altered"):
            with self.subTest(change=change):
                self.setUp()

                def binding():
                    path = self.pkg / "p7/role_binding.py"
                    if change == "absent":
                        path.unlink()
                    else:
                        with path.open("a") as out:
                            out.write("# altered\n")
                self.prepare_order(after_tuple=binding, seal=False)
                self.assert_refused(test_op01_four_step_seal.SELECTION)

    def test_seal_refuses_a_four_step_package_without_the_run_route_members(self):
        # The run's read-only route rehearsal executes p7/op01-route-probe.py from the package (R8 RUN_INNER).
        for name in ("op01-route-probe.py", "round49-http-contract.json"):
            for change in ("absent", "altered"):
                with self.subTest(member=name, change=change):
                    self.setUp()

                    def member():
                        path = self.pkg / "p7" / name
                        if change == "absent":
                            path.unlink()
                        else:
                            with path.open("a") as out:
                                out.write("\n")
                    self.prepare_order(after_tuple=member, seal=False)
                    self.assert_refused(test_op01_four_step_seal.SELECTION)

    def test_prepare_ships_the_run_route_members(self):
        text = (HERE / "prepare.sh").read_text()
        block = text.split(' if [[ "$p7_op01_four_step" == 1 ]]; then\n  cp "$here/p7-op01-compose.py"', 1)[1].split("\n fi\n", 1)[0]
        self.assertIn('cp "$here/p7-op01-route-probe.py" "$pkg/p7/op01-route-probe.py"', block)
        self.assertIn('cp "$here/ROUND49_OP01_HTTP.json" "$pkg/p7/round49-http-contract.json"', block)

    def test_role_binding_is_the_seal_binding_byte_for_byte(self):
        r = self.prepare_order()
        self.assertEqual(r.returncode, 0, r.stderr)
        for role in ("validator", "observer"):
            sealed = (self.cfg / f"config_{role}.toml").read_bytes()
            self.assertEqual(sealed, self.unsealed[f"config_{role}.toml"] + role_binding.binding(self.cfg).encode())
            # An already bound configuration is accepted only when it is exactly the seal's own binding.
            self.assertEqual(role_binding.sealed_role_config(self.cfg, role), sealed)
        path = self.cfg / "config_observer.toml"
        path.write_bytes(path.read_bytes().replace(b"MaxOpenFiles = 1", b"MaxOpenFiles = 2"))
        with self.assertRaisesRegex(ValueError, "role configuration binding differs from the seal: observer"):
            role_binding.tuple_config_digests(self.cfg)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def pins(root, proofs):
    """Every pin p7-op01-complete.sh requires, as the operator records them from the pre-proof pass: the proofs,
    the tuple they were signed for, the C04 packet, the pre-proof inventory (written now, as prepare.sh writes it
    when it stops) and the plan composed from those exact inputs beside the package."""
    p7 = Path(root) / "package/p7"
    written = subprocess.run([sys.executable, "-B", str(HERE / "p7-op01-pre-proof-inventory.py"), "write", str(root)],
                             capture_output=True, text=True, check=True).stdout.strip()
    with tempfile.TemporaryDirectory() as temp:
        subprocess.run([sys.executable, "-B", str(HERE / "p7-op01-compose.py"), "compose", str(p7 / "op01-node-tuple.json"),
                        str(p7 / "op01-c04.json"), str(proofs), str(p7 / "op01-genesis-appointment.bin"),
                        str(p7 / "op01-f5-r1-selection.json"), str(Path(temp) / "plan.json")], check=True,
                       capture_output=True)
        plan = sha(Path(temp) / "plan.json")
    return {"DRWA_P7_OP01_PROOFS_INPUT": str(proofs), "DRWA_P7_OP01_PROOFS_SHA256": sha(proofs),
            "DRWA_P7_OP01_NODE_TUPLE_SHA256": sha(p7 / "op01-node-tuple.json"),
            "DRWA_P7_OP01_C04_SHA256": sha(p7 / "op01-c04.json"), "DRWA_P7_OP01_PRE_PROOF_SHA256": written,
            "DRWA_P7_OP01_FOUR_STEP_SHA256": plan,
            "DRWA_NATIVE_HISTORY_BYTES": "8388608", "DRWA_NATIVE_HISTORY_ENTRIES": "32768"}


class PreProofInventoryTests(unittest.TestCase):
    def test_inventory_write_refuses_a_scratch_directory(self):
        inventory = test_op01_four_step_seal.test_package.load("pre_proof_inventory", "p7-op01-pre-proof-inventory.py")
        for scratch in ("package/.derive-abc123", ".op01-plan-abc123", ".op01-tuple-abc123"):
            with self.subTest(case=scratch), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                (root / "package").mkdir()
                (root / "package/member").write_text("x")
                (root / scratch).mkdir()
                with self.assertRaisesRegex(ValueError, "OP01 assembly has a scratch directory: " + scratch):
                    inventory.write(root)
                self.assertFalse((root / inventory.NAME).exists())


class PreProofCompletionTests(test_op01_four_step_seal.FourStepFixture, unittest.TestCase):
    """prepare.sh stops an OP01 four-step build before the seal until the proof inputs exist;
    p7-op01-complete.sh completes that same assembly and refuses anything else."""

    def test_prepare_stops_before_the_seal_without_proof_inputs(self):
        text = (HERE / "prepare.sh").read_text()
        tuple_step = text.index('python3 "$here/p7-op01-exact-tuple.py"')
        stop = text.index('echo "OP01 pre-proof assembly; nothing sealed.')
        seal = text.index('python3 "$here/seal-package.py" "$a"')
        self.assertLess(tuple_step, stop)
        self.assertLess(stop, seal)
        branch = text[tuple_step:seal]
        self.assertIn('if [[ -n "$p7_op01_c04_pin" && -n "$p7_op01_proofs_pin" ]]; then', branch)
        self.assertRegex(branch, r'\n else\n(  #[^\n]*\n)*  inventory=\$\(PYTHONDONTWRITEBYTECODE=1 python3 "\$here/p7-op01-pre-proof-inventory\.py" write "\$a"\)\n(  #[^\n]*\n)*  echo "OP01 pre-proof assembly; nothing sealed\.[^\n]*\n  exit 0\n fi\nfi\nPYTHONDONTWRITEBYTECODE=1 $')

    def complete(self, assembly, **env):
        selected = {k: v for k, v in os.environ.items() if not k.startswith("DRWA_")}
        selected.update(env)
        return subprocess.run(["bash", str(HERE / "p7-op01-complete.sh"), str(assembly)], capture_output=True,
                              text=True, env=selected)

    def pre_proof(self):
        p7 = self.four_step_fixture()
        for name in ("op01-proof-inputs.json", "op01-four-step.json"):
            (p7 / name).unlink()
        proofs = self.root.parent / (self.root.name + "-proofs.json")
        proofs.write_text(json.dumps(test_p7_op01_compose.fixture()[2]))
        self.addCleanup(proofs.unlink)
        return p7, proofs, pins(self.root, proofs)

    def test_completion_refuses_anything_but_an_unsealed_pre_proof_assembly(self):
        p7, proofs, env = self.pre_proof()
        cases = (("sealed", lambda: (self.root / "manifest.json").write_text("{}"),
                  lambda: (self.root / "manifest.json").unlink()),
                 ("plan present", lambda: (p7 / "op01-four-step.json").write_text("{}"),
                  lambda: (p7 / "op01-four-step.json").unlink()),
                 ("proofs present", lambda: (p7 / "op01-proof-inputs.json").write_text("{}"),
                  lambda: (p7 / "op01-proof-inputs.json").unlink()))
        for label, change, undo in cases:
            with self.subTest(case=label):
                change()
                r = self.complete(self.root, **env)
                undo()
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("OP01 completion requires an unsealed OP01 pre-proof assembly", r.stderr)
        tuple_raw = (p7 / "op01-node-tuple.json").read_bytes()
        (p7 / "op01-node-tuple.json").unlink()
        r = self.complete(self.root, **env)
        self.assertIn("OP01 completion requires an unsealed OP01 pre-proof assembly", r.stderr)
        (p7 / "op01-node-tuple.json").write_bytes(tuple_raw)

    def test_completion_requires_pinned_proofs_and_the_tuple_they_were_signed_for(self):
        p7, proofs, env = self.pre_proof()
        for label, change in (("no proofs", {"DRWA_P7_OP01_PROOFS_INPUT": ""}),
                              ("proofs pin differs", {"DRWA_P7_OP01_PROOFS_SHA256": "0" * 64}),
                              ("no proofs pin", {"DRWA_P7_OP01_PROOFS_SHA256": ""})):
            with self.subTest(case=label):
                r = self.complete(self.root, **dict(env, **change))
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("OP01 completion requires the signed proof inputs and their SHA-256 pin", r.stderr)
        for label, change in (("no tuple pin", {"DRWA_P7_OP01_NODE_TUPLE_SHA256": ""}),
                              ("other tuple", {"DRWA_P7_OP01_NODE_TUPLE_SHA256": "0" * 64})):
            with self.subTest(case=label):
                r = self.complete(self.root, **dict(env, **change))
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("OP01 completion requires the pre-proof tuple pin the proofs were signed for", r.stderr)
        self.assertFalse((p7 / "op01-proof-inputs.json").exists())
        self.assertFalse((self.root / "manifest.json").exists())

    def test_completion_verifies_the_archived_deploy_tools_from_the_repository_root(self):
        # The assembly's archived Deploy source is the whole repository at its recorded commit (prepare.sh archives
        # from the repository root); the completion must verify it the same way, then reach its next check.
        p7, proofs, env = self.pre_proof()
        top = subprocess.run(["git", "-C", str(HERE), "rev-parse", "--show-toplevel"], capture_output=True, text=True,
                             check=True).stdout.strip()
        commit = subprocess.run(["git", "-C", top, "rev-parse", "HEAD"], capture_output=True, text=True,
                                check=True).stdout.strip()
        (self.root / "deploy-source").mkdir()
        archive = subprocess.run(["git", "-C", top, "archive", commit], capture_output=True, check=True).stdout
        subprocess.run(["tar", "-x", "-C", str(self.root / "deploy-source")], input=archive, check=True)
        sources = json.loads((self.root / "sources.json").read_bytes())
        sources["deploy"] = {"commit": commit, "tree": "0" * 40}
        (self.root / "sources.json").write_text(json.dumps(sources))
        # The pre-proof pass would have recorded these too: write its inventory again over the assembly as it is.
        (self.root / "op01-pre-proof-inventory.json").unlink()
        env = pins(self.root, proofs)
        r = self.complete(self.root, **env)
        self.assertNotIn("source differs", r.stderr)
        self.assertNotIn("source inventory differs", r.stderr)
        # Next check: the fresh tuple capture for the pinned Node (the fixture's release names another node).
        self.assertIn("pushed selected node commit differs", r.stderr)
        self.assertFalse((p7 / "op01-proof-inputs.json").exists())
        self.assertFalse((self.root / "manifest.json").exists())

    def test_completion_runs_only_the_assemblys_own_deploy_tools(self):
        p7, proofs, env = self.pre_proof()
        # The fixture's assembly has no archived Deploy source of its recorded commit: refused before any change.
        r = self.complete(self.root, **env)
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse((p7 / "op01-proof-inputs.json").exists())
        self.assertFalse((p7 / "op01-four-step.json").exists())
        self.assertFalse((self.root / "manifest.json").exists())


class CompletionEndToEndTests(test_op01_four_step_seal.FourStepFixture, unittest.TestCase):
    """C-REV-R9 C-1: a real pre-proof assembly (prepare.sh's order, the archived Deploy source of HEAD, the pinned
    launcher) completed by p7-op01-complete.sh; and every input of the pre-proof pass re-verified at completion."""

    def real_pre_proof(self):
        from test_start_record_check import install_pinned_launcher
        top = subprocess.run(["git", "-C", str(HERE), "rev-parse", "--show-toplevel"], capture_output=True, text=True,
                             check=True).stdout.strip()
        commit = subprocess.run(["git", "-C", top, "rev-parse", "HEAD"], capture_output=True, text=True,
                                check=True).stdout.strip()
        node = json.loads((HERE / "node-pin.json").read_bytes())["commit"]

        def sources():
            path = self.root / "sources.json"
            value = json.loads(path.read_bytes())
            value["node"] = dict(value["node"], commit=node)
            value["deploy"] = dict(value["deploy"], commit=commit)
            path.write_text(json.dumps(value))
        PrepareOrderTests.prepare_order(self, before_profile=sources, seal=False)
        p7 = self.pkg / "p7"
        # The pre-proof pass: no plan, and the signed proof inputs beside the package.
        (p7 / "op01-four-step.json").unlink()
        proofs = self.root.parent / (self.root.name + "-proofs.json")
        os.replace(p7 / "op01-proof-inputs.json", proofs)
        self.addCleanup(proofs.unlink)
        (self.root / "deploy-source").mkdir()
        archive = subprocess.run(["git", "-C", top, "archive", commit], capture_output=True, check=True).stdout
        subprocess.run(["tar", "-x", "-C", str(self.root / "deploy-source")], input=archive, check=True)
        install_pinned_launcher(self.root)
        return p7, proofs, pins(self.root, proofs)

    complete = PreProofCompletionTests.complete

    def assert_nothing_bound(self, p7):
        self.assertFalse((self.root / "manifest.json").exists())
        self.assertFalse((p7 / "op01-proof-inputs.json").exists())
        self.assertFalse((p7 / "op01-four-step.json").exists())

    def test_completion_end_to_end(self):
        p7, proofs, env = self.real_pre_proof()
        r = self.complete(self.root, **env)
        self.assertEqual(r.returncode, 0, r.stderr)
        manifest_sha = sha(self.root / "manifest.json")
        self.assertIn("OP01 assembly completed: manifest " + manifest_sha, r.stdout)
        self.assertIn("OP01 sealed package accepted by the launch-time load", r.stdout)
        _, manifest, plan = test_p7_op01_compose.runner.load_selected(self.root, manifest_sha)
        self.assertEqual(sha(p7 / "op01-four-step.json"), env["DRWA_P7_OP01_FOUR_STEP_SHA256"])
        self.assertEqual(sha(p7 / "op01-proof-inputs.json"), env["DRWA_P7_OP01_PROOFS_SHA256"])
        self.assertEqual(plan["x70_c04_sha256"], env["DRWA_P7_OP01_C04_SHA256"])
        self.assertEqual(manifest["members"]["p7/op01-c04.json"]["sha256"], env["DRWA_P7_OP01_C04_SHA256"])

    def test_c04_changed_between_the_passes_is_refused(self):
        # The reviewer's change: the 01A fee expectation raised between the pre-proof pass and completion.
        p7, proofs, env = self.real_pre_proof()
        c04 = json.loads((p7 / "op01-c04.json").read_bytes())
        c04["steps"][0]["oracle"][3]["expected"] += 999
        (p7 / "op01-c04.json").write_text(json.dumps(c04, sort_keys=True, indent=2) + "\n")
        r = self.complete(self.root, **env)
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("OP01 completion requires the X70 C04 packet pin prepare.sh selected", r.stderr)
        self.assert_nothing_bound(p7)
        # Even with the pin moved to the changed packet, the pre-proof inventory refuses it.
        r = self.complete(self.root, **dict(env, DRWA_P7_OP01_C04_SHA256=sha(p7 / "op01-c04.json")))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("OP01 assembly differs from its pre-proof pass: package/p7/op01-c04.json", r.stderr)
        self.assert_nothing_bound(p7)

    def test_every_pre_proof_member_is_reverified_at_completion(self):
        p7, proofs, env = self.real_pre_proof()
        members = ("node/config/drwa-synthetic-inputs.json", "node/config/initial-programme.bin",
                   "node/config/genesis.json", "node/config/nodesSetup.json", "node/config/config_validator.toml",
                   "p7/op01-base-profile.json", "p7/op01-genesis-appointment.bin", "p7/op01-f5-public-manifest.json",
                   "p7/op01-f5-r1-selection.json", "p7/op01-genesis-hashes.json", "p7/a1-genesis-credits.json",
                   "p7/procedures/op01-breg.py", "p7/op01-procedure-inventory.json", "p7/op01-runner.py",
                   "p7/op01-compose.py", "p7/op01-f5-signer", "p7/op01-f5-seal-verify", "p7/role_binding.py")
        for name in members:
            with self.subTest(member=name, change="altered"):
                path = self.pkg / name
                original = path.read_bytes()
                path.write_bytes(original + b"\n")
                r = self.complete(self.root, **env)
                path.write_bytes(original)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("OP01 assembly differs from its pre-proof pass: package/" + name, r.stderr)
                self.assert_nothing_bound(p7)
        for label, change, undo in (
                ("added", lambda: (p7 / "extra.py").write_text(""), lambda: (p7 / "extra.py").unlink()),
                ("removed", lambda: os.replace(p7 / "op01-select-f5.py", self.root / "held.py"),
                 lambda: os.replace(self.root / "held.py", p7 / "op01-select-f5.py"))):
            with self.subTest(change=label):
                change()
                r = self.complete(self.root, **env)
                undo()
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("OP01 assembly differs from its pre-proof pass", r.stderr)
                self.assert_nothing_bound(p7)
        self.assertEqual(self.complete(self.root, **env).returncode, 0)

    def test_every_assembly_root_class_is_reverified_at_completion(self):
        # Review C-2: the seal and the launch also bind files beside the package.
        p7, proofs, env = self.real_pre_proof()
        codec = "runner-source/packages/multiversx-execution-driver/p7-op01-signing-bytes.mjs"

        def append(name):
            def change():
                with (self.root / name).open("ab") as out:
                    out.write(b"\n")
            return change

        def codec_and_runtime():
            path = self.root / codec
            path.write_bytes(path.read_bytes() + b"\n// changed\n")
            runtime = self.root / "p7-runtime.sha256"
            lines = [line for line in runtime.read_text().splitlines() if not line.endswith("  " + codec)]
            runtime.write_text("\n".join(lines + [sha(path) + "  " + codec]) + "\n")
        cases = (
            ("signing codec with its runtime line", codec_and_runtime, [codec, "p7-runtime.sha256"]),
            ("monitor.sh", append("monitor.sh"), ["monitor.sh"]),
            ("monitor.py", append("monitor.py"), ["monitor.py"]),
            ("launcher script", append("pinned/node-source/scripts/testnet/start.sh"),
             ["pinned/node-source/scripts/testnet/start.sh"]),
            ("sources.json", append("sources.json"), ["sources.json"]),
            ("added root file", lambda: (self.root / "extra.txt").write_text(""), ["extra.txt"]))
        for label, change, names in cases:
            with self.subTest(case=label):
                saved = {name: (self.root / name).read_bytes() for name in names if (self.root / name).is_file()}
                change()
                r = self.complete(self.root, **env)
                for name in names:
                    if name in saved:
                        (self.root / name).write_bytes(saved[name])
                    else:
                        (self.root / name).unlink()
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("OP01 assembly differs from its pre-proof pass: ", r.stderr)
                self.assertIn(names[0], r.stderr)
                self.assert_nothing_bound(p7)
        # Review C-3: a scratch directory present at completion is refused, never skipped (the seal binds its files).
        for scratch in ("package/.derive-abc123", ".op01-plan-abc123", ".op01-tuple-abc123"):
            with self.subTest(case=scratch):
                (self.root / scratch).mkdir()
                (self.root / scratch / "planted.bin").write_bytes(b"planted")
                r = self.complete(self.root, **env)
                (self.root / scratch / "planted.bin").unlink()
                (self.root / scratch).rmdir()
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("OP01 assembly has a scratch directory: " + scratch, r.stderr)
                self.assert_nothing_bound(p7)
        # The archived Deploy source is verified against its commit before the inventory (its tools run the check).
        saved = (self.root / "deploy-source/go.mod").read_bytes()
        append("deploy-source/go.mod")()
        r = self.complete(self.root, **env)
        (self.root / "deploy-source/go.mod").write_bytes(saved)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("source differs: go.mod", r.stderr)
        self.assert_nothing_bound(p7)
        # The listed exclusions only: the unsigned body selection beside the package (read only by the entry-312
        # composer) and the inventory itself; the completion then proceeds.
        (self.root / "entry312-body-selection.json").write_text("{}\n")
        r = self.complete(self.root, **env)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_inventory_c04_and_plan_pins_are_required(self):
        p7, proofs, env = self.real_pre_proof()
        for variable, value, message in (
                ("DRWA_P7_OP01_C04_SHA256", "", "OP01 completion requires the X70 C04 packet pin prepare.sh selected"),
                ("DRWA_P7_OP01_FOUR_STEP_SHA256", "", "OP01 completion requires the composed plan pin"),
                ("DRWA_P7_OP01_PRE_PROOF_SHA256", "", "OP01 completion requires the pre-proof inventory pin"),
                ("DRWA_P7_OP01_PRE_PROOF_SHA256", "0" * 64, "OP01 pre-proof inventory differs from its pin")):
            with self.subTest(variable=variable, value=value):
                r = self.complete(self.root, **dict(env, **{variable: value}))
                self.assertNotEqual(r.returncode, 0)
                self.assertIn(message, r.stderr)
                self.assert_nothing_bound(p7)
        # A plan that differs from its pin never enters the package, and the copied proofs are withdrawn.
        r = self.complete(self.root, **dict(env, DRWA_P7_OP01_FOUR_STEP_SHA256="0" * 64))
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("OP01 composed plan differs from its pin", r.stderr)
        self.assert_nothing_bound(p7)
        self.assertEqual(self.complete(self.root, **env).returncode, 0)


if __name__ == "__main__":
    unittest.main()
