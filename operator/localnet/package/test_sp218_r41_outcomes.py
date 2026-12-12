"""Synthetic offline DTO qualification; not a network observation."""
import copy
import base64
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "lifecycle"))
import sp218_observations as obs

H = lambda c: c * 64
NETWORK = dict(erd_max_gas_per_transaction=100, erd_min_gas_price=1,
               erd_min_transaction_version=1, selectedGuardianDelay=1)
BINDINGS = {"$wallet:same": "ordinary", "$shard:same": 0,
            "$wallet:issuer": "ordinary-guardian", "$shard:issuer": 0,
            "$wallet:remote1": "other-guardian", "$shard:remote1": 1}

def attach_root_proof(row):
    block=row["block"]
    block.update(round=block["nonce"],prevBlockHash=H("8"))
    successor=dict(block,hash=H("9"),nonce=block["nonce"]+1,round=block["round"]+1,prevBlockHash=block["hash"])
    # Synthetic direct V3 carrier, independently checked by the real verifier.
    # These outcome/retention fixtures do not supply a scheduled-store lookup.
    enc=lambda h:base64.b64encode(bytes.fromhex(h)).decode()
    native=lambda b:dict(nonce=b["nonce"],round=b["round"],epoch=b["epoch"],shardID=b["shard"],
        prevHash=enc(b["prevBlockHash"]),timestampMs=1)
    result=dict(baseExecutionResult=dict(headerHash=enc(block["hash"]),headerNonce=block["nonce"],
        rootHash=enc(block["stateRootHash"])))
    row["rootProof"]=dict(status=dict(erd_shard_id=block["shard"],erd_highest_final_nonce=successor["nonce"]),
        headers=[dict(block=copy.deepcopy(block),native=native(block)),dict(block=successor,
            native=dict(native(successor),executionResults=[result]))])
    return row


def readback(spec, nonce, fields, epoch=3):
    h, root = H("b" if nonce == 1 else "c"), H("d")
    shard = BINDINGS["$shard:"+spec["wallet"]]
    return attach_root_proof(dict(request=list(obs.read_request(spec, BINDINGS, h)),
                response=dict(code="successful", error="", data=dict(
                    blockInfo=dict(hash=h, nonce=nonce, rootHash=root), **fields)),
                block=dict(hash=h, nonce=nonce, shard=shard, status="on-chain", stateRootHash=root, epoch=epoch),
                status=dict(erd_shard_id=shard, erd_highest_final_nonce=nonce)))


def failure_fixture(process="fail", historical="success", fee=3):
    step = obs.transaction("ordinary-refusal", "same", "same", "GuardAccount",
                           expected_status=process, expected_history_status=historical, gas_limit=10)
    step["before"] = step["after"] = [obs.account("same"), obs.read("guardian", "same", guarded=False)]
    req = dict(obs.materialize(step, BINDINGS, NETWORK), signature="synthetic", nonce=0)
    logs = {"events": [{"identifier": "signalError", "data": "synthetic-refusal"}]}
    tx = dict(hash=H("a"), blockHash=H("e"), blockNonce=2, miniblockHash=H("f"),
              nonce=0, sender=req["sender"], receiver=req["receiver"], data=req["data"],
              value=req["value"], gasPrice=req["gasPrice"], gasLimit=req["gasLimit"],
              sourceShard=0, destinationShard=0, status=historical,
              gasUsed=3, fee=str(fee), returnMessage="synthetic refusal", logs=logs)
    block = dict(hash=H("e"), nonce=2, shard=0, status="on-chain", receiptsHash=H("1"),
                 miniBlocks=[dict(hash=H("f"), sourceShard=0, destinationShard=0, transactions=[copy.deepcopy(tx)])])
    leg = dict(history=copy.deepcopy(tx), block=block, status=dict(erd_shard_id=0, erd_highest_final_nonce=2),
               metachain_block=dict(hash=H("2"), nonce=4, shard=obs.META, status="on-chain",
                                    notarizedBlocks=[dict(shard=0, hash=H("e"), nonce=2)]),
               metachain_status=dict(erd_shard_id=obs.META, erd_highest_final_nonce=4))
    guardian = dict(guardianData=dict(guarded=False))
    row = dict(request=req, history=tx, process_status=dict(status=process),
               canonical_legs=[leg], result_legs=[], ordered_results=[], ordered_logs=[logs],
               receipt_commitments=[H("1")],
               before=[readback(step["before"][0], 1, dict(account=dict(address="ordinary", nonce=0, balance="100"))),
                       readback(step["before"][1], 1, guardian)],
               after=[readback(step["after"][0], 3, dict(account=dict(address="ordinary", nonce=1, balance=str(100-fee)))),
                      readback(step["after"][1], 3, guardian)])
    return step, row

class LocalRoleReadbackTest(unittest.TestCase):
    def test_local_roles_use_exact_account_record_and_final_root(self):
        bindings = dict(BINDINGS, **{"$token:A": "ORDINA-abcdef"})
        spec = obs.roles("same", "$token:A", obs.MINT, obs.BURN)
        # Native proto repeated bytes field 1, in persistence order.
        raw = b"".join(b"\x0a" + bytes([len(role)]) + role.encode()
                       for role in (obs.BURN, obs.MINT)).hex()
        row = readback(obs.account("same"), 1, dict(value=raw))
        row["request"] = list(obs.read_request(spec, bindings, row["block"]["hash"]))
        key = b"ELRONDroleesdtORDINA-abcdef".hex()
        self.assertEqual(row["request"], ["GET", "http://127.0.0.1:10000/address/ordinary/key/"+key+
                                        "?blockHash="+row["block"]["hash"], None])
        self.assertEqual(obs.projection(spec, row, bindings), sorted([obs.MINT, obs.BURN]))
        # Each mutant begins with an independently passing control.
        for invalid in ("", "0a00", "0a", "0aff", "0a0100", "120141", "0a810041", raw+raw,
                        "0a"+raw, "zz", None):
            bad = copy.deepcopy(row)
            bad["response"]["data"]["value"] = invalid
            with self.subTest(invalid=invalid), self.assertRaises(obs.ObservationFailure):
                obs.projection(spec, bad, bindings)
        bad = copy.deepcopy(row)
        bad["response"]["data"]["blockInfo"]["rootHash"] = H("f")
        with self.assertRaisesRegex(obs.ObservationFailure, "read not anchored"):
            obs.projection(spec, bad, bindings)
        # Absence is based on a successful empty local record, never an
        # HTTP refusal or substitution of the metachain registry response.
        absent = obs.roles("same", "$token:A", absent=(obs.MINT, obs.BURN))
        empty = copy.deepcopy(row)
        empty["response"]["data"]["value"] = ""
        self.assertEqual(obs.projection(absent, empty, bindings), [])
        meta_only = copy.deepcopy(empty)
        del meta_only["response"]["data"]["value"]
        meta_only["response"]["data"]["roles"] = {"ORDINA-abcdef": []}
        with self.assertRaises(obs.ObservationFailure):
            obs.projection(absent, meta_only, bindings)
        refused = copy.deepcopy(empty)
        refused["response"]["code"] = "internal_issue"
        with self.assertRaisesRegex(obs.ObservationFailure, "native read failed"):
            obs.projection(absent, refused, bindings)


class OutcomeTest(unittest.TestCase):
    def compare(self, step, reference, actual):
        def result(row):
            return dict(segment="inert", wallets=["ordinary"], network=NETWORK, funding=[],
                        results=[obs.verify_step(step, row, dict(BINDINGS), NETWORK, ["same"])])
        return obs.compare_segment_results(result(reference), result(actual))

    def test_expected_failure_matches_native_reference_not_success(self):
        for process, history in (("fail", "success"), ("fail", "fail"), ("invalid", "invalid")):
            with self.subTest(process=process,history=history):
                step, row = failure_fixture(process, history)
                self.assertTrue(self.compare(step, row, copy.deepcopy(row)))
                actual = copy.deepcopy(row)
                actual["process_status"]["status"] = "success"
                with self.assertRaisesRegex(obs.ObservationFailure, "terminal state"):
                    self.compare(step, row, actual)
                # A separately valid failure with a different fee is not equivalent.
                _, different = failure_fixture(process, history, fee=4)
                with self.assertRaisesRegex(obs.ObservationFailure, "equivalence differs: results"):
                    self.compare(step, row, different)
                actual = copy.deepcopy(row)
                actual["after"][1]["response"]["data"]["guardianData"]["guarded"] = True
                with self.assertRaisesRegex(obs.ObservationFailure, "guarded status"):
                    self.compare(step, row, actual)

    def test_success_path_does_not_accept_failure_and_failure_requires_evidence(self):
        step, row = failure_fixture()
        success = dict(step, expected_status="success", expected_history_status="success")
        with self.assertRaisesRegex(obs.ObservationFailure, "terminal state"):
            self.compare(success, row, row)
        row["ordered_logs"] = [None]
        row["history"]["logs"] = None
        row["canonical_legs"][0]["history"]["logs"] = None
        row["canonical_legs"][0]["block"]["miniBlocks"][0]["transactions"][0]["logs"] = None
        with self.assertRaisesRegex(obs.ObservationFailure, "lacks canonical failure evidence"):
            self.compare(step, row, row)
        with self.assertRaisesRegex(obs.ObservationFailure, "gas limit"):
            obs.materialize(dict(step, gas_limit=101), BINDINGS, NETWORK)

    def test_two_activations_bind_the_exact_previous_pending_record(self):
        by_id = {s["id"]: s for s in obs.plan()["steps"]}
        pending = {}
        for set_id, wait_id, epoch in (("guardian.set", "guardian.activate", 3),
                                      ("guardian.delayed_replace", "guardian.delayed_activate", 7)):
            step, wait = by_id[set_id], by_id[wait_id]
            expected = {"address": "ordinary-guardian", "activationEpoch": epoch+1, "serviceUID": "ordinary"}
            after = [{} for _ in step["after"]]
            after[-1] = {"pendingGuardian": expected}
            obs.check_guardian_delay(step, {"history": {"epoch": epoch}}, after, NETWORK)
            obs.remember_pending(step, {"after": after}, pending)
            spec = wait["reads"][0]
            valid = readback(spec, 3, dict(guardianData=dict(guarded=False, activeGuardian=expected)), epoch+1)
            value = obs.compare_reads([spec], [valid], BINDINGS)
            for change in ("epoch", "service", "pending"):
                wrong = copy.deepcopy(value)
                if change == "epoch": wrong[0]["activeGuardian"]["activationEpoch"] -= 1
                elif change == "service": wrong[0]["activeGuardian"]["serviceUID"] = "wrong"
                else: wrong[0]["pendingGuardian"] = expected
                with self.assertRaisesRegex(obs.ObservationFailure, "retained pending"):
                    obs.check_activation(wait, wrong, pending, BINDINGS)
            obs.check_activation(wait, value, pending, BINDINGS)
            self.assertEqual(pending, {})
            with self.assertRaisesRegex(obs.ObservationFailure, "no preceding pending"):
                obs.check_activation(wait, value, pending, BINDINGS)

    def test_guardian_observes_last_pending_and_first_active_epoch(self):
        selected = obs.segment("guardian-delayed-activation")
        for set_step, wait_step in zip(selected["steps"][::2], selected["steps"][1::2]):
            with self.subTest(step=wait_step["id"]):
                spec = next(x for x in set_step["after"] if x["kind"] == "guardian")
                active = wait_step["reads"][0]
                epoch = 7
                guardian = {"address": BINDINGS["$wallet:"+spec["expected"]["pending"]],
                            "activationEpoch": epoch+1, "serviceUID": "ordinary"}
                pending = {"guarded": False, "pendingGuardian": guardian}
                if "active" in spec["expected"]:
                    pending["activeGuardian"] = {"address": BINDINGS["$wallet:"+spec["expected"]["active"]],
                                                  "activationEpoch": epoch-1, "serviceUID": "previous"}
                last_pending = readback(spec, 2, dict(guardianData=pending), epoch)
                self.assertEqual(obs.compare_reads([spec], [last_pending], BINDINGS), [pending])
                for wrong_epoch in (epoch-1, epoch+1):
                    wrong = copy.deepcopy(last_pending)
                    wrong["block"]["epoch"] = wrong_epoch
                    attach_root_proof(wrong)
                    with self.assertRaisesRegex(obs.ObservationFailure, "last epoch before activation"):
                        obs.compare_reads([spec], [wrong], BINDINGS)
                first_active = readback(active, 3, dict(guardianData=dict(guarded=False, activeGuardian=guardian)), epoch+1)
                value = obs.compare_reads([active], [first_active], BINDINGS)
                retained = {spec["wallet"]: guardian}
                obs.check_activation(wait_step, value, retained, BINDINGS)
                self.assertEqual(retained, {})
                late = copy.deepcopy(first_active)
                late["block"]["epoch"] = epoch+2
                attach_root_proof(late)
                with self.assertRaisesRegex(obs.ObservationFailure, "exact epoch"):
                    obs.compare_reads([active], [late], BINDINGS)
                still_pending = readback(active, 3, dict(guardianData=pending), epoch+1)
                with self.assertRaisesRegex(obs.ObservationFailure, "still pending"):
                    obs.compare_reads([active], [still_pending], BINDINGS)

class RestartReplayTest(unittest.TestCase):
    def retained(self, step, original, actual):
        return obs.revalidate_retained(step, original, actual, BINDINGS, NETWORK, ["same"])

    def test_independently_revalidate_each_retained_root_and_result_leg(self):
        step, row = failure_fixture("fail", "success")
        # A native-shaped synthetic unsigned result with its own canonical leg.
        parent = row["history"]["hash"]
        result = dict(hash=H("3"), originalTxHash=parent, prevTxHash=parent, nonce=1,
                      sender="ordinary", receiver="ordinary", data="ordinary", returnMessage="")
        import base64
        history = dict(hash=result["hash"], nonce=1, sender=result["sender"], receiver=result["receiver"],
                       data=base64.b64encode(b"ordinary").decode(), value="0", returnMessage="",
                       originalTransactionHash=parent, previousTransactionHash=parent,
                       sourceShard=0, destinationShard=0, miniblockHash=H("4"), blockHash=H("5"),
                       blockNonce=3, status="success")
        leg = copy.deepcopy(row["canonical_legs"][0])
        leg["history"] = history
        leg["block"].update(hash=H("5"), nonce=3, receiptsHash=H("6"),
                            miniBlocks=[dict(hash=H("4"), sourceShard=0, destinationShard=0,
                                             transactions=[copy.deepcopy(history)])])
        leg["metachain_block"]["notarizedBlocks"][0].update(hash=H("5"), nonce=3)
        leg["status"]["erd_highest_final_nonce"] = 3
        for spec, item in zip(step["after"], row["after"]):
            item["block"]["nonce"] = 4
            item["response"]["data"]["blockInfo"]["nonce"] = 4
            item["status"]["erd_highest_final_nonce"] = 4
            attach_root_proof(item)
        row["result_legs"] = [leg]
        row["receipt_commitments"].append(H("6"))
        row["ordered_results"] = [result]
        row["ordered_logs"].append(None)
        row["history"]["smartContractResults"] = [result]
        row["canonical_legs"][0]["history"]["smartContractResults"] = [copy.deepcopy(result)]

        original = self.retained(step, row, copy.deepcopy(row))
        actual = copy.deepcopy(row)
        for k in ("canonical_legs", "result_legs"):
            actual[k][0]["status"]["erd_highest_final_nonce"] += 1
        self.assertEqual(self.retained(step, row, actual), original)
        # All summary fields stay identical; the tampered raw leg must fail.
        for k in ("canonical_legs", "result_legs"):
            for fault in ("finality", "membership", "notarization", "receipt", "payload"):
                changed = copy.deepcopy(row)
                target = changed[k][0]
                if fault == "finality":
                    target["status"]["erd_highest_final_nonce"] = 0
                elif fault == "membership":
                    target["block"]["miniBlocks"][0]["transactions"] = []
                elif fault == "notarization":
                    target["metachain_block"]["notarizedBlocks"] = []
                elif fault == "receipt":
                    target["block"]["receiptsHash"] = H("7")
                else:
                    target["block"]["miniBlocks"][0]["transactions"][0]["returnMessage"] = "wrong"
                with self.subTest(leg=k,fault=fault), self.assertRaises(obs.ObservationFailure):
                    self.retained(step, row, changed)

    def test_retained_readback_revalidated_and_bound_to_original_state(self):
        step, row = failure_fixture()
        self.assertEqual(self.retained(step,row,copy.deepcopy(row)),
                         obs.verify_step(step,row,dict(BINDINGS),NETWORK,["same"]))
        for fault in ("nonce", "root", "coordinate", "process"):
            changed = copy.deepcopy(row)
            if fault == "nonce":
                changed["after"][0]["response"]["data"]["account"]["nonce"] = 2
            elif fault == "root":
                changed["before"][0]["response"]["data"]["blockInfo"]["rootHash"] = H("7")
            elif fault == "coordinate":
                # A valid-looking different final readback with unchanged projected values.
                read = changed["before"][0]
                read["block"]["hash"] = H("7")
                read["response"]["data"]["blockInfo"]["hash"] = H("7")
                read["request"] = list(obs.read_request(step["before"][0],BINDINGS,H("7")))
                attach_root_proof(read)
            else:
                changed["process_status"]["status"] = "success"
            with self.subTest(fault=fault), self.assertRaises(obs.ObservationFailure):
                self.retained(step,row,changed)


    def test_offline_restart_step_consumer_refuses_tampered_retained_leg(self):
        step, row = failure_fixture()
        before = dict(id="before_restart",kind="checkpoint",reads=step["after"])
        restart = dict(id="cold_restart",kind="restart")
        after = dict(id="after_restart",kind="checkpoint",reads=step["after"])
        selected = dict(steps=[step,before,restart,after],op05_part=1)
        # Explicit in-test OP05 record, never a live observation.
        checks = []
        for slot in obs.ROLE_PARTS[1]:
            for label, val in (
                ("persisted_store_validated",dict(new_pid=2,old_pid=1,persisted_anchor="synthetic")),
                ("reload_from_storage",dict(genesis_only=False,loaded_final_nonces=[5],pre_stop_final_nonce=4)),
                ("shard_agreement",dict(common_final_nonce=6,above=5))):
                checks.append(dict(id=slot+"."+label,status="PASS",observed=val))
        checks.extend(dict(id="reconciliation.shard_"+str(s),status="PASS") for s in obs.SHARDS)
        partial = dict(procedure="Runbook OP-05",status="PASS",checks=checks)
        final = dict(partial,checks=checks+[dict(id="replacement_shutdown",status="PASS")])
        value = obs.compare_reads(step["after"],row["after"],BINDINGS)
        checkpoint = dict(observations=copy.deepcopy(row["after"]),value=value)
        observations = [dict(id=step["id"],row=row),
                        dict(id=before["id"],row=checkpoint),dict(id=restart["id"],row=partial),
                        dict(id=after["id"],row=dict(checkpoint,retained=[copy.deepcopy(row)]))]
        def replay(actual):
            return obs.verify_segment_steps(selected,actual,dict(BINDINGS),NETWORK,["same"],final)
        valid = replay(observations)
        self.assertEqual(valid[-2],("after_restart.retained",[valid[0][1]]))
        bad = copy.deepcopy(observations)
        bad[-1]["row"]["retained"][0]["canonical_legs"][0]["metachain_block"]["notarizedBlocks"] = []
        with self.assertRaisesRegex(obs.ObservationFailure,"notarization"):
            replay(bad)


    def test_cross_shard_restart_revalidates_source_and_destination_separately(self):
        _, row = failure_fixture("fail", "fail")
        step = obs.transaction("cross-ordinary-refusal", "same", "remote1", "ESDTTransfer",
                               ("ORDINARY-abcdef", 1), expected_status="fail", gas_limit=10)
        wallets = ["same","remote1"]
        step["before"] = step["after"] = [obs.account(w) for w in wallets]
        row["request"] = dict(obs.materialize(step,BINDINGS,NETWORK),signature="synthetic",nonce=0)
        history = row["history"]
        history.update(receiver=row["request"]["receiver"],data=row["request"]["data"],destinationShard=1)
        destination = row["canonical_legs"][0]
        destination["history"] = copy.deepcopy(history)
        destination["block"]["shard"] = 1
        destination["block"]["miniBlocks"][0].update(destinationShard=1,transactions=[copy.deepcopy(history)])
        destination["status"]["erd_shard_id"] = 1
        destination["metachain_block"]["notarizedBlocks"][0]["shard"] = 1
        source = copy.deepcopy(destination)
        source["block"].update(shard=0,hash=H("7"),receiptsHash=H("8"))
        source["status"]["erd_shard_id"] = 0
        source["history"].update(blockHash=H("7"),status="success",logs=None)
        source["block"]["miniBlocks"][0]["transactions"] = [dict(source["history"],status="pending")]
        source["metachain_block"]["notarizedBlocks"][0].update(shard=0,hash=H("7"))
        row["canonical_legs"] = [source,destination]
        row["receipt_commitments"] = [H("8"),H("1")]
        for phase, nonce, balances, nonces in (("before",1,[100,50],[0,0]),("after",3,[97,50],[1,0])):
            row[phase] = [readback(spec,nonce,dict(account=dict(address=BINDINGS["$wallet:"+wallet],
                         nonce=n,balance=str(b)))) for spec,wallet,b,n in zip(step[phase],wallets,balances,nonces)]
        def replay(actual):
            return obs.revalidate_retained(step,row,actual,BINDINGS,NETWORK,wallets)
        self.assertEqual(replay(copy.deepcopy(row))["result"]["history"]["status"],"fail")
        for leg in (0,1):
            changed=copy.deepcopy(row)
            changed["canonical_legs"][leg]["metachain_block"]["notarizedBlocks"]=[]
            with self.subTest(leg=leg),self.assertRaisesRegex(obs.ObservationFailure,"notarization"):
                replay(changed)
