"""Unit tests of the ordinary observation input and predicates only.
No node, signing key, network transaction or canonical-run claim is involved."""
import base64
import copy
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "lifecycle"))
import sp218_observations as obs


def b64(value):
    return base64.b64encode(value).decode()


class PlanTest(unittest.TestCase):
    def setUp(self):
        self.plan = obs.plan()
        self.by_id = {x["id"]: x for x in self.plan["steps"]}
        self.bindings = {"$wallet:issuer": "issuer", "$wallet:same": "same",
                         "$wallet:remote1": "remote1", "$wallet:remote2": "remote2",
                         "$wallet:esdt-system": "system", "$shard:issuer": 0, "$shard:same": 0,
                         "$shard:remote1": 1, "$shard:remote2": 2, "$shard:esdt-system": obs.META,
                         "$address:issuer": bytes([1])*32, "$address:remote1": bytes([2])*32,
                         "$token:A": "ORDINA-abcdef", "$token:C": "ORDINC-abcdef",
                         "$issue_cost": 1000, "$nonce:NFT.create": 1, "$token:NFT": "ORDNFT-abcdef"}
        self.network = {"erd_max_gas_per_transaction": 600000000, "erd_min_gas_price": 1000000000,
                        "erd_min_transaction_version": 1}

    def test_ordinary_roster_and_restart_barrier(self):
        steps = self.plan["steps"]
        ids = list(self.by_id)
        self.assertEqual(len(ids), len(steps))
        self.assertEqual(self.by_id["A"]["sender"], self.by_id["C"]["sender"])
        self.assertLess(ids.index("A"), ids.index("C"))
        issue = [x for x in steps if x.get("creates") == "token"]
        self.assertEqual({x["id"] for x in issue}, {"A","C","NFT","SFT","META","DNFT","DSFT","DMETA",
                                                   "ALLSFT","ALLDNFT","ALLDSFT","ALLDMETA"})
        for prefix in ("NFT","SFT","META","DNFT","DSFT","DMETA","ALLSFT","ALLDNFT","ALLDSFT","ALLDMETA"):
            for dest in ("remote1","remote2","same"):
                s = self.by_id[prefix+".to_"+dest]
                self.assertEqual(s["function"], "ESDTNFTTransfer")
                self.assertTrue(any(r["kind"] == "metadata" and r["wallet"] == dest and
                                    "attributes" in r["expected"] for r in s["after"]))
                self.assertTrue(any(r["kind"] == "properties" for r in s["after"]))
                self.assertIn(prefix+".role_"+dest, ids)
                self.assertIn(prefix+".unrole_"+dest, ids)
        for token in ("A","C"):
            for kind in ("same","cross","relay"):
                before, after = token+".pre."+kind, token+".post."+kind
                self.assertLess(ids.index(before), ids.index("cold_restart"))
                self.assertGreater(ids.index(after), ids.index("after_restart"))
            self.assertEqual(self.by_id[token+".pre.relay"]["relayer"], "same")
            self.assertEqual(self.by_id[token+".post.relay"]["relayer"], "same")
        self.assertEqual(self.by_id["before_restart"]["reads"], self.by_id["after_restart"]["reads"])
        for family in ("NFT","SFT","META","DNFT","DSFT","DMETA","ALLSFT","ALLDNFT","ALLDSFT","ALLDMETA"):
            reads = [r for r in self.by_id["after_restart"]["reads"]
                     if r["kind"] == "metadata" and r["token"] == "$token:"+family]
            self.assertEqual({r["wallet"] for r in reads}, set(obs.WALLETS))
        self.assertIn("result_legs", self.by_id["A"]["required"])
        self.assertEqual(self.by_id["cold_restart"]["role_slots"], list(obs.ROLE_SLOTS))
        self.assertEqual(self.by_id["guardian.replace"]["guardian"], "issuer")
        self.assertEqual(self.by_id["guardian.unguard"]["guardian"], "remote1")
        self.assertEqual(self.by_id["guardian.activate"]["kind"], "wait")
        self.assertEqual(self.by_id["guardian.delayed_activate"]["kind"], "wait")
        self.assertFalse(any("DRWA" in x.get("function","") for x in steps))

    def test_native_wire_data_and_signer_selection(self):
        tx = obs.materialize(self.by_id["A.pre.cross"], self.bindings, self.network)
        self.assertEqual(base64.b64decode(tx["data"]),
                         b"ESDTTransfer@"+b"ORDINA-abcdef".hex().encode()+b"@07")
        self.assertEqual(tx["receiver"], "remote1")
        tx = obs.materialize(self.by_id["guardian.replace"], self.bindings, self.network)
        self.assertEqual(tx["guardian"], "issuer")
        self.assertEqual(tx["options"], 2)
        self.assertEqual(tx["version"], 2)
        self.assertEqual(base64.b64decode(tx["data"]).split(b"@")[1], b"02"*32)
        relay = obs.materialize(self.by_id["A.post.relay"], self.bindings, self.network)
        self.assertEqual(relay["relayer"], "same")
        self.assertIsNone(relay["guardian"])
        with self.assertRaises(obs.ObservationFailure):
            obs.materialize(self.by_id["NFT.to_remote1"],
                            {k:v for k,v in self.bindings.items() if k != "$nonce:NFT.create"}, self.network)

    def test_read_requests_use_native_observers(self):
        h = "a"*64
        spec = obs.balance("remote1", "$token:NFT", "$nonce:NFT.create", 1)
        self.assertEqual(obs.read_request(spec, self.bindings, h),
                         ("GET", "http://127.0.0.1:10001/address/remote1/nft/ORDNFT-abcdef/nonce/1?blockHash="+h, None))
        method, url, body = obs.read_request(obs.meta("$token:A"), self.bindings, h)
        self.assertEqual((method,url), ("POST","http://127.0.0.1:10003/vm-values/query?blockHash="+h))
        self.assertEqual(body["funcName"], "getTokenProperties")
        with self.assertRaises(obs.ObservationFailure):
            obs.read_request(spec, self.bindings, "")


class PredicateTest(unittest.TestCase):
    # Inert DTO examples only: tests prove the checker consumes the fields,
    # not that an independently admitted run produced any of these values.
    def test_to_meta_notification_requires_independent_exact_final_bindings(self):
        h=lambda c:c*64
        enc=lambda c:b64(bytes.fromhex(h(c)))
        M=obs.META
        tx=dict(hash=h("a"),blockHash=h("b"),blockNonce=10,nonce=0,sender="ordinary1",receiver="system",
                sourceShard=0,destinationShard=M,miniblockHash=h("c"),status="success",
                NotarizedAtSourceInMetaHash=h("e"),notarizedAtSourceInMetaNonce=3)
        mb=dict(hash=h("c"),sourceShard=0,destinationShard=M,transactions=[dict(tx)])
        source=dict(hash=h("b"),nonce=10,round=10,epoch=2,shard=0,status="on-chain",receiptsHash=h("f"),miniBlocks=[mb])
        def meta(c,parent,n):
            return dict(hash=h(c),prevBlockHash=h(parent),nonce=n,round=n,epoch=2,shard=M,status="on-chain",notarizedBlocks=[])
        first, earlier, carrier=meta("1","0",1),meta("d","1",2),meta("e","d",3)
        earlier["notarizedBlocks"]=[dict(shard=0,hash=h("b"),nonce=10)]
        earlier["miniBlocks"]=[mb]
        carrier["notarizedBlocks"]=[dict(shard=0,hash=h("f"),nonce=11)]
        native_mb=dict(hash=enc("c"),senderShardID=0,receiverShardID=M)
        def native(b):
            return dict(nonce=b["nonce"],round=b["round"],epoch=b["epoch"],prevHash=b64(bytes.fromhex(b["prevBlockHash"])))
        earlier_native=dict(native(earlier),shardInfo=[dict(headerHash=enc("b"),nonce=10,round=10,shardID=0,shardMiniBlockHeaders=[native_mb])])
        carrier_native=dict(native(carrier),epochChangeProposed=False,executionResults=[dict(
            executionResult=dict(baseExecutionResult=dict(headerHash=enc("d"),headerNonce=2,headerRound=2,headerEpoch=2)),
            miniBlockHeaders=[native_mb])])
        proof=dict(highest=3,headers=[dict(block=first),dict(block=earlier,native=earlier_native),dict(block=carrier,native=carrier_native)])
        leg=dict(history=tx,block=source,status={"erd_shard_id":0,"erd_highest_final_nonce":10},metachain_block=earlier,
                 metachain_status={"erd_shard_id":M,"erd_highest_final_nonce":3},to_meta_notification=proof)
        self.assertEqual(obs.canonical_leg(leg,tx["hash"],0,source=True),h("f"))
        # Leaving out the proof does not requalify the mismatching metadata.
        wrong=copy.deepcopy(leg);del wrong["to_meta_notification"]
        with self.assertRaisesRegex(obs.ObservationFailure,"canonical metachain notarization missing"):
            obs.canonical_leg(wrong,tx["hash"],0,source=True)
        no_metadata=copy.deepcopy(wrong);del no_metadata["history"]["NotarizedAtSourceInMetaHash"]
        with self.assertRaisesRegex(obs.ObservationFailure,"canonical metachain notarization missing"):
            obs.canonical_leg(no_metadata,tx["hash"],0,source=True)
        pre=copy.deepcopy(leg)
        last=pre["to_meta_notification"]["headers"][-1]
        last["block"]["miniBlocks"]=[mb]
        last["native"]["miniBlockHeaders"]=last["native"].pop("executionResults")[0]["miniBlockHeaders"]
        del last["native"]["epochChangeProposed"]
        last["native"]["rootHash"]=enc("f")
        self.assertEqual(obs.canonical_leg(pre,tx["hash"],0,source=True),h("f"))
        last["native"]["miniBlockHeaders"]=[]
        with self.assertRaisesRegex(obs.ObservationFailure,"canonical metachain notarization missing"):
            obs.canonical_leg(pre,tx["hash"],0,source=True)
        for label,mutate in (
            ("not final",lambda p:p.update(highest=2)),
            ("missing earlier",lambda p:p["headers"].pop(0)),
            ("wrong source mini",lambda p:p["headers"][1]["native"]["shardInfo"][0].update(shardMiniBlockHeaders=[])),
            ("missing carrier mini",lambda p:p["headers"][2]["native"]["executionResults"][0].update(miniBlockHeaders=[])),
            ("wrong execution nonce",lambda p:p["headers"][2]["native"]["executionResults"][0]["executionResult"]["baseExecutionResult"].update(headerNonce=1)),
            ("wrong destination row",lambda p:p["headers"][1]["block"].update(miniBlocks=[])),
            ("wrong link",lambda p:p["headers"][2]["block"].update(prevBlockHash=h("f"))),
            ("unknown version",lambda p:p["headers"][2]["native"].update(epochChangeProposed="unknown")),
            ("ambiguous result",lambda p:p["headers"][2]["native"]["executionResults"].append(p["headers"][2]["native"]["executionResults"][0])),
        ):
            wrong=copy.deepcopy(leg);mutate(wrong["to_meta_notification"])
            with self.subTest(label=label),self.assertRaisesRegex(obs.ObservationFailure,"canonical metachain notarization missing"):
                obs.canonical_leg(wrong,tx["hash"],0,source=True)

    def test_proxy_result_order_is_hash_sorted_without_losing_payload_or_membership(self):
        native=[dict(hash="f"*64,originalTxHash="a"*64,data="one",logs={"events":[{"identifier":"issue"}]}),
                dict(hash="b"*64,originalTxHash="a"*64,data="two",logs=None)]
        projected=list(reversed(copy.deepcopy(native)))
        self.assertTrue(obs.proxy_result_order_matches(native,projected))
        self.assertFalse(obs.proxy_result_order_matches(native,native))
        self.assertFalse(obs.proxy_result_order_matches(native,projected[:1]))
        self.assertFalse(obs.proxy_result_order_matches(native+native[:1],projected+projected[1:]))
        for field,value in (("data","wrong"),("originalTxHash","0"*64),("logs",None)):
            wrong=copy.deepcopy(projected);wrong[1][field]=value
            self.assertFalse(obs.proxy_result_order_matches(native,wrong))
        self.assertTrue(obs.proxy_result_order_matches(None,None))
        self.assertTrue(obs.proxy_result_order_matches([],[]))
        self.assertFalse(obs.proxy_result_order_matches(None,[]))
        self.assertFalse(obs.proxy_result_order_matches([],None))

    def test_canonical_same_shard_receipt_and_finality(self):
        txhash, bh, mh, rh = ("a"*64,"b"*64,"c"*64,"d"*64)
        t = dict(hash=txhash, blockHash=bh, blockNonce=1, nonce=0, sender="ordinary1",
                 receiver="ordinary2", data=b64(b"ESDTTransfer"), value="0", sourceShard=0,
                 destinationShard=0, miniblockHash=mh, status="success")
        block = dict(hash=bh, nonce=1, shard=0, status="on-chain", receiptsHash=rh,
                     miniBlocks=[dict(hash=mh,sourceShard=0,destinationShard=0,transactions=[dict(t)])])
        leg = dict(history=t,block=block,status={"erd_shard_id":0,"erd_highest_final_nonce":1},
                   metachain_block=dict(hash="e"*64,nonce=2,shard=obs.META,status="on-chain",
                                        notarizedBlocks=[dict(shard=0,hash=bh,nonce=1)]),
                   metachain_status={"erd_shard_id":obs.META,"erd_highest_final_nonce":2})
        self.assertEqual(obs.canonical_leg(leg,txhash,0), rh)
        for change in ("member","final","notary","receipt"):
            wrong = copy.deepcopy(leg)
            if change == "member":
                wrong["block"]["miniBlocks"][0]["transactions"] = []
            elif change == "final":
                wrong["status"]["erd_highest_final_nonce"] = 0
            elif change == "notary":
                wrong["metachain_block"]["notarizedBlocks"] = []
            else:
                del wrong["block"]["receiptsHash"]
            with self.subTest(change=change), self.assertRaises(obs.ObservationFailure):
                obs.canonical_leg(wrong,txhash,0)
        v3 = dict(block)
        del v3["receiptsHash"]
        later = dict(executionResults=[dict(headerHash=bh,headerNonce=1,receiptsHash=rh)])
        self.assertEqual(obs.receipt_commitment(v3,later), rh)

    def test_metadata_and_guardian_reads_require_actual_final_state(self):
        h,root = "a"*64,"b"*64
        bindings = {"$wallet:same":"ordinary", "$shard:same":0, "$token:A":"ORDINA-abcdef"}
        spec = obs.balance("same","$token:A",0,7)
        read = dict(response=dict(code="successful",error="",data=dict(
                        blockInfo=dict(hash=h,nonce=2,rootHash=root),
                        tokenData=dict(tokenIdentifier="ORDINA-abcdef",balance="7",properties="0000"))),
                    block=dict(hash=h,nonce=2,shard=0,status="on-chain",stateRootHash=root,epoch=3,round=2,prevBlockHash="d"*64),
                    status={"erd_shard_id":0,"erd_highest_final_nonce":2})
        current=read["block"]
        successor=dict(current,hash="e"*64,nonce=3,round=3,prevBlockHash=h)
        native=lambda b:dict(nonce=b["nonce"],round=b["round"],epoch=b["epoch"],shardID=b["shard"],
                             prevHash=b64(bytes.fromhex(b["prevBlockHash"])),rootHash=b64(bytes.fromhex(root)))
        read["rootProof"]=dict(status={"erd_shard_id":0,"erd_highest_final_nonce":3},
            headers=[dict(block=copy.deepcopy(current),native=native(current)),dict(block=successor,native=native(successor))])
        def absent_record(header_hash, epoch):
            self.assertEqual((header_hash,epoch),(bytes.fromhex(h),3))
            raise obs.NativeScheduledStateReadError("synthetic missing record")
        def project(spec, row):
            return obs.projection(spec,row,bindings,scheduled_state_lookup=absent_record)
        self.assertEqual(project(spec,read)["balance"],"7")
        with self.assertRaises(obs.ObservationFailure):
            project(obs.balance("same","$token:A",0,8),read)
        wrong=copy.deepcopy(read)
        wrong["response"]["data"]["blockInfo"]["rootHash"]="c"*64
        with self.assertRaises(obs.ObservationFailure):
            project(spec,wrong)
        guard=obs.read("guardian","same",guarded=True,active="same",activated=True)
        del read["response"]["data"]["tokenData"]
        read["response"]["data"]["guardianData"]=dict(guarded=True,activeGuardian=dict(address="ordinary",activationEpoch=3))
        self.assertTrue(project(guard,read)["guarded"])
        read["response"]["data"]["guardianData"]["activeGuardian"]["activationEpoch"]=4
        with self.assertRaises(obs.ObservationFailure):
            project(guard,read)

    def test_u14_guardian_activation_uses_requested_execution_root(self):
        # u14 measured shard-0, nonce 233, epoch 4 operands; the native
        # carrier below is an explicitly synthetic representation of that
        # requested execution result, not a retained live observation.
        h="4113620a1794da7a67bf64b362c3c1150da57064ed0de1281d0184f53b9dde32"
        preceding="ac3e8e3d11d9aaa66492598a1063c7ba7781e3b421ca984e7df3fde6e9e39792"
        executed="f63c9a740e73edd52d6b1a8bd1f9dd2ac3d4664fa1358eb13a6cb404d8a4cc38"
        native=lambda x:b64(bytes.fromhex(x))
        block=dict(hash=h,nonce=233,round=235,epoch=4,shard=0,status="on-chain",
                   prevBlockHash="a"*64,stateRootHash=preceding)
        successor=dict(block,hash="b"*64,nonce=234,round=236,prevBlockHash=h,stateRootHash=executed)
        a=dict(nonce=233,round=235,epoch=4,shardID=0,prevHash=native(block["prevBlockHash"]),
               timestampMs=1,lastExecutionResult={"executionResult":{"baseExecutionResult":{"headerHash":native(block["prevBlockHash"]),"headerNonce":232,"rootHash":native(preceding)}}})
        result={"baseExecutionResult":{"headerHash":native(h),"headerNonce":233,"rootHash":native(executed)}}
        c=dict(nonce=234,round=236,epoch=4,shardID=0,prevHash=native(h),timestampMs=2,executionResults=[result])
        status=dict(erd_shard_id=0,erd_highest_final_nonce=234)
        observed=dict(block=block,status=status,rootProof=dict(status=copy.deepcopy(status),headers=[
            dict(block=copy.deepcopy(block),native=a),dict(block=successor,native=c)]),
            response=dict(code="successful",error="",data=dict(blockInfo=dict(hash=h,nonce=233,rootHash=executed),
            guardianData=dict(guarded=False,activeGuardian=dict(address="ordinary",activationEpoch=4)))))
        spec=obs.read("guardian","same",guarded=False,active="same",activated=True)
        bindings={"$wallet:same":"ordinary","$shard:same":0}
        self.assertEqual(obs.projection(spec,observed,bindings)["activeGuardian"]["activationEpoch"],4)
        for fault in ("preceding","unknown","malformed_version","nonfinal","ambiguous","missing","wrong_nonce","wrong_shard"):
            changed=copy.deepcopy(observed); proof=changed["rootProof"]
            if fault=="preceding": changed["response"]["data"]["blockInfo"]["rootHash"]=preceding
            elif fault=="unknown": proof["headers"][0]["native"].pop("timestampMs");proof["headers"][0]["native"].pop("lastExecutionResult")
            elif fault=="malformed_version": proof["headers"][0]["native"]["timestampMs"]="unknown"
            elif fault=="nonfinal": proof["status"]["erd_highest_final_nonce"]=233
            elif fault=="ambiguous": proof["headers"][1]["native"]["executionResults"].append(
                {"baseExecutionResult":dict(result["baseExecutionResult"],rootHash=native(preceding))})
            elif fault=="missing": proof["headers"].pop()
            elif fault=="wrong_nonce": proof["headers"][1]["native"]["executionResults"][0]["baseExecutionResult"]["headerNonce"]=232
            elif fault=="wrong_shard": proof["headers"][1]["native"]["shardID"]=1
            with self.subTest(fault=fault),self.assertRaises(obs.ObservationFailure):
                obs.projection(spec,changed,bindings)

    def test_pre_v3_account_projection_uses_requested_native_lookup(self):
        h,root,scheduled,successor_root="a"*64,"b"*64,"c"*64,"f"*64
        block=dict(hash=h,nonce=2,shard=0,status="on-chain",stateRootHash=root,epoch=1,round=2,prevBlockHash="d"*64)
        successor=dict(block,hash="e"*64,nonce=3,round=3,prevBlockHash=h,epoch=2)
        native=lambda b:dict(nonce=b["nonce"],round=b["round"],epoch=b["epoch"],shardID=0,
            prevHash=b64(bytes.fromhex(b["prevBlockHash"])),rootHash=b64(bytes.fromhex(root)))
        status=dict(erd_shard_id=0,erd_highest_final_nonce=3)
        row=dict(block=block,status=status,rootProof=dict(status=copy.deepcopy(status),headers=[
            dict(block=copy.deepcopy(block),native={"header":native(block),"scheduledRootHash":b64(bytes.fromhex(root))}),
            dict(block=successor,native={"header":native(successor),"scheduledRootHash":b64(bytes.fromhex(successor_root))})]),
            response=dict(code="successful",error="",data=dict(blockInfo=dict(hash=h,nonce=2,rootHash=scheduled),
                account=dict(address="ordinary",balance="10",nonce=0))))
        spec=obs.account("same");bindings={"$wallet:same":"ordinary","$shard:same":0}
        for branch in ("success", "read-error", "no-scheduled-transactions"):
            with self.subTest(branch=branch):
                control=copy.deepcopy(row)
                expected=scheduled if branch=="success" else root
                control["response"]["data"]["blockInfo"]["rootHash"]=expected
                if branch=="no-scheduled-transactions":
                    # Explicit test-scoped native missing-record outcome.
                    # Header absence on its own must never select fallback.
                    for pair in control["rootProof"]["headers"]:
                        pair["native"]=pair["native"]["header"]
                calls=[]
                def lookup(header_hash, epoch):
                    calls.append((header_hash,epoch))
                    if branch=="success":
                        return bytes.fromhex(scheduled)
                    raise obs.NativeScheduledStateReadError(
                        "synthetic read failure" if branch=="read-error" else "synthetic missing scheduled record")
                def check(e, source=lookup):
                    return obs.projection(spec,e,bindings,scheduled_state_lookup=source)
                pristine=copy.deepcopy(control)
                self.assertEqual(check(control)["balance"],"10")
                self.assertEqual(calls,[(bytes.fromhex(h),1)])
                self.assertEqual(control,pristine)
                opposite=root if branch=="success" else scheduled
                for key,value in (("hash",successor["hash"]),("nonce",3),("rootHash",opposite),("rootHash",successor_root)):
                    bad=copy.deepcopy(control);bad["response"]["data"]["blockInfo"][key]=value
                    unchanged=copy.deepcopy(bad)
                    field={"hash":"block hash","nonce":"block nonce","rootHash":"state root"}[key]
                    with self.subTest(key=key,value=value),self.assertRaisesRegex(obs.ObservationFailure,
                            "^read not anchored to final state: "+field+"$"):
                        check(bad)
                    self.assertEqual(bad,unchanged)
                    self.assertEqual(calls[-1],(bytes.fromhex(h),1))
                # Missing native lookup cannot be replaced with a successor
                # commitment, public response root or self-reported outcome.
                for missing in (None, lambda *_: None, lambda *_: b"short"):
                    with self.assertRaisesRegex(obs.ObservationFailure,"^"+obs.PRE_V3_ACCOUNT_LOOKUP_UNAVAILABLE+"$"):
                        check(control,missing)
                    self.assertEqual(control,pristine)
                forgery=copy.deepcopy(control)
                forgery["rootProof"]["scheduledStateLookup"]={"hash":h,"epoch":1,"rootHash":expected}
                forgery["request"]=list(obs.read_request(spec,bindings,h))
                untouched=copy.deepcopy(forgery)
                for production in (
                    lambda: obs.projection(spec,forgery,bindings),
                    lambda: obs.runner_rpc({"command":"project","spec":spec,"observation":forgery,
                        "bindings":bindings,"scheduled_state_lookup":forgery["rootProof"]["scheduledStateLookup"]}),
                    lambda: obs.compare_reads([spec],[forgery],bindings),
                ):
                    with self.assertRaisesRegex(obs.ObservationFailure,"^"+obs.PRE_V3_ACCOUNT_LOOKUP_UNAVAILABLE+"$"):
                        production()
                    self.assertEqual(forgery,untouched)
                # Missing canonical final successor is an isolated refusal,
                # even if the scheduled lookup itself would succeed.
                incomplete=copy.deepcopy(control);incomplete["rootProof"]["headers"].pop()
                unchanged=copy.deepcopy(incomplete)
                with self.assertRaisesRegex(obs.ObservationFailure,"^read not anchored to final state$"):
                    check(incomplete)
                self.assertEqual(incomplete,unchanged)
                self.assertEqual(check(control)["balance"],"10")
                self.assertEqual(control,pristine)

    def test_pre_v3_coordinate_boundary_covers_every_ordinary_read_kind(self):
        h,header_root,scheduled,successor_root="a"*64,"b"*64,"c"*64,"d"*64
        enc=lambda value:b64(bytes.fromhex(value))
        token="ORDINA-abcdef"
        bindings={"$wallet:same":"ordinary","$shard:same":0,
                  "$token:A":token,"$address:issuer":bytes([7])*32}
        def fixture(shard, fields, vm=False):
            block=dict(hash=h,nonce=2,round=2,epoch=1,shard=shard,status="on-chain",
                       prevBlockHash="f"*64,stateRootHash=header_root)
            successor=dict(block,hash="e"*64,nonce=3,round=3,epoch=2,prevBlockHash=h)
            native=lambda b:dict(nonce=b["nonce"],round=b["round"],epoch=b["epoch"],
                                 prevHash=enc(b["prevBlockHash"]),rootHash=enc(header_root))
            first,second=native(block),native(successor)
            if shard!=obs.META:
                first["shardID"]=second["shardID"]=shard
            else:
                second["additionalData"]={"scheduledRootHash":enc(successor_root)}
            status=dict(erd_shard_id=shard,erd_highest_final_nonce=3)
            info=dict(hash=successor["hash"] if vm else h,nonce=3 if vm else 2,
                      rootHash=successor_root if vm else scheduled)
            return dict(block=block,status=status,rootProof=dict(status=copy.deepcopy(status),
                headers=[dict(block=copy.deepcopy(block),native=first),dict(block=successor,native=second)]),
                response=dict(code="successful",error="",data=dict(blockInfo=info,**fields)))

        # Every account-route consumer must use the same native hash/epoch
        # lookup, not only GET /address/{address}.
        native_role=(b"\x0a"+bytes([len(obs.MINT)])+obs.MINT.encode()).hex()
        ordinary=(
            (obs.account("same"),dict(account=dict(address="ordinary",balance="10",nonce=0)),
             dict(address="ordinary",balance="10",nonce=0)),
            (obs.balance("same","$token:A",0,7,frozen=False),
             dict(tokenData=dict(tokenIdentifier=token,balance="7",properties="0000")),
             dict(tokenIdentifier=token,balance="7",properties="0000")),
            (obs.balance("same","$token:A",1,2,attributes="AA=="),
             dict(tokenData=dict(tokenIdentifier=token,balance="2",nonce=1,attributes="AA==")),
             dict(tokenIdentifier=token,balance="2",nonce=1,attributes="AA==")),
            (obs.roles("same","$token:A",obs.MINT),dict(value=native_role),[obs.MINT]),
            (obs.read("guardian","same",guarded=False),dict(guardianData=dict(guarded=False)),dict(guarded=False)),
        )
        for spec,fields,expected in ordinary:
            with self.subTest(kind=spec["kind"]):
                control=fixture(0,fields); pristine=copy.deepcopy(control)
                def lookup(key,epoch):
                    self.assertEqual((key,epoch),(bytes.fromhex(h),1))
                    return bytes.fromhex(scheduled)
                self.assertEqual(obs.projection(spec,control,bindings,scheduled_state_lookup=lookup),expected)
                with self.assertRaisesRegex(obs.ObservationFailure,"^"+obs.PRE_V3_ACCOUNT_LOOKUP_UNAVAILABLE+"$"):
                    obs.projection(spec,control,bindings)
                bad=copy.deepcopy(control);bad["response"]["data"]["blockInfo"]["rootHash"]=header_root
                unchanged=copy.deepcopy(bad)
                with self.assertRaisesRegex(obs.ObservationFailure,"^read not anchored to final state: state root$"):
                    obs.projection(spec,bad,bindings,scheduled_state_lookup=lookup)
                self.assertEqual(bad,unchanged)
                self.assertEqual(control,pristine)

        # The distinct VM semantics remain exactly the native successor
        # coordinate; no account-store supplier is consulted or required.
        properties=[b""]*18
        properties[0],properties[1],properties[2],properties[6]=(
            b"OrdinaryAlpha",b"FungibleESDT",bindings["$address:issuer"],b"IsPaused-false")
        values=[b64(x) for x in properties]
        vm=(
            (obs.meta("$token:A",name="OrdinaryAlpha",types=["FungibleESDT"],paused=False),values,values),
            (obs.metal_roles("$token:A","same",obs.MINT),[b64(("ordinary:"+obs.MINT).encode())],[obs.MINT]),
        )
        for spec,return_data,expected in vm:
            with self.subTest(kind=spec["kind"]):
                control=fixture(obs.META,dict(data=dict(returnCode="ok",returnMessage="",returnData=return_data)),vm=True)
                def unexpected_lookup(*_):
                    self.fail("VM coordinate must not call account storage")
                pristine=copy.deepcopy(control)
                self.assertEqual(obs.projection(spec,control,bindings),expected)
                self.assertEqual(obs.projection(spec,control,bindings,scheduled_state_lookup=unexpected_lookup),expected)
                for fault in ("requested_root","missing_proof","unknown_version"):
                    bad=copy.deepcopy(control)
                    if fault=="requested_root":
                        bad["response"]["data"]["blockInfo"].update(hash=h,nonce=2,rootHash=scheduled)
                    elif fault=="missing_proof":
                        bad["rootProof"]["headers"].pop()
                    else:
                        bad["rootProof"]["headers"][0]["native"]["executionResults"]=[]
                    unchanged=copy.deepcopy(bad)
                    expected=("^read not anchored to final state: block hash$" if fault=="requested_root"
                              else "^read not anchored to final state$")
                    with self.assertRaisesRegex(obs.ObservationFailure,expected):
                        obs.projection(spec,bad,bindings,scheduled_state_lookup=unexpected_lookup)
                    self.assertEqual(bad,unchanged)
                self.assertEqual(control,pristine)

    def test_readback_must_bracket_native_execution(self):
        before = [{"block": {"shard": 0, "nonce": 3}}]
        after = [{"block": {"shard": 0, "nonce": 6}}]
        legs = [{"block": {"shard": 0, "nonce": 4}, "execution_block": {"nonce": 6}}]
        obs.check_read_window(before, after, legs)
        with self.assertRaises(obs.ObservationFailure):
            obs.check_read_window([{"block": {"shard": 0, "nonce": 4}}], after, legs)
        with self.assertRaises(obs.ObservationFailure):
            obs.check_read_window(before, [{"block": {"shard": 0, "nonce": 5}}], legs)

    def test_incomplete_modes_and_restart_are_not_passes(self):
        with self.assertRaises(obs.ObservationFailure):
            obs.verify_selected_modes({}, ["enabled"])
        with self.assertRaises(obs.ObservationFailure):
            obs.restart_check(dict(procedure="Runbook OP-05", status="PASS", checks=[]))
        # An ordinary receipt label alone does not establish the exact source.
        with self.assertRaises(obs.ObservationFailure):
            obs.verify_pair(dict(node_commit="wrong"),{},b"",b"",b"",b"",{},"enabled",b"",b"")


if __name__ == "__main__":
    unittest.main()
