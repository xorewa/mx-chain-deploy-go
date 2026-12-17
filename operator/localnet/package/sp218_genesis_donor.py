#!/usr/bin/env python3
"""Conserve native genesis supply while adding one selected shard-2 funder.

The private PEM is a separate restricted build input. Only its hash and the
derived public address enter the seal. No key bytes are printed or recorded.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tomllib


def decimal(value):
    if not isinstance(value,str) or not value.isdecimal():
        raise ValueError("native genesis amount is malformed")
    return int(value)


def redistribute(rows, address, allocation):
    if not isinstance(rows,list) or not rows or not isinstance(address,str) or not address:
        raise ValueError("native donor selection is malformed")
    if type(allocation) is not int or allocation<=0 or any(x.get("address")==address for x in rows):
        raise ValueError("native donor address or allocation differs")
    source=rows[0]
    before_balance=decimal(source["balance"])
    before_supply=decimal(source["supply"])
    staking=decimal(source["stakingvalue"])
    if before_supply!=before_balance+staking or allocation>=before_balance:
        raise ValueError("native genesis supply or donor funds differ")
    if source.get("delegation")!={"address":"","value":"0"}:
        raise ValueError("native genesis donor delegation differs")
    result=[dict(x) for x in rows]
    result[0]["balance"]=str(before_balance-allocation)
    result[0]["supply"]=str(before_supply-allocation)
    result.append({"address":address,"supply":str(allocation),"balance":str(allocation),
                   "stakingvalue":"0","delegation":{"address":"","value":"0"}})
    if sum(decimal(x["balance"]) for x in result)!=sum(decimal(x["balance"]) for x in rows) or \
       sum(decimal(x["supply"]) for x in result)!=sum(decimal(x["supply"]) for x in rows):
        raise ValueError("native genesis conservation differs")
    return result


def sha(raw): return hashlib.sha256(raw).hexdigest()


def funding_ceiling(steps, issue_cost, maximum_gas, minimum_gas, gas_price):
    """Bound a selected wallet reserve and the donor's own funding fee."""
    if any(type(x) is not int or x <= 0 for x in
           (steps, issue_cost, maximum_gas, minimum_gas, gas_price)):
        raise ValueError("selected funding geometry differs")
    reserve=(issue_cost+maximum_gas*gas_price)*(steps+1)
    fee=minimum_gas*gas_price
    return reserve, fee, reserve+fee


def account_address(node, driver, pem, index=0):
    script=("const {Account}=require('@multiversx/sdk-core');"
            "Account.newFromPem(process.argv[1],Number(process.argv[2]))"
            ".then(a=>process.stdout.write(a.address.toBech32()+'\\n'))"
            ".catch(()=>process.exit(1))")
    try:
        return subprocess.check_output([node,"-e",script,str(pem),str(index)],cwd=driver,
                                       stderr=subprocess.DEVNULL,text=True,timeout=10).strip()
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        raise ValueError("selected donor PEM identity unavailable") from None


def install(assembly, donor_file, expected_sha, expected_address):
    if not donor_file.is_file() or donor_file.is_symlink():
        raise ValueError("selected donor PEM is not a regular file")
    assembly=assembly.resolve(strict=True)
    donor_file=donor_file.resolve(strict=True)
    donor=donor_file.read_bytes()
    if sha(donor)!=expected_sha or b"PRIVATE KEY" not in donor:
        raise ValueError("selected donor PEM hash or encoding differs")
    driver=assembly/"ordinary-runner-source/packages/multiversx-execution-driver"
    node=(assembly/"ordinary-runner-node.txt").read_text().strip()
    actual=account_address(node,driver,donor_file)
    if actual!=expected_address:
        raise ValueError("selected donor public identity differs")
    spec=importlib.util.spec_from_file_location("launcher",Path(__file__).resolve().parent.parent/"launch_startup_view.py")
    launcher=importlib.util.module_from_spec(spec);spec.loader.exec_module(launcher)
    if launcher.p9_shard_of(actual)!=2:
        raise ValueError("selected donor is not on shard 2")
    cfg=assembly/"package/node/config"
    genesis_file=cfg/"genesis.json"
    wallet_file=cfg/"walletKey.pem"
    genesis=json.loads(genesis_file.read_bytes())
    system=tomllib.loads((cfg/"systemSmartContractsConfig.toml").read_text())
    economics=tomllib.loads((cfg/"economics.toml").read_text())
    cost=decimal(system["ESDTSystemSCConfig"]["BaseIssuingCost"])
    fee=economics["FeeSettings"]
    gas=max(decimal(x["MaxGasLimitPerTx"]) for x in fee["GasLimitSettings"])
    price=decimal(fee["MinGasPrice"])
    sys.path.insert(0,str(Path(__file__).resolve().parent/"lifecycle"))
    from sp218_observations import segments
    max_steps=max(len(s["steps"]) for s in segments().values())
    minimum_gas=max(decimal(x["MinGasLimit"]) for x in fee["GasLimitSettings"])
    reserve, funding_fee, allocation=funding_ceiling(max_steps,cost,gas,minimum_gas,price)
    output=redistribute(genesis,actual,allocation)
    prior=wallet_file.read_bytes()
    if not prior.endswith(b"\n") or donor.count(b"-----BEGIN PRIVATE KEY for ")!=1:
        raise ValueError("native wallet PEM framing differs")
    combined=prior+donor.rstrip(b"\n")+b"\n"
    temporary=cfg/".sp218-wallet-check.pem"
    try:
        temporary.write_bytes(combined)
        os.chmod(temporary,0o600)
        if account_address(node,driver,temporary,len(genesis))!=actual:
            raise ValueError("combined native wallet index differs")
    finally:
        temporary.unlink(missing_ok=True)
    wallet_file.write_bytes(combined)
    genesis_file.write_text(json.dumps(output,indent=2)+"\n")
    public={"schema":"sp218-conserved-genesis-donor-v1","address":actual,"shard":2,
            "source_address":genesis[0]["address"],"allocation_wei":str(allocation),
            "selected_pem_sha256":expected_sha,"wallet_sha256":sha(combined),
            "genesis_sha256":sha(genesis_file.read_bytes()),"max_steps":max_steps,
            "base_issuing_cost_wei":str(cost),"maximum_gas_limit":str(gas),"minimum_gas_price_wei":str(price),
            "maximum_wallet_reserve_wei":str(reserve),"funding_gas_limit":str(minimum_gas),
            "funding_fee_ceiling_wei":str(funding_fee),
            "label":"SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296)"}
    (assembly/"sp218-donor-public.json").write_text(json.dumps(public,sort_keys=True,indent=2)+"\n")
    return public


if __name__=="__main__":
    try:
        if len(sys.argv)!=5: raise ValueError("selected donor operands missing")
        install(Path(sys.argv[1]),Path(sys.argv[2]),sys.argv[3],sys.argv[4])
    except Exception as error:
        print("SP2-18 genesis donor refused: "+str(error),file=sys.stderr)
        sys.exit(1)
