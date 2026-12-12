#!/usr/bin/env python3
"""Explicit native-only SP2-18 seal and paired session; never modifies upstream."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import tomllib

HERE = Path(__file__).resolve().parent
SCHEMA = "sp218-upstream-reference-v1"
CANDIDATE = "f3-sealed-localnet-manifest-v1"
NODE = ("5123176d1fa9237e52df2680d4e8bbcdc3ceb11a", "d25f0246d6904754fee4b9270c7baec495366a2d")
# The already selected ordinary-only proxy is shared by both worlds. An
# unrelated upstream proxy head has different native API/route configuration.
PROXY = ("77e21eb598b1d87f507ab5edc108c06d30339fd5", "53a27492011bf82ed06946b3d69ce0b2435a4bb4")
DRIVER = "ordinary-runner-source/packages/multiversx-execution-driver"
TOOLS = ("sp218-session.py", "sp218_restart.py", "role_restart.py", "restart_procedure.py",
         "ordinary-runtime.sha256", "ordinary-runtime-inventory.py",
         "ordinary-runtime-inventory.json", "ordinary-runner-node.txt", "run-ordinary.sh", "monitor.py")
GENESIS = ("node/config/genesis.json", "node/config/nodesSetup.json",
           "node/config/walletKey.pem", "node/config/validatorKey.pem", "seednode/config/p2pKey.pem")
BINARIES = {"node/node": ("node", "github.com/multiversx/mx-chain-go/cmd/node"),
            "node/termui": ("node", "github.com/multiversx/mx-chain-go/cmd/termui"),
            "seednode/seednode": ("node", "github.com/multiversx/mx-chain-go/cmd/seednode"),
            "proxy/proxy": ("proxy", "github.com/multiversx/mx-chain-proxy-go/cmd/proxy")}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def record(path):
    require(path.is_file() and not path.is_symlink(), "nonregular sealed member")
    return {"sha256": digest(path), "bytes": path.stat().st_size}


def json_bytes(obj):
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"))+"\n").encode()


def output(argv, **kw):
    return subprocess.check_output(argv, text=True, stderr=subprocess.DEVNULL, **kw).strip()


def pinned(repo, lock):
    require(output(["git", "-C", str(repo), "rev-parse", "HEAD"]) == lock[0] and
            output(["git", "-C", str(repo), "rev-parse", "HEAD^{tree}"]) == lock[1] and
            not output(["git", "-C", str(repo), "status", "--porcelain", "--untracked-files=all"]),
            "untouched pinned upstream checkout required")


def binary_identity(path, module, commit):
    lines = output(["go", "version", "-m", str(path)]).splitlines()
    require(len(lines)>2 and [x.strip().split("\t")[1] for x in lines[1:]
                              if x.startswith("\tpath\t")] == [module], "native binary path unavailable")
    settings = {}
    for line in lines:
        if line.startswith("\tbuild\t"):
            key, sep, value = line.strip().split("\t", 1)[1].partition("=")
            require(sep and key not in settings, "ambiguous binary identity")
            settings[key] = value
    require(settings.get("vcs.revision") == commit and settings.get("vcs.modified") == "false" and
            settings.get("vcs") == "git" and settings.get("-trimpath") == "true" and
            not settings.get("-tags"), "not the clean pinned native binary")
    return record(path)


def checked_member(man, root, rel):
    path = root / rel
    require(path.resolve(strict=True) == path and path.is_relative_to(root) and
            record(path) == man["members"][rel], "sealed package member differs: "+rel)
    return path


def load_manifest(assembly, expected=None):
    path=assembly/"manifest.json"
    require(path.resolve(strict=True)==path, "noncanonical manifest")
    raw=path.read_bytes()
    if expected is not None:
        require(hashlib.sha256(raw).hexdigest()==expected, "manifest digest differs")
    man=json.loads(raw)
    require(Path(man["package_root"])==assembly/"package", "manifest package directory differs")
    return man


def native_projection(rel, data):
    """Remove only the two known DRWA main-config suffixes and carrier section.
    Never use this projection as the source of a native configuration."""
    if rel in ("node/config/config_observer.toml", "node/config/config_validator.toml"):
        marker=b"[[GeneralSettings.DRWAInitialProgrammeInputs]]"
        require(data.count(marker)==1, "candidate DRWA main config shape differs")
        native, suffix=data.split(marker)
        require(b"[GeneralSettings.DRWADeploymentIdentity]" in suffix and
                all(re.fullmatch(rb"(?:\[\[?GeneralSettings\.DRWA(?:InitialProgrammeInputs|DeploymentIdentity(?:\.DB)?)\]\]?|"
                                 rb"(?:Path|SHA256|MaxBytes|MaxChainIDBytes|MaxHeaderBytes|MaxBatchSize|BatchDelaySeconds|MaxOpenFiles)\s*=.*|\s*)", x)
                    for x in (marker+suffix).splitlines()), "unexpected DRWA config suffix")
        return native.rstrip()+b"\n"
    if rel=="node/config/gasSchedules/gasScheduleV9.toml":
        marker=b"[DRWACarrierCost]"
        require(data.count(marker)==1, "candidate DRWA carrier section differs")
        native, suffix=data.split(marker)
        require(set(tomllib.loads((marker+suffix).decode()))=={"DRWACarrierCost"}, "unexpected candidate gas section")
        return native.rstrip()+b"\n"
    return data


def config_value(rel, raw, candidate=False):
    if candidate:
        raw=native_projection(rel,raw)
    if rel.endswith(".toml") and "config/config_" not in rel:
        try:
            return tomllib.loads(raw.decode())
        except tomllib.TOMLDecodeError:
            return raw.rstrip().decode()
    if rel.endswith(".json"):
        return json.loads(raw)
    if "config/config_" in rel:
        # The upstream loader accepts multiline inline tables. Exact text
        # comparison, ignoring trailing whitespace only, is stricter than
        # attempting to interpret them with a different TOML implementation.
        return raw.rstrip().decode()
    return raw.hex()


def input_identity(ref, cand, rroot, croot):
    """Native inputs must be the same, not merely the same segment name."""
    require(ref["sp218_observation_segment"]==cand["sp218_observation_segment"] and
            ref["clock"]==cand["clock"] and
            ref["ordinary_runtime_sha256"]==cand["ordinary_runtime_sha256"], "matched segment/clock/SDK differs")
    release=json.loads(checked_member(cand,croot,"node/config/release.json").read_bytes())
    require(release["native_source"]["proxy"]=={"commit":PROXY[0],"tree":PROXY[1]},"paired native proxy source differs")
    paths=sorted(x for x in ref["members"] if x.startswith(("node/config/","seednode/config/","proxy/config/")))
    extra={"node/config/initial-programme.bin","node/config/deployment-identity.bin",
           "node/config/drwa-synthetic-inputs.json","node/config/drwa.toml","node/config/release.json",
           "node/config/profile.json","node/config/drwa-startup-record.json"}
    candidate_paths={x for x in cand["members"] if x.startswith(("node/config/","seednode/config/","proxy/config/"))}
    require(set(GENESIS)<=set(paths) and candidate_paths-set(paths)==extra and set(paths)<=candidate_paths,
            "ordinary configuration member roster differs")
    values={}
    for path in paths:
        native=config_value(path,checked_member(ref,rroot,path).read_bytes())
        saved=config_value(path,checked_member(cand,croot,path).read_bytes(),True)
        require(native==saved, "ordinary configuration differs: "+path)
        values[path]=ref["members"][path]["sha256"]
    rvm={x:v for x,v in ref["members"].items() if x.startswith("native-vm/")}
    cvm={x:v for x,v in cand["members"].items() if x.startswith("native-vm/")}
    require(rvm and rvm==cvm,"paired native VM inputs differ")
    for rel in rvm:
        checked_member(ref,rroot,rel);checked_member(cand,croot,rel)
    return hashlib.sha256(json_bytes(values|rvm)).hexdigest()


def source_archive(repo, destination, verifier):
    destination.mkdir(parents=True)
    proc=subprocess.Popen(["git","-C",str(repo),"archive","HEAD"],stdout=subprocess.PIPE)
    try:
        subprocess.run(["tar","-x","-C",str(destination)],stdin=proc.stdout,check=True)
    finally:
        proc.stdout.close()
    require(proc.wait()==0,"upstream archive unavailable")
    verify_source(repo,destination,verifier)


def verify_source(repo, destination, verifier):
    proc=subprocess.Popen(["git","-C",str(repo),"archive","HEAD"],stdout=subprocess.PIPE)
    try:
        subprocess.run([sys.executable,"-I","-B",str(verifier),str(destination)],stdin=proc.stdout,check=True)
    finally:
        proc.stdout.close()
    require(proc.wait()==0,"upstream archive unavailable")


def build_native(repo, lock, name, pkg):
    pinned(repo,lock)
    with tempfile.TemporaryDirectory(prefix="sp218-build-") as tmp:
        clone=Path(tmp)/"src"
        subprocess.run(["git","clone","--quiet","--shared","--no-checkout",str(repo),str(clone)],check=True)
        subprocess.run(["git","-C",str(clone),"checkout","--quiet","--detach",lock[0]],check=True)
        pinned(clone,lock)
        env={**os.environ,"GOTOOLCHAIN":"local","GOENV":"off","GOWORK":"off","GOPROXY":"off",
             "GOSUMDB":"off","GOVCS":"*:off","GOFLAGS":"-mod=readonly -trimpath -buildvcs=true","GOTELEMETRY":"off"}
        subprocess.run(["go","mod","verify"],cwd=clone,env=env,check=True)
        for rel,(owner,module) in BINARIES.items():
            if owner!=name: continue
            path=pkg/rel
            subprocess.run(["go","build","-o",str(path),"./cmd/"+Path(module).name],cwd=clone,env=env,check=True)
            binary_identity(path,module,lock[0])
        if name=="node":
            subprocess.run([sys.executable,"-I","-B",str(HERE/"native_vm_artifacts.py"),
                            str(clone),str(pkg/"node"),str(pkg/"native-vm")],env=env,check=True)
        pinned(clone,lock)


def native_config(assembly, cand, croot):
    """Invoke unmodified upstream copy/update helpers with the fixed local
    topology, then apply the same offline transport and Supernova overrides."""
    pkg=assembly/"package"
    for rel in GENESIS:
        shutil.copyfile(checked_member(cand,croot,rel),pkg/rel)
    # Native helpers use unquoted paths. A private scratch alias is used for
    # configuration only; all generated role operands are made canonical.
    with tempfile.TemporaryDirectory(prefix="sp218-config-") as td:
        alias=Path(td)
        for n,p in (("node",assembly/"pinned/node-source"),("proxy",assembly/"pinned/proxy-source"),("pkg",pkg)):
            (alias/n).symlink_to(p,target_is_directory=True)
        peer=tomllib.loads(checked_member(cand,croot,"node/config/p2p.toml").read_text())["KadDhtPeerDiscovery"]["InitialPeerList"]
        require(len(peer)==1 and re.fullmatch(r"/ip4/127\.0\.0\.1/tcp/9999/p2p/[A-Za-z0-9]+",peer[0]),"native seed peer differs")
        script=r'''
export MULTIVERSXTESTNETSCRIPTSDIR="$1/node/scripts/testnet"
source "$MULTIVERSXTESTNETSCRIPTSDIR/variables.sh"
source "$MULTIVERSXTESTNETSCRIPTSDIR/include/config.sh"
export TESTNETDIR="$1/pkg" NODEDIR="$1/node/cmd/node" SEEDNODEDIR="$1/node/cmd/seednode" PROXYDIR="$1/proxy/cmd/proxy"
export SHARDCOUNT=3 SHARD_VALIDATORCOUNT=2 SHARD_OBSERVERCOUNT=1 SHARD_CONSENSUS_SIZE=2
export META_VALIDATORCOUNT=2 META_OBSERVERCOUNT=1 META_CONSENSUS_SIZE=2
export ROUND_DURATION_IN_MS=4000 ROUNDS_PER_EPOCH=15 HYSTERESIS=0.0
export GENESIS_DELAY=900 ALWAYS_NEW_CHAINID=1 P2P_SEEDNODE_ADDRESS="$2"
cp "$SEEDNODEDIR"/config/* "$TESTNETDIR/seednode/config/"
updateSeednodeConfig
copyNodeConfig
updateNodeConfig
copyProxyConfig
updateProxyConfig
'''
        subprocess.run(["bash","-c",script,"native-config",str(alias),peer[0]],check=True,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    # The genesis timestamp and keys belong to the identical selected input,
    # not the time at which the reference helper happened to execute.
    shutil.copyfile(checked_member(cand,croot,"node/config/nodesSetup.json"),pkg/"node/config/nodesSetup.json")
    for role in ("observer","validator"):
        f=pkg/f"node/config/config_{role}.toml"
        s,n=re.subn(r'(?<![A-Za-z0-9_])((?:EnableRound|StartRound|Round) = )440(?=,|\s|$)',r'\g<1>40',f.read_text())
        require(n==5,"native schedule shape differs")
        s,n=re.subn(r'(?m)^    Hosts = \[.*\]$',"    Hosts = []",s);require(n==1,"native NTP shape differs")
        s,n=re.subn(r'(?m)^    StableTagLocation = ".*"$','    StableTagLocation = ""',s);require(n==1,"native version poll shape differs")
        f.write_text(s)
    subprocess.run([sys.executable,"-I","-B",str(HERE/"lifecycle/sp218_observations.py"),
                    "configure-guardian",str(pkg/"node/config")],check=True)
    f=pkg/"node/config/enableRounds.toml"
    s,n=re.subn(r'(?m)^        Round = "440"$','        Round = "40"',f.read_text())
    require(n==1,"native activation schedule differs");f.write_text(s)
    for rel in ("node/config/p2p.toml","seednode/config/p2p.toml"):
        f=pkg/rel
        s,n=re.subn(r'(?m)^(\s*ListenAddress = )"/ip4/0\.0\.0\.0/tcp/%d".*$',r'\g<1>"/ip4/127.0.0.1/tcp/%d"',f.read_text())
        require(n==1,"native listen address differs");f.write_text(s)
    # The upstream script generates the matched native role commands.
    cmd=r'''
export MULTIVERSXTESTNETSCRIPTSDIR="$1/scripts/testnet"
source "$MULTIVERSXTESTNETSCRIPTSDIR/variables.sh"
source "$MULTIVERSXTESTNETSCRIPTSDIR/include/observers.sh"
source "$MULTIVERSXTESTNETSCRIPTSDIR/include/validators.sh"
export TESTNETDIR=/SP218_PACKAGE TOTAL_NODECOUNT=12 LOGLEVEL="*:INFO,process/sync:DEBUG,epochStart/shardchain:DEBUG"
for i in 0 1 2 3; do
  shard=$i; [ "$i" = 3 ] && shard=metachain
  assembleCommand_startObserverNode "$shard" "$i"
done
for i in 0 1 2 3 4 5 6 7; do assembleCommand_startValidatorNode "$i" validator 0; done
'''
    import shlex
    lines=output(["bash","-c",cmd,"native-roles",str(assembly/"pinned/node-source")]).splitlines()
    require(len(lines)==12,"native role command roster differs")
    roles=[]
    for i,line in enumerate(lines):
        kind,index=("observer",i) if i<4 else ("validator",i-4)
        rid=kind+str(index);argv=shlex.split(line)
        # Canonicalize only the known operands (no shell evaluation).
        argv=[v.replace("/SP218_PACKAGE",str(pkg)).replace("localhost:","127.0.0.1:") for v in argv]
        argv[argv.index("-config")+1]=str(pkg/f"node/config/config_{kind}.toml")
        roles.append({"id":rid,"cwd":str(pkg/"node"),"argv":argv})
        (pkg/"node_working_dirs"/rid).mkdir(parents=True)
    return roles


def verify_runtime(assembly, man):
    require(digest(assembly/"ordinary-runtime.sha256")==man["ordinary_runtime_sha256"],"ordinary runner differs")
    names={l.split("  ",1)[1] for l in (assembly/"ordinary-runtime.sha256").read_text().splitlines()}
    required={DRIVER+"/sp218-pair-keys.mjs", DRIVER+"/sp218-canonical.mjs", "sp218_restart.py"}
    if man["sp218_observation_segment"] == "guardian-active":
        required.add(DRIVER+"/sp218-guardian-proof")
    require(required <= names, "SP2-18 runtime member missing")
    subprocess.run(["sha256sum","--check","--status","ordinary-runtime.sha256"],cwd=assembly,check=True)
    subprocess.run([sys.executable,"-I","-B",str(assembly/"ordinary-runtime-inventory.py"),"verify",str(assembly)],check=True)


def native_members_only(root,members):
    for rel in members:
        require(not re.search(r"drwa|programme|deployment-identity|profile\.json|release\.json",rel,re.I),
                "DRWA member refused on reference route")
        if rel.endswith(".toml"):
            require(not re.search(rb"(?im)^\s*(?:\[+[^\n]*DRWA|DRWA\w*\s*=)",(root/rel).read_bytes()),
                    "DRWA config refused on native reference")


def verify_native(assembly, man, node, proxy):
    require(man["schema"]==SCHEMA and man["node"]=={"commit":NODE[0],"tree":NODE[1]} and
            man["native_proxy"]=={"commit":PROXY[0],"tree":PROXY[1]} and
            man["operator_env"]=={"LOCAL_OVERRIDES":str(assembly/"package/local-overrides.sh")},
            "explicit native reference source or startup selection differs")
    root=assembly/"package"
    clock=man["clock"];genesis=clock["genesis_start"]
    require(type(genesis) is int and clock["operator_window"]==[genesis-240,genesis-15] and
            json.loads((root/"node/config/nodesSetup.json").read_text())["startTime"]==genesis,
            "native reference clock differs")
    actual={str(p.relative_to(root)):record(p) for p in root.rglob("*") if p.is_file() or p.is_symlink()}
    require(actual==man["members"] and len(actual)==man["member_count"] and
            man["native_package_identity"]=={"sha256":hashlib.sha256(json_bytes(actual)).hexdigest()},
            "native reference member inventory differs")
    require(set(GENESIS)|set(BINARIES)|{"node/config/config_observer.toml","node/config/config_validator.toml",
            "node/config/enableEpochs.toml","node/config/enableRounds.toml","node/config/p2p.toml",
            "node/config/gasSchedules/gasScheduleV9.toml","native-vm/manifest.json","local-overrides.sh"} <= set(actual),
            "required native reference members missing")
    require((root/"local-overrides.sh").read_text()=="export LOCALNET_MAX_SECONDS=600\n","native runtime cap differs")
    native_members_only(root,actual)
    require(len(man["roles"])==12 and {r["id"] for r in man["roles"]}==
            {f"{kind}{i}" for kind,n in (("observer",4),("validator",8)) for i in range(n)},
            "native role roster differs")
    for role in man["roles"]:
        rid=role["id"];kind="observer" if rid.startswith("observer") else "validator";index=int(rid.removeprefix(kind))
        argv=role["argv"]
        expected=["nice","-n","10","./node","-port",str((21100 if kind=="observer" else 21500)+index),
                  "--profile-mode","-log-save","-log-level","*:INFO,process/sync:DEBUG,epochStart/shardchain:DEBUG",
                  "--log-logger-name","--log-correlation","--use-health-service","-rest-api-interface",
                  f"127.0.0.1:{(10000 if kind=='observer' else 9500)+index}"]
        if kind=="observer": expected+=["-destination-shard-as-observer",str(index) if index<3 else "metachain",
                                      "-validator-key-pem-file","./config/validatorKey.pem","-sk-index",str(11-index)]
        else: expected+=["-sk-index",str(index)]
        expected+=["-working-directory",str(root/"node_working_dirs"/rid),"-config",str(root/f"node/config/config_{kind}.toml")]
        if kind=="observer": expected+=["-operation-mode","db-lookup-extension"]
        require(role["cwd"]==str(root/"node") and argv==expected,"native role command differs")
        require(not any("drwa" in x.lower() for x in role["argv"] if not x.startswith(str(root))),
                "DRWA role operand refused")
    for rel,(owner,module) in BINARIES.items():
        require(binary_identity(root/rel,module,(NODE if owner=="node" else PROXY)[0])==actual[rel],
                "native executable identity differs")
    require(set(man["reference_tools"])=={"upstream-reference.py","verify-archive.py","operator/launch_startup_view.py","monitor.py"},
            "reference tool roster differs")
    for rel,want in man["reference_tools"].items():
        require(record(assembly/rel)==want,"native reference launcher member differs")
    for repo,lock,name in ((node,NODE,"node"),(proxy,PROXY,"proxy")):
        pinned(repo,lock)
        verify_source(repo,assembly/"pinned"/(name+"-source"),assembly/"verify-archive.py")
    verify_runtime(assembly,man)


def verify_candidate(assembly,man):
    root=assembly/"package"
    require(man["schema"]==CANDIDATE and man["node"]["commit"]!=NODE[0] and
            man.get("scope")=="owner-entry-154-synthetic-localnet-only" and
            "node_build_selection" not in man and "lifecycle_runtime_sha256" not in man and
            "sp218_observation_segment" in man and man.get("sp218_observation_seconds")==338,
            "candidate ordinary manifest differs")
    actual={str(p.relative_to(root)):record(p) for p in root.rglob("*") if p.is_file() or p.is_symlink()}
    require(actual==man["members"] and len(actual)==man["member_count"],"candidate package member differs")
    records=b"".join(actual[k]["sha256"].encode()+b"  "+os.fsencode("./"+k)+b"\0"
                     for k in sorted(actual,key=lambda k:os.fsencode("./"+k)))
    require(man["native_package_identity"]=={"sha256":hashlib.sha256(records).hexdigest()},"candidate package identity differs")
    require(man["frozen_operator"]["directory"]=="operator" and
            record(assembly/"operator/launch_startup_view.py")==man["frozen_operator"]["members"]["launch_startup_view.py"],
            "candidate frozen launcher differs")
    require(record(assembly/"operator/sp218_launch.py")==man["sp218_launcher"], "candidate SP2-18 launcher differs")
    require(digest(assembly/"monitor.py")==man["monitor_python_sha256"],"candidate health monitor differs")
    verify_runtime(assembly,man)


def seal(assembly,candidate,node,proxy):
    cand=load_manifest(candidate)
    require(cand["schema"]==CANDIDATE and cand["node"]["commit"]!=NODE[0] and
            "sp218_observation_segment" in cand and cand.get("sp218_observation_seconds")==338,
            "sealed candidate ordinary segment required")
    require(os.environ.get("DRWA_SP218_SEGMENT")==cand["sp218_observation_segment"],
            "explicit reference segment selector differs")
    verify_candidate(candidate,cand)
    pinned(node,NODE);pinned(proxy,PROXY)
    assembly.mkdir(mode=0o700);pkg=assembly/"package"
    for role in ("node","seednode","proxy"):
        (pkg/role/"config").mkdir(parents=True)
    for repo,name in ((node,"node"),(proxy,"proxy")):
        source_archive(repo,assembly/"pinned"/(name+"-source"),HERE/"verify-archive.py")
    roles=native_config(assembly,cand,candidate/"package")
    for repo,lock,name in ((node,NODE,"node"),(proxy,PROXY,"proxy")):
        build_native(repo,lock,name,pkg)
    for rel in ("seednode/logs","proxy/logs"): (pkg/rel).mkdir()
    (pkg/"local-overrides.sh").write_text("export LOCALNET_MAX_SECONDS=600\n")
    (assembly/"operator").mkdir()
    for rel in TOOLS:
        shutil.copyfile(candidate/rel,assembly/rel)
    shutil.copytree(candidate/"ordinary-runner-source",assembly/"ordinary-runner-source",symlinks=True)
    shutil.copyfile(candidate/"operator/launch_startup_view.py",assembly/"operator/launch_startup_view.py")
    shutil.copyfile(HERE/"verify-archive.py",assembly/"verify-archive.py")
    shutil.copyfile(Path(__file__),assembly/"upstream-reference.py")
    members={str(p.relative_to(pkg)):record(p) for p in pkg.rglob("*") if p.is_file() or p.is_symlink()}
    man={"schema":SCHEMA,"package_root":str(pkg),"node":{"commit":NODE[0],"tree":NODE[1]},
         "native_proxy":{"commit":PROXY[0],"tree":PROXY[1]},"roles":roles,"clock":cand["clock"],
         "members":members,"member_count":len(members),
         "native_package_identity":{"sha256":hashlib.sha256(json_bytes(members)).hexdigest()},
         "operator_env":{"LOCAL_OVERRIDES":str(pkg/"local-overrides.sh")},
         "reference_tools":{rel:record(assembly/rel) for rel in ("upstream-reference.py","verify-archive.py","operator/launch_startup_view.py","monitor.py")},
         "candidate_manifest_sha256":digest(candidate/"manifest.json")}
    for k in ("sp218_observation_segment","sp218_observation_seconds","ordinary_runtime_sha256","sp2_13_bounds","sp2_13_op05_roles"):
        if k in cand: man[k]=cand[k]
    man["matched_input_sha256"]=input_identity(man,cand,pkg,candidate/"package")
    verify_native(assembly,man,node,proxy)
    (assembly/"manifest.json").write_bytes(json_bytes(man))
    print("native reference manifest SHA-256:",digest(assembly/"manifest.json"))


def admitted(path, man, sha):
    fields={}
    for line in path.read_text().splitlines():
        key, sep, value=line.partition("=")
        require(sep and key not in fields,"ambiguous admission record")
        fields[key]=value
    require(fields.get("manifest_sha256")==sha and fields.get("native_identity")==man["native_package_identity"]["sha256"] and
            fields.get("admitted_by") and fields.get("basis"),"exact reference/candidate admission missing")


def frozen_launcher(assembly):
    spec=importlib.util.spec_from_file_location("frozen_launcher",assembly/"operator/launch_startup_view.py")
    launcher=importlib.util.module_from_spec(spec);spec.loader.exec_module(launcher)
    return launcher


def inner(assembly, sha, work, admission, node, proxy):
    man=load_manifest(assembly,sha);root=assembly/"package"
    require(man["schema"]==SCHEMA and os.environ.get("RWA_SP218_PAIRED_INPUT")=="1" and
            [x["ifname"] for x in json.loads(output(["/usr/sbin/ip","-j","link","show"]))]==["lo"],
            "native reference must be in paired loopback namespace")
    admitted(admission,man,sha)
    verify_native(assembly,man,node,proxy)
    launcher=frozen_launcher(assembly);launcher.operator_window_check(man,time.time())
    sys.path.insert(0,str(assembly))
    from sp218_restart import stop_native_wrappers, wait_native_health
    monitor_spec=importlib.util.spec_from_file_location("native_monitor",assembly/"monitor.py")
    monitor=importlib.util.module_from_spec(monitor_spec);monitor_spec.loader.exec_module(monitor)
    processes=[];entries=[];start=time.monotonic();started_unix=time.time();runtime_roles={}
    def run(argv,cwd,name):
        with (work/(name+".log")).open("xb") as log:
            p=subprocess.Popen(["/usr/bin/timeout","--signal=INT","--kill-after=5s","600s",*argv],
                               cwd=cwd,stdin=subprocess.DEVNULL,stdout=log,stderr=log)
        processes.append(p);entries.append((p,argv,cwd))
    try:
        run(["nice","-n","10","./seednode"],root/"seednode","seednode")
        time.sleep(5)
        for role in man["roles"]: run(role["argv"],role["cwd"],role["id"])
        time.sleep(60)
        run(["./proxy"],root/"proxy","proxy")
        from urllib.request import build_opener, ProxyHandler
        opener=build_opener(ProxyHandler({}))
        while True:
            require(time.monotonic()-start<180 and all(p.poll() is None for p in processes),"native reference startup failed")
            try:
                for role in man["roles"]:
                    port=role["argv"][role["argv"].index("-rest-api-interface")+1]
                    with opener.open("http://"+port+"/node/status",timeout=2) as r:
                        metrics=json.load(r)["data"]["metrics"]
                        require(metrics["erd_chain_id"]=="local-testnet" and metrics["erd_is_syncing"]==0 and
                                metrics["erd_highest_final_nonce"]>0,"native role not ready")
                with opener.open("http://127.0.0.1:7950/network/config",timeout=2) as r:
                    require(json.load(r)["data"]["config"]["erd_chain_id"]=="local-testnet","native proxy not ready")
                break
            except (OSError,ValueError,KeyError): time.sleep(1)
        wait_native_health(monitor.snapshot)
        spec=importlib.util.spec_from_file_location("native_role_processes",assembly/"role_restart.py")
        role_processes=importlib.util.module_from_spec(spec);spec.loader.exec_module(role_processes)
        linux=role_processes.LinuxProcesses()
        for role in man["roles"]:
            argv=role["argv"];cwd=role["cwd"];rid=role["id"]
            wd=argv[argv.index("-working-directory")+1];binary=str(root/"node/node")
            found=linux.running(wd,binary)
            require(len(found)==1 and found[0]["cwd"]==cwd and found[0]["argv"]==argv[argv.index("./node"):],
                    "actual native role process differs")
            runtime_roles[rid]={"pid":found[0]["pid"],"argv":found[0]["argv"],"cwd":found[0]["cwd"],
                "binary_sha256":digest(root/"node/node"),"config_sha256":digest(Path(argv[argv.index("-config")+1]))}
        subprocess.run([sys.executable,"-I","-B",str(assembly/"sp218-session.py"),"sp218",str(assembly),sha,str(work/"sp218")],
                       timeout=min(338,540-(time.monotonic()-start)),check=True)
    finally:
        clean=stop_native_wrappers(entries,start)
    require(clean and all(p.returncode==0 for p in processes),"native shutdown not clean")
    (work/"RESULT.json").write_bytes(json_bytes({"schema":"sp218-native-result-v1","manifest_sha256":sha,
        "mode":"upstream","interfaces":["lo"],"started_unix":started_unix,"roles":runtime_roles,
        "exits":[p.returncode for p in processes],"elapsed_seconds":time.monotonic()-start}))


def launch_command(assembly,sha,work,admission,node,proxy):
    root=assembly/"package"
    # Sealed inputs remain read-only; only native working directories and
    # runtime log leaves are writable inside the isolated network.
    libs=sorted({str(p.parent) for p in (root/"native-vm").rglob("*.so")})
    require(libs,"native VM libraries unavailable")
    mounts=[]
    for rel in ["node_working_dirs", "seednode/logs", "proxy/logs"]:
        target=root/rel
        view=work/rel;view.mkdir(parents=True)
        mounts+=["--bind",str(view),str(target)]
    return ["/usr/bin/bwrap","--die-with-parent","--new-session","--unshare-all","--cap-drop","ALL","--clearenv",
            "--setenv","PATH",str(Path(shutil.which("go")).parent)+":/usr/bin:/bin:/usr/sbin","--setenv","HOME",str(work),"--setenv","GOENV","off","--setenv","GOTOOLCHAIN","local",
            "--setenv","RWA_SP218_PAIRED_INPUT","1","--setenv","LD_LIBRARY_PATH",":".join(libs),"--ro-bind","/","/","--dev","/dev","--proc","/proc",
            "--tmpfs","/tmp","--bind",str(work),str(work),*mounts,"--",
            sys.executable,"-I","-B",str(assembly/"upstream-reference.py"),"inner",str(assembly),sha,str(work),str(admission),str(node),str(proxy)]


def pair(reference,candidate,r_admit,c_admit,node,proxy,work):
    r=load_manifest(reference);c=load_manifest(candidate)
    rsha,csha=digest(reference/"manifest.json"),digest(candidate/"manifest.json")
    admitted(r_admit,r,rsha);admitted(c_admit,c,csha)
    verify_native(reference,r,node,proxy);verify_candidate(candidate,c)
    require(digest(reference/"monitor.py")==c["monitor_python_sha256"],"paired health monitor differs")
    require(c["schema"]==CANDIDATE and r["candidate_manifest_sha256"]==csha and
            input_identity(r,c,reference/"package",candidate/"package")==r["matched_input_sha256"],
            "matched candidate differs")
    frozen_launcher(reference).operator_window_check(r,time.time())
    frozen_launcher(candidate).operator_window_check(c,time.time())
    spec=importlib.util.spec_from_file_location("observations",reference/DRIVER/"sp218_observations.py")
    obs=importlib.util.module_from_spec(spec);spec.loader.exec_module(obs)
    selected=obs.segment(r["sp218_observation_segment"])
    nodejs=(reference/"ordinary-runner-node.txt").read_text().strip()
    private=subprocess.check_output([nodejs,str(reference/DRIVER/"sp218-pair-keys.mjs"),*selected["wallets"]],
                                    stderr=subprocess.DEVNULL,timeout=20)
    keys=json.loads(private)
    require(set(keys)==set(selected["wallets"]) and len(set(keys.values()))==len(keys) and
            all(re.fullmatch("[0-9a-f]{64}",v) for v in keys.values()),"paired SDK key selection differs")
    del keys
    work.mkdir(mode=0o700);rw=work/"reference";rw.mkdir()
    commands=[launch_command(reference,rsha,rw,r_admit,node,proxy),
              [sys.executable,"-I","-B",str(candidate/"operator/sp218_launch.py"),str(candidate/"manifest.json"),
               csha,str(work/"candidate"),"session","--owner-sealed",c["native_package_identity"]["sha256"],"--paired-stdin"]]
    procs=[]
    try:
        for i,cmd in enumerate(commands):
            with (work/("session-%d.log"%i)).open("xb") as log:
                p=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=log,stderr=log)
            procs.append(p);p.stdin.write(private);p.stdin.close()
        del private
        deadline=time.monotonic()+610
        exits=[p.wait(timeout=max(1,deadline-time.monotonic())) for p in procs]
        require(all(x==0 for x in exits),"paired runtime refused")
    finally:
        for p in procs:
            if p.poll() is None: p.kill();p.wait()
    verify_pair(reference,candidate,r_admit,c_admit,node,proxy,work)
    (work/"PAIR.json").write_bytes(json_bytes({"status":"PASS","reference":rsha,"candidate":csha,"segment":selected["name"]}))


def verify_runtime_pair(r,c,rsha,work):
    native=json.loads((work/"reference/RESULT.json").read_text())
    require(native["schema"]=="sp218-native-result-v1" and native["manifest_sha256"]==rsha and
            native["mode"]=="upstream" and native["interfaces"]==["lo"] and
            native["exits"]==[0]*14 and 0<native["elapsed_seconds"]<=600 and
            r["clock"]["operator_window"][0]<=native["started_unix"]<=r["clock"]["operator_window"][1],
            "actual native result/window/exit differs")
    require(set(native["roles"])=={x["id"] for x in r["roles"]},"native runtime role roster differs")
    pids=set()
    for role in r["roles"]:
        argv=role["argv"];actual=native["roles"][role["id"]]
        rel=str(Path(argv[argv.index("-config")+1]).relative_to(r["package_root"]))
        require(actual["argv"]==argv[argv.index("./node"):] and actual["cwd"]==role["cwd"] and
                actual["binary_sha256"]==r["members"]["node/node"]["sha256"] and
                actual["config_sha256"]==r["members"][rel]["sha256"] and
                type(actual["pid"]) is int and actual["pid"]>0 and actual["pid"] not in pids,
                "native runtime binary/config/role differs")
        pids.add(actual["pid"])
    out=work/"candidate/out"
    result=json.loads((out/"RESULT.json").read_text())
    phases=["preflight","gascheck","start","health","status","sp218","shutdown"]
    if "sp2_13_op05_roles" in c: phases.append("sp213exit")
    require(result["interfaces"]==["lo"] and result["start_inside_window"] is True and
            result["operator_window"]==c["clock"]["operator_window"] and
            c["clock"]["operator_window"][0]<=result["start_began_unix"]<=c["clock"]["operator_window"][1] and
            [(x["name"],x["exit"]) for x in result["results"]]==[(x,0) for x in phases],
            "actual candidate result/window/exit differs")
    issued=json.loads((out/"PUBLISHER.json").read_text())["issued"]
    require(set(issued)=={x["id"] for x in c["roles"]},"candidate actual configured-original role roster differs")
    anchor=c["operator_env"]["NATIVE_DRWA_STARTUP_RECORD"].split(":",2)[0]
    for role in c["roles"]:
        grant=issued[role["id"]]["grant"]
        argv=role["argv"];wd=argv[argv.index("-working-directory")+1]
        require(grant["role"]==role["id"] and grant["chain_id"]=="local-testnet" and
                grant["startup_record_sha256"]==anchor and grant["backing_path"]==str(Path(wd)/"db/local-testnet"),
                "candidate actual configured-original grant differs")


def verify_pair(reference,candidate,r_admit,c_admit,node,proxy,work):
    """Offline replay of the exact admitted pair, with no native runtime or network."""
    r=load_manifest(reference);c=load_manifest(candidate)
    rsha,csha=digest(reference/"manifest.json"),digest(candidate/"manifest.json")
    admitted(r_admit,r,rsha);admitted(c_admit,c,csha)
    verify_native(reference,r,node,proxy)
    # A candidate session writes native DB/log leaves, so post-run replay
    # checks the original sealed members, not live writer leaves.
    require(record(candidate/"operator/launch_startup_view.py")==c["frozen_operator"]["members"]["launch_startup_view.py"],
            "candidate frozen launcher differs")
    require(record(candidate/"operator/sp218_launch.py")==c["sp218_launcher"], "candidate SP2-18 launcher differs")
    for rel in c["members"]: checked_member(c,candidate/"package",rel)
    verify_runtime(candidate,c)
    require(r["candidate_manifest_sha256"]==csha and input_identity(r,c,reference/"package",candidate/"package")==r["matched_input_sha256"],
            "matched candidate differs")
    verify_runtime_pair(r,c,rsha,work)
    spec=importlib.util.spec_from_file_location("observations",reference/DRIVER/"sp218_observations.py")
    obs=importlib.util.module_from_spec(spec);spec.loader.exec_module(obs)
    def evidence(directory):
        records=[json.loads(l) for l in (directory/"OBSERVATIONS.jsonl").read_text().splitlines()]
        restart=directory/"OP05_RESTART.json"
        return records,json.loads(restart.read_text()) if restart.is_file() else None
    rr,rs=evidence(work/"reference/sp218");cr,cs=evidence(work/"candidate/out/sp218")
    return obs.verify_segment_pair(rr,cr,(reference/"manifest.json").read_bytes(),(candidate/"manifest.json").read_bytes(),
                                   frozen_launcher(reference),rs,cs)


def main():
    parser=argparse.ArgumentParser()
    commands=parser.add_subparsers(dest="command",required=True)
    s=commands.add_parser("seal")
    for n in ("assembly","candidate","node","proxy"): s.add_argument(n,type=Path)
    v=commands.add_parser("verify")
    for n in ("assembly","candidate","node","proxy"): v.add_argument(n,type=Path)
    for name in ("pair","verify-pair"):
        p=commands.add_parser(name)
        for n in ("reference","candidate","reference_admit","candidate_admit","node","proxy","work"): p.add_argument(n,type=Path)
    i=commands.add_parser("inner")
    i.add_argument("assembly",type=Path);i.add_argument("sha");i.add_argument("work",type=Path);i.add_argument("admission",type=Path);i.add_argument("node",type=Path);i.add_argument("proxy",type=Path)
    args=parser.parse_args();os.umask(0o077)
    if args.command=="seal":
        require([x["ifname"] for x in json.loads(output(["/usr/sbin/ip","-j","link","show"]))]==["lo"],
                "native reference seal requires a loopback-only namespace")
        seal(args.assembly.resolve(),args.candidate.resolve(strict=True),args.node.resolve(strict=True),args.proxy.resolve(strict=True))
    elif args.command=="verify":
        a=args.assembly.resolve(strict=True);c=args.candidate.resolve(strict=True)
        rm=load_manifest(a);cm=load_manifest(c)
        verify_native(a,rm,args.node.resolve(strict=True),args.proxy.resolve(strict=True))
        verify_candidate(c,cm)
        require(rm["candidate_manifest_sha256"]==digest(c/"manifest.json") and
                input_identity(rm,cm,a/"package",c/"package")==rm["matched_input_sha256"],
                "reference review candidate differs")
        print("native-only seal and matched candidate verified")
    elif args.command in ("pair","verify-pair"):
        function=pair if args.command=="pair" else verify_pair
        function(*(getattr(args,n).resolve() for n in ("reference","candidate","reference_admit","candidate_admit","node","proxy","work")))
        print("SP2-18 exact paired observations PASS")
    else: inner(args.assembly,args.sha,args.work,args.admission,args.node,args.proxy)


if __name__=="__main__":
    try: main()
    except Exception:
        print("SP2-18 upstream reference refused",file=sys.stderr)
        sys.exit(1)
