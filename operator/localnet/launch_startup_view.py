#!/usr/bin/python3
"""DRWA sealed localnet operator supervisor (maintained in mx-chain-deploy-go; frozen per admitted package).

What the pinned code at node 42c386da demands, and what this script provides:

A. scripts/testnet/start.sh and preflight.sh (include/config.sh: requireNativeDRWAProvenanceAdmission,
   assembleNativeDRWAStartupConfigArgs):
   - /opt/original-generation-release is a read-only mount holding operator.json equal to
     {"mode":"original","startup_anchor":<anchor>,"overlay":<overlay path>};
   - the start-up record, the overlay, both role configs and nodesSetup.json are each a read-only mount.
B. the node itself in original mode (node/drwaOriginalStartup_linux.go, acquireDRWAOriginal):
   - its working directory <root>/node_working_dirs/<role> and <role>/db exist on ONE read-only mount;
   - <role>/db/<chain id> is an empty directory on a different, writable mount;
   - /opt/original-generation-release is a read-only mount different from the working-directory mount;
   - before OriginalReleaseWaitMilliseconds expires, /opt/original-generation-release/<role>.json holds a grant
     that equals, byte for byte, what the node computes about itself: backing path, backing mount id, chain id,
     deployment identity digest, device, inode, release mount id, role, subject (gid, mount/net/pid/user
     namespaces, pid, start ticks, uid) and start-up record digest. A missing file is retried; any other
     mismatch is final, so the grant is published by one atomic rename.
   The grant can only be written after the node process exists. A publisher thread in this script (host side)
   watches the processes below its own bubblewrap child, takes the facts from /proc/<pid> exactly as Lane C's
   candidate native_original_publisher.py does, and publishes one grant per role, once.

Everything runs with bubblewrap in new user, mount, pid, ipc, uts and NETWORK namespaces: loopback is the only
interface. Every value comes from the package manifest; nothing is defaulted here.

  launch_startup_view.py <manifest.json> <manifest sha256> <fresh work dir> preflight
  launch_startup_view.py <manifest.json> <manifest sha256> <fresh work dir> viewtest
  launch_startup_view.py <manifest.json> <manifest sha256> <fresh work dir> session  --owner-sealed <package sha256>
  launch_startup_view.py <manifest.json> <manifest sha256> <fresh work dir> diagnose --owner-sealed <package sha256>

preflight: the manifest's preflight command only. No node, seednode or proxy is started.
viewtest:  preflight, then a stand-in process (python, not a node) checks from inside the view every mount
           condition of B for every role and waits for a grant the way the node does; the publisher must
           produce a grant that equals the stand-in's own computation byte for byte. Nothing is started.
session:   preflight, start, health, one GET of the shard-1 observer status, shutdown. Refused unless the
           owner's sealed package digest is given and equals the manifest's package identity.
diagnose:  session, plus every tmux pane's output copied to <work dir>/out/panes/ through a pass-through
           `tmux` wrapper placed first on PATH (the pinned scripts are not changed).

L6/L8 copy (Lane T, owner entry 47 "1. yes;2. a"; not for use before its second-reader review): in diagnose
mode only, three read-only steps run inside the same bubblewrap namespaces after "status" and before
"shutdown":
  listeners: every listening TCP/UDP socket in the session's network namespace is on loopback, else the
             step fails and the two reads below are skipped (shutdown still runs);
  termui:    L6, reads the package's own running TermUI pane (session sp2-termui, started by start.sh with the
             pinned ./termui --address <manifest termui.target_endpoint>) with `tmux capture-pane` on the
             package socket, and requires the shard-1 observer header the pinned nativeTermUIStatus requires;
             it starts and ends nothing;
  sdkread:   L8, the admitted Node runtime runs sdk_read_l8.cjs, which calls only
             ProxyNetworkProvider(<manifest proxy.loopback>).getNetworkConfig(); every HTTP request other than
             a GET to 127.0.0.1 is refused inside the driver; no signer, wallet or transaction exists.
P9 copy (Lane T; not for use before its second-reader review): in diagnose mode one more read-only step runs
after "sdkread" and before "shutdown", behind the same listener guard:
  platformread: P9, the RWAPlatform lane's built read check (evidence/rwaplatform_lane_20261129/
             LOCALNET_READ_HANDOFF.md), `node packages/multiversx-execution-driver/dist/localnet-read-check-cli.js
             --account-only` from the platform workspace root, once per selected genesis address, with only
             RWA_CHAIN_PROVIDER_URL=<manifest proxy.loopback>, RWA_CHAIN_EXPECTED_ID=<start-up record ChainID> and
             RWA_LOCALNET_READ_ADDRESS set (no token variable, no proxy variable); the CLI refuses any URL that is
             not http on 127.0.0.1 or [::1], reads GET network/config then GET address/<address>, and has no
             signer; the step requires the handoff's exact success JSON for every address.
             Addresses (v2): selected from this package's own public node/config/genesis.json by a fixed rule,
             never chosen at run time: for shard 1 and then shard 2, the first entry in file order whose address
             upstream's multiShardCoordinator.ComputeIdFromBytes (3 shards) places in that shard. Refused if the
             file is unreadable, any address fails bech32 decoding, a shard has no address, or a selected
             address is not literally present in the file. Addresses only; no key file is read.
SP2-13 (Runbook OP-05 and the Plan UQ-07 composed fault; run only after review and the coordinator's admission): in
session and diagnose modes, phases "op05" and "composed" are added only when the sealed manifest lists them in
sp2_13_procedures. They run inside the same bubblewrap namespaces after the mode's last read phase and before
"shutdown", op05 before composed, followed after "shutdown" by "sp213exit": op05 and sp213exit as the sealed
assembly's restart_procedure.py, composed as its composed_fault.py (each sealed in ordinary-runtime.sha256, with
role_restart.py and restart_procedure.py they import), bounded by the package's native runtime limit
(LOCALNET_MAX_SECONDS of the sealed local-overrides.sh).
v2 timing record: the inner runner records began_unix and ended_unix for every step; RESULT.json carries
start_began_unix (the start step's began_unix) and start_inside_window (manifest clock.operator_window,
inclusive bounds as W1); a run whose start began outside the window, or never began, is reported outside.
"""
import hashlib, json, os, re, socket, struct, subprocess, sys, threading, time, tomllib
from pathlib import Path

RELEASE = "/opt/original-generation-release"
NATIVE_RECEIPT_SCHEMA = "drwa-d16-native-role-receipt-v1"
NATIVE_RECEIPT_SOCKET = "d16-receipt.sock"
NATIVE_ROLE_IDS = tuple([f"validator{i}" for i in range(8)] + [f"observer{i}" for i in range(4)])
NATIVE_OBSERVATION_PREFIX = "DRWA_D16_QUALIFICATION_V1 "
NATIVE_PHASES = ("pre_genesis_original_store", "pre_genesis_account", "canonical_genesis",
                 "finality_evidence_retention_installation", "post_startup")
SELFTEST = "--lane-t-view-selftest"
# L6/L8 copy: admitted runtime and SDK checkout (tools/TOOLS.md of SP2-81C) and the driver next to this file.
OPERATOR_ROOT = Path(__file__).resolve().parent
NODE_RUNTIME = str(OPERATOR_ROOT / "inputs" / "node-runtime" / "bin" / "node")
SDK_CHECKOUT = str(OPERATOR_ROOT / "inputs" / "sdk")
SDK_DRIVER = str(Path(__file__).resolve().parent / "sdk_read_l8.cjs")
# P9 copy: the RWAPlatform lane's built read check, read and executed in place (never modified), pinned by hash.
PLATFORM_ROOT = str(OPERATOR_ROOT / "inputs" / "platform")
PLATFORM_CLI = "packages/multiversx-execution-driver/dist/localnet-read-check-cli.js"
PLATFORM_FILES = {
    "packages/multiversx-execution-driver/dist/localnet-read-check-cli.js": "9a402d024ca3bd4b7baababe6f5a3dc1043b2fc04eecf646e0ed0ebd8e8bdc7c",
    "packages/multiversx-execution-driver/dist/localnet-read-check.js": "a1b5648d9b0a5df7047bb943d7622c285f98ec6bd66ae29eb48a79aefea61115",
    "packages/multiversx-execution-driver/dist/chain-transport.js": "979c3e249550e12e7cef486d68d335fc2294b706e630d02365d00255dbed4f5f",
}
PLATFORM_SDK_VERSION = "15.4.1"
P9_EXPECTED_CHAIN_ID = "local-testnet"
# P9 address rule (v2): one genesis account per listed shard, the first in genesis.json file order.
P9_SHARDS = (1, 2)
P9_NUM_SHARDS = 3
_BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def p9_bech32_decode(address):
    """BIP-173 bech32 decode of an erd1 address to its 32 bytes; SystemExit on any failure."""
    if address != address.lower() or not address.startswith("erd1") or len(address) != 62:
        raise SystemExit("platform read refused: not an erd1 bech32 address: " + address)
    data = []
    for c in address[4:]:
        if c not in _BECH32:
            raise SystemExit("platform read refused: not an erd1 bech32 address: " + address)
        data.append(_BECH32.index(c))
    chk = 1
    for v in [ord(c) >> 5 for c in "erd"] + [0] + [ord(c) & 31 for c in "erd"] + data:
        top = chk >> 25
        chk = (chk & 0x1ffffff) << 5 ^ v
        for i, g in enumerate((0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)):
            chk ^= g if (top >> i) & 1 else 0
    if chk != 1:
        raise SystemExit("platform read refused: bech32 checksum fails: " + address)
    acc, bits, out = 0, 0, []
    for v in data[:-6]:
        acc, bits = (acc << 5) | v, bits + 5
        while bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 0xff)
    if bits >= 5 or (acc << (8 - bits)) & 0xff or len(out) != 32:
        raise SystemExit("platform read refused: bech32 payload is not 32 bytes: " + address)
    return bytes(out)


def p9_shard_of(address):
    """upstream mx-chain-go v2.1.9 sharding/multiShardCoordinator.go L44-47 (calculateMasks) and L55-91
    (ComputeIdFromBytes) for 3 shards: one low byte, maskHigh 3, maskLow 1. Empty and smart-contract
    addresses (mx-chain-core-go v1.5.1 core/address.go IsEmptyAddress, IsSmartContractAddress) are refused:
    a genesis wallet must be a user account."""
    raw = p9_bech32_decode(address)
    if raw == bytes(32) or raw[:8] == bytes(8):
        raise SystemExit("platform read refused: genesis address is not a user account: " + address)
    n = (P9_NUM_SHARDS - 1).bit_length()
    high, low = (1 << n) - 1, (1 << (n - 1)) - 1
    shard = raw[-1] & high
    return shard if shard <= P9_NUM_SHARDS - 1 else raw[-1] & low


def p9_genesis_addresses(path):
    """The fixed P9 rule: for each shard in P9_SHARDS, the first genesis.json entry (file order) in that shard."""
    try:
        text = Path(path).read_text()
        entries = json.loads(text)
    except (OSError, ValueError) as error:
        raise SystemExit("platform read refused: genesis.json unreadable: " + str(error))
    if not isinstance(entries, list) or not entries:
        raise SystemExit("platform read refused: genesis.json is not a non-empty list")
    chosen = {}
    for entry in entries:
        address = entry.get("address") if isinstance(entry, dict) else None
        if not isinstance(address, str):
            raise SystemExit("platform read refused: genesis.json entry without an address string")
        shard = p9_shard_of(address)
        if shard in P9_SHARDS and shard not in chosen:
            chosen[shard] = address
    for shard in P9_SHARDS:
        if shard not in chosen:
            raise SystemExit("platform read refused: genesis.json has no address in shard %d" % shard)
        if text.count('"' + chosen[shard] + '"') < 1:
            raise SystemExit("platform read refused: selected address not literally present: " + chosen[shard])
    return [chosen[s] for s in P9_SHARDS]

P9_READ = r'''
import json, re, subprocess, sys
node, cli, base, chain = sys.argv[1:5]; addresses = sys.argv[5:]
env = {"PATH": "/usr/bin:/bin", "RWA_CHAIN_PROVIDER_URL": base, "RWA_CHAIN_EXPECTED_ID": chain}
ok = bool(addresses); report = []
for address in addresses:
    p = subprocess.run(["/usr/bin/timeout", "--kill-after=3s", "20s", node, cli, "--account-only"],
                       env=env | {"RWA_LOCALNET_READ_ADDRESS": address}, capture_output=True, text=True,
                       stdin=subprocess.DEVNULL)
    try:
        got = json.loads(p.stdout) if p.returncode == 0 else None
    except ValueError:
        got = None
    good = (p.returncode == 0 and p.stdout.endswith("\n") and p.stdout.count("\n") == 1 and isinstance(got, dict)
            and set(got) == {"mode", "chainId", "address", "nonce", "canonicalFinality"}
            and got["mode"] == "account-only" and got["chainId"] == chain and got["address"] == address
            and isinstance(got["nonce"], str) and re.fullmatch(r"[0-9]+", got["nonce"]) is not None
            and got["canonicalFinality"] == "not_established")
    report.append({"address": address, "exit": p.returncode, "stdout": p.stdout, "stderr": p.stderr,
                   "contract_ok": good})
    ok = ok and good
print(json.dumps(report, indent=1))
sys.exit(0 if ok else 1)
'''

STRICT_PROC = r"""
import re as _re
# Complete /proc records only (shared by this launcher and its embedded probes): a record that is truncated, of
# another pid, or not of the kernel's form raises ValueError, never a shorter or default record.
def proc_lines(text, what):
    if not text.endswith("\n"):
        raise ValueError(what + " record incomplete")
    return text[:-1].split("\n")
def proc_stat(text, pid):
    close = text.rfind(")"); head = text[:close]
    if (close < 0 or not text.endswith("\n") or text[close + 1:close + 2] != " " or " (" not in head
            or head.split(" (", 1)[0] != str(pid)):
        raise ValueError("stat record incomplete")
    fields = text[close + 2:].split()
    if (len(fields) != 50 or not _re.fullmatch("[A-Za-z]", fields[0])
            or not all(_re.fullmatch("-?[0-9]+", f) for f in fields[1:])):
        raise ValueError("stat record incomplete")
    return fields
def proc_cmdline(raw):
    if raw and not raw.endswith(b"\0"):
        raise ValueError("command line record incomplete")
    return raw.split(b"\0")[:-1]
def proc_id_map(text):
    rows = []
    for line in proc_lines(text, "id map"):
        f = line.split()
        if len(f) != 3 or not all(_re.fullmatch("[0-9]+", x) for x in f):
            raise ValueError("id map row incomplete")
        rows.append(tuple(map(int, f)))
    return rows
def proc_status(text):
    out = {}
    for line in proc_lines(text, "status"):
        key, sep, value = line.partition(":\t")
        if not sep or not key or key in out:
            raise ValueError("status row incomplete")
        out[key] = value
    return out
def proc_mounts(text):
    rows = []
    for line in proc_lines(text, "mountinfo"):
        f = line.split(" ")
        if len(f) < 10 or "-" not in f[6:] or not _re.fullmatch("[0-9]+", f[0]):
            raise ValueError("mountinfo row incomplete")
        rows.append(f)
    return rows
NET_TOKENS = {"tcp": (12, 17), "tcp6": (12, 17), "udp": (13,), "udp6": (13,)}
def proc_net_rows(name, text):
    width = 32 if name.endswith("6") else 8; lines = proc_lines(text, "socket table " + name)
    if lines[0].split()[:2] != ["sl", "local_address"]:
        raise ValueError("socket table header differs: " + name)
    rows = []
    for line in lines[1:]:
        f = line.split()
        if (len(f) not in NET_TOKENS[name] or not _re.fullmatch(r"[0-9]+:", f[0])
                or not all(_re.fullmatch("[0-9A-F]{%d}:[0-9A-F]{4}" % width, x) for x in f[1:3])
                or not _re.fullmatch("[0-9A-F]{2}", f[3])):
            raise ValueError("socket row incomplete: " + name)
        rows.append(f)
    return rows
"""
exec(STRICT_PROC)

LISTENERS = STRICT_PROC + r'''
import ipaddress, sys
bad = []; seen = 0
for name, family in (("tcp", 4), ("tcp6", 6), ("udp", 4), ("udp6", 6)):
    for f in proc_net_rows(name, open("/proc/net/" + name).read()):
        local, state = f[1], f[3]
        if name.startswith("tcp") and state != "0A": continue
        address_hex = local.split(":")[0]
        raw = bytes.fromhex(address_hex)
        if family == 4: address = ipaddress.IPv4Address(raw[::-1])
        else: address = ipaddress.IPv6Address(b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4)))
        seen += 1
        mapped = getattr(address, "ipv4_mapped", None)
        if not (address.is_loopback or (mapped is not None and mapped.is_loopback)):
            bad.append(name + " " + str(address) + ":" + str(int(local.split(":")[1], 16)))
print({"listening_sockets": seen, "non_loopback": bad})
sys.exit(1 if bad or seen == 0 else 0)
'''

TERMUI_READ = STRICT_PROC + r'''
import re, subprocess, sys, time
socket, target = sys.argv[1], sys.argv[2]; header = re.compile(r"\(Shard 1 - observer( - [^)]*)?\)")
# r2: in native mode every pane command is exec'd through /usr/bin/timeout (terminal.sh), so the pane's
# current command is "timeout"; the pane process's own argv must name the pinned ./termui on the target.
def runs_termui(listing):
    # One complete pane row and the pane process's complete command line; anything else is no match.
    if listing.count("\n") != 1 or not listing.endswith("\n"): return False
    name, _, pid = listing[:-1].partition(" ")
    if name not in ("timeout", "termui") or not pid.isdigit(): return False
    try: argv = proc_cmdline(open("/proc/" + pid + "/cmdline", "rb").read())
    except (OSError, ValueError): return False
    want = [b"./termui", b"--address", target.encode()]
    return any(argv[i:i + 3] == want for i in range(len(argv)))
for attempt in range(10):
    command = subprocess.run(["/usr/bin/tmux", "-f", "/dev/null", "-S", socket, "list-panes", "-t", "sp2-termui",
                              "-F", "#{pane_current_command} #{pane_pid}"], capture_output=True, text=True)
    pane = subprocess.run(["/usr/bin/tmux", "-f", "/dev/null", "-S", socket, "capture-pane", "-p", "-t", "sp2-termui:0.0"],
                          capture_output=True, text=True)
    if command.returncode == 0 and pane.returncode == 0 and runs_termui(command.stdout) and header.search(pane.stdout):
        sys.stdout.write(re.sub(r"\b[0-9a-fA-F]{64,}\b", "<REDACTED-HEX>", pane.stdout))
        sys.exit(0)
    time.sleep(1)
sys.stderr.write("TermUI pane did not show the shard-1 observer: " + command.stdout + command.stderr + pane.stderr + "\n")
sys.exit(1)
'''

def mountinfo_path(field):
    """Decode exactly the four Linux proc mountinfo pathname escapes, once."""
    return re.sub(r"\\(?:040|011|012|134)", lambda m: chr(int(m[0][1:], 8)), field)


CHECKER = STRICT_PROC + r'''
import json, os, re, sys, time
def mountinfo_path(field):
    """Decode exactly the four Linux proc mountinfo pathname escapes, once."""
    return re.sub(r"\\(?:040|011|012|134)", lambda m: chr(int(m[0][1:], 8)), field)
spec = json.load(open(sys.argv[1])); RELEASE = spec["release"]; problems = []; mine = None
def mounts():
    rows = {}
    for f in proc_mounts(open("/proc/self/mountinfo").read()):
        rows[mountinfo_path(f[4])] = (int(f[0]), f[5].split(","))
    return rows
def mount_of(path, rows):
    p = path
    while p not in rows: p = os.path.dirname(p)
    return rows[p]
rows = mounts()
rel = mount_of(RELEASE, rows)
for role in spec["roles"]:
    wd, store = role["working_directory"], role["database"]; parent = os.path.dirname(store)
    try:
        w, p, s = mount_of(wd, rows), mount_of(parent, rows), mount_of(store, rows)
        ok = (os.path.isdir(wd) and os.stat(wd).st_uid == os.geteuid() and os.statvfs(wd).f_flag & os.ST_RDONLY
              and os.statvfs(parent).f_flag & os.ST_RDONLY and w[0] == p[0]
              and not os.statvfs(store).f_flag & os.ST_RDONLY and s[0] != p[0] and os.listdir(store) == []
              and os.statvfs(RELEASE).f_flag & os.ST_RDONLY and rel[0] != p[0]
              and all(os.path.isdir(x) and not os.statvfs(x).f_flag & os.ST_RDONLY for x in role["writer_leaves"]))
    except OSError as err:
        ok = False; problems.append(role["id"] + ": " + str(err))
    if not ok: problems.append(role["id"] + ": mount conditions of acquireDRWAOriginal not met")
# wait for the grant as the node does, for the stand-in role
role = next(r for r in spec["roles"] if r["working_directory"] == sys.argv[sys.argv.index("-working-directory") + 1])
ticks = int(proc_stat(open("/proc/self/stat").read(), os.getpid())[19])
st = os.stat(role["database"])
expected = {"backing_path": role["database"], "backing_mount_id": mount_of(role["database"], rows)[0], "chain_id": spec["chain_id"],
            "deployment_identity_sha256": spec["identity_sha256"], "device": st.st_dev, "inode": st.st_ino,
            "release_mount_id": rel[0], "role": role["id"],
            "subject": {"gid": os.getegid(), "mountns": os.readlink("/proc/self/ns/mnt"), "netns": os.readlink("/proc/self/ns/net"),
                        "pid": os.getpid(), "pidns": os.readlink("/proc/self/ns/pid"), "start_ticks": ticks,
                        "uid": os.geteuid(), "userns": os.readlink("/proc/self/ns/user")},
            "startup_record_sha256": spec["startup_record_sha256"]}
want = (json.dumps(expected, indent=2) + "\n").encode()
deadline = time.monotonic() + spec["wait_ms"] / 1000; got = None; path = RELEASE + "/" + role["id"] + ".json"
while time.monotonic() < deadline:
    try:
        got = open(path, "rb").read(); break
    except FileNotFoundError:
        time.sleep(0.02)
info = os.stat(path) if got is not None else None
grant_ok = (got == want and len(got) <= spec["max_bytes"] and info.st_nlink == 1 and info.st_uid == os.geteuid())
json.dump({"mount_problems": problems, "grant_received": got is not None, "grant_equals_own_computation": bool(grant_ok),
           "grant_bytes": None if got is None else len(got), "expected": expected,
           "received": None if got is None else got.decode(errors="replace")}, open(spec["out"] + "/VIEWTEST.json", "w"), indent=1)
sys.exit(0 if (not problems and grant_ok) else 1)
'''

# r3 (owner entry 59-A): G1 gas schedule consistency, run right after preflight in every mode, so "start" and
# everything after it are gated on it. For every node role of the manifest it resolves the gas schedule the role is
# configured with (the role's -epoch-config, default ./config/enableEpochs.toml, and -gas-costs-config, default
# ./config/gasSchedules, relative to the role's cwd; the epoch-0 FileName of [GasSchedule] GasScheduleByEpochs, exactly
# one entry), hashes it and requires it to equal the expected digest: manifest gas_schedule.generated_sha256 when the
# manifest records a carrier section, otherwise the manifest's member digest of that file, which must then have no
# [DRWACarrierCost] section ("no carrier section"). Every role must resolve to the same file and digest. Read-only.
GASCHECK = r'''
import hashlib, json, sys, tomllib
from pathlib import Path
cfg = json.load(open(sys.argv[1])); seen = {}; rows = []
def flag(argv, names, default):
    for n in names:
        if n in argv: return argv[argv.index(n) + 1]
    return default
for r in cfg["roles"]:
    cwd = Path(r["cwd"])
    epochs = cwd / flag(r["argv"], ("-epoch-config", "--epoch-config"), "./config/enableEpochs.toml")
    gasdir = cwd / flag(r["argv"], ("-gas-costs-config", "--gas-costs-config"), "./config/gasSchedules")
    by = tomllib.loads(epochs.read_text())["GasSchedule"]["GasScheduleByEpochs"]
    if len(by) != 1 or by[0]["StartEpoch"] != 0:
        sys.exit("G1: " + r["id"] + ": expected exactly one GasScheduleByEpochs entry with StartEpoch 0")
    path = (gasdir / by[0]["FileName"]).resolve(strict=True)
    raw = path.read_bytes(); digest = hashlib.sha256(raw).hexdigest()
    carrier = "DRWACarrierCost" in tomllib.loads(raw.decode())
    rows.append({"role": r["id"], "file": str(path), "sha256": digest, "carrier_section": carrier})
    seen[str(path)] = digest
ok = len(seen) == 1 and str(Path(cfg["expected_file"]).resolve()) in seen and set(seen.values()) == {cfg["expected_sha256"]}
ok = ok and all(row["carrier_section"] == cfg["carrier_expected"] for row in rows)
print(json.dumps({"step": "G1 gas schedule consistency", "expectation": cfg["label"], "expected_sha256": cfg["expected_sha256"],
                  "roles": rows, "consistent": ok}, indent=1))
sys.exit(0 if ok else 1)
'''


def gas_expectation(man, root):
    """Expected active schedule for G1, from the manifest only; never skipped."""
    epochs = tomllib.loads((root / "node/config/enableEpochs.toml").read_text())["GasSchedule"]["GasScheduleByEpochs"]
    if len(epochs) != 1 or epochs[0]["StartEpoch"] != 0:
        raise SystemExit("G1 refused: expected exactly one GasScheduleByEpochs entry with StartEpoch 0")
    rel = "node/config/gasSchedules/" + epochs[0]["FileName"]
    member = man["members"].get(rel)
    if member is None:
        raise SystemExit("G1 refused: the active gas schedule is not a package member: " + rel)
    gs = man.get("gas_schedule")
    if gs:
        if Path(gs["active_file"]) != root / rel or member["sha256"] != gs["generated_sha256"]:
            raise SystemExit("G1 refused: manifest gas_schedule does not match the package member " + rel)
        return {"label": "carrier section " + gs["section_sha256"], "expected_file": str(root / rel),
                "expected_sha256": gs["generated_sha256"], "carrier_expected": True}
    return {"label": "no carrier section", "expected_file": str(root / rel), "expected_sha256": member["sha256"],
            "carrier_expected": False}


# OP-10 is a distinct passive observation, not a restart or a composed
# procedure. These requirements are Runbook OP-10 (L136–140), UQ-07 L542
# and O267; a static seal cannot establish any of the live observations.
OP10_OBSERVATIONS = (
    "Verify backups/history/identity against the accepted trust inputs before any use.",
    "Use only the supported and qualified restart/import/checkpoint/reassignment path.",
    "permanent membership, source/shard/nonce/accounting and holder decisions",
    "live replay/ACK state, restrictions/fences, active/pending release and profile semantics",
    "pricing/funding, pending effects and terminal commitments",
    "consistency across the selected node/VM/storage/configuration graph; backup checksum alone is insufficient",
    "supported fixed-topology reassignment and exact old/current/target authority and CEB generations",
    "no unapproved shard split/merge or arbitrary supply-origin relocation",
    "no recycled permanent slots, deleted effects, time-derived ACKs or manufactured empty position roots",
    "actual continuation and observer accuracy before affected service resumes",
    "three execution shards plus metachain, seednode, observers, proxy and TermUI visibility with raw evidence",
    "one loopback launch, no public network, no storage wipe or nonce reset",
)


def op10_selection(man):
    """Validate the passive-only selection; never infer it from ordinary health."""
    listed = man.get("sp2_13_procedures")
    selected = listed == ["op10"]
    if not selected:
        if "sp2_13_op10" in man or isinstance(listed, list) and "op10" in listed:
            raise SystemExit("OP-10 refused: selection must be exclusive")
        return False
    if any(key in man for key in ("sp2_13_bounds", "sp2_13_op05_roles", "sp2_13_composed_bounds",
                                   "ordinary_runtime_sha256", "lifecycle_runtime_sha256", "node_build_selection")):
        raise SystemExit("OP-10 refused: incompatible runtime or procedure bounds")
    record = man.get("sp2_13_op10")
    if (not isinstance(record, dict) or set(record) != {"status", "observations", "receipt_sha256"}
            or record["status"] != "REQUIRED_AT_LAUNCH" or record["observations"] != list(OP10_OBSERVATIONS)
            or not isinstance(record["receipt_sha256"], str) or not re.fullmatch("[0-9a-f]{64}", record["receipt_sha256"])):
        raise SystemExit("OP-10 refused: required observations or receipt binding differ")
    return True


def op10_receipt_members(man, assembly):
    """Read-only exact member checks, including the monitor imported by the receipt."""
    if not op10_selection(man):
        raise SystemExit("OP-10 refused: passive selection absent")
    assembly = Path(assembly)
    if any((assembly / name).exists() or (assembly / name).is_symlink()
           for name in ("ordinary-runtime.sha256", "lifecycle-runtime.sha256")):
        raise SystemExit("OP-10 refused: other runtime inventory present")
    root = assembly / "op10-receipt"
    if root.is_symlink() or (root / "templates").is_symlink():
        raise SystemExit("OP-10 refused: non-regular receipt directory")
    for relative, expected in (("reassignment_receipt.py", man["sp2_13_op10"]["receipt_sha256"]),
                               ("templates/monitor.py", man["monitor_python_sha256"]),
                               ("../monitor.py", man["monitor_python_sha256"]),
                               ("../monitor.sh", man["monitor_sha256"])):
        path = root / relative
        if path.resolve(strict=True) != path.parent.resolve(strict=True) / path.name or path.is_symlink() or not path.is_file():
            raise SystemExit("OP-10 refused: non-regular receipt member")
        if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise SystemExit("OP-10 refused: receipt member digest differs")
    return root


# Only the retained public observation is checked here. Native health also
# emits ordinary text, which is not public JSON evidence; retain the actual
# stdout and feed JSON-looking rows to the existing strict receipt reader.
# Other OP-10 observations remain explicitly required, never credited here.
OP10_CHECK = r'''
import hashlib, json, sys, types
from pathlib import Path
root, manifest, digest, health = sys.argv[1:]
root = Path(root)
manifest_raw = Path(manifest).read_bytes()
if hashlib.sha256(manifest_raw).hexdigest() != digest:
    raise SystemExit("OP-10 refused: manifest digest differs")
man = json.loads(manifest_raw)
required_observations = ''' + repr(list(OP10_OBSERVATIONS)) + r'''
record = man.get("sp2_13_op10")
if (not isinstance(record, dict) or record.get("status") != "REQUIRED_AT_LAUNCH"
        or record.get("observations") != required_observations):
    raise SystemExit("OP-10 refused: required observations differ")
def load_exact(name, path, expected):
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected:
        raise SystemExit("OP-10 refused: receipt source digest differs")
    module = types.ModuleType(name)
    module.__file__ = str(path)
    sys.modules[name] = module
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module
sys.modules["templates"] = types.ModuleType("templates")
load_exact("templates.monitor", root / "templates/monitor.py", man["monitor_python_sha256"])
reader = load_exact("reassignment_receipt", root / "reassignment_receipt.py", man["sp2_13_op10"]["receipt_sha256"])
raw = Path(health).read_bytes()
rows = b"\n".join(line for line in raw.splitlines() if line.lstrip().startswith(b"{"))
receipt = reader.verify(manifest_raw, digest, rows)
print(json.dumps({"scope": "PUBLIC_REASSIGNMENT_RECONCILIATION_ONLY", "receipt": receipt,
                  "health_stdout_sha256": hashlib.sha256(raw).hexdigest(),
                  "other_op10_observations": "REQUIRED_AT_LAUNCH",
                  "required_observations": required_observations}, sort_keys=True))
'''


def op10_step(man, manifest_path, digest, out, python):
    assembly = Path(manifest_path).resolve(strict=True).parent
    root = op10_receipt_members(man, assembly)
    return {"name": "op10", "argv": [python, "-I", "-B", "-c", OP10_CHECK, str(root),
                                       str(manifest_path), digest, str(out / "health.stdout")],
            "cwd": str(assembly), "timeout": man["operator_argv"]["health"]["timeout_seconds"]}


SP213_PHASES = ("op05", "composed")  # fixed order: the single-role persisted restarts, then the composed fault
SP213_ENTRY = {"op05": "restart_procedure.py", "composed": "composed_fault.py"}
SP213_EXIT = "sp213exit"             # after the native shutdown: no package-owned runtime process remains


def session_phases(man, mode):
    """The session or diagnose phases; SP2-13 phases only when the sealed manifest lists them."""
    phases = ["preflight", "gascheck", "start", "health", "status", "shutdown"]
    if mode == "diagnose":
        phases = ["preflight", "gascheck", "start", "health", "status", "listeners", "termui", "sdkread", "platformread", "shutdown"]
    if op10_selection(man):
        return phases[:-1] + ["op10"] + phases[-1:]
    listed = man.get("sp2_13_procedures")
    if listed is None:
        return phases
    if (not isinstance(listed, list) or not listed or len(set(listed)) != len(listed)
            or any(p not in SP213_PHASES for p in listed)):
        raise SystemExit("SP2-13 refused: sp2_13_procedures must list distinct entries of " + str(list(SP213_PHASES)))
    if "ordinary_runtime_sha256" not in man:
        raise SystemExit("SP2-13 refused: the procedures are sealed only with the ordinary runtime")
    return phases[:-1] + [p for p in SP213_PHASES if p in listed] + phases[-1:] + [SP213_EXIT]


def native_runtime_seconds(path):
    """scripts/testnet/include/terminal.sh nativeRuntimeLimit: LOCALNET_MAX_SECONDS, one value in 1..600."""
    values = re.findall(r"export LOCALNET_MAX_SECONDS=([^\s]*)", Path(path).read_text())
    if len(values) != 1 or not re.fullmatch("[0-9]{1,3}", values[0]) or not 1 <= int(values[0]) <= 600:
        raise SystemExit("SP2-13 refused: LOCALNET_MAX_SECONDS is not one value in 1..600")
    return int(values[0])


def sp213_step(name, man, manifest_path, digest, out, python):
    """The sealed entry of this phase (restart_procedure.py for op05 and the exit check, composed_fault.py for the
    composed fault), checked with role_restart.py and restart_procedure.py against their ordinary-runtime.sha256
    lines first."""
    assembly = Path(manifest_path).resolve(strict=True).parent
    inventory = assembly / "ordinary-runtime.sha256"
    raw = inventory.read_bytes()
    if hashlib.sha256(raw).hexdigest() != man["ordinary_runtime_sha256"]:
        raise SystemExit("SP2-13 refused: ordinary runtime inventory differs from the manifest")
    # Every line one complete "<sha256>  <name>" record, each name once; anything else refuses.
    text = raw.decode("utf-8")
    entries = [re.fullmatch(r"([0-9a-f]{64})  (\S.*)", line) for line in text[:-1].split("\n")] \
        if text.endswith("\n") else [None]
    if not all(entries) or len({m[2] for m in entries}) != len(entries):
        raise SystemExit("SP2-13 refused: ordinary runtime inventory is not complete sha256 records")
    lines = {m[2]: m[1] for m in entries}
    entry = SP213_ENTRY.get(name, "restart_procedure.py")
    for member in dict.fromkeys((entry, "restart_procedure.py", "role_restart.py")):
        if lines.get(member) != hashlib.sha256((assembly / member).read_bytes()).hexdigest():
            raise SystemExit("SP2-13 refused: " + member + " is not the sealed copy")
    limit = native_runtime_seconds(man["operator_env"]["LOCAL_OVERRIDES"])
    mode = "exit" if name == SP213_EXIT else name
    return {"name": name, "argv": [python, "-I", "-B", str(assembly / entry), mode, str(assembly),
                                   digest, str(out / name)], "cwd": str(assembly),
            "timeout": 30 if name == SP213_EXIT else limit}


def operator_window_check(man, now):
    """W1: refuse a session outside the manifest's recorded operator window, before any process starts.

    The window is the manifest's clock.operator_window [opens, closes], read as inclusive Unix seconds; it is
    recorded by the stage-2 assembly at fixed offsets before clock.genesis_start. A missing or malformed window
    refuses, so the check never skips silently."""
    clock = man.get("clock") or {}
    window, genesis = clock.get("operator_window"), clock.get("genesis_start")
    if not (isinstance(window, list) and len(window) == 2 and all(type(v) is int for v in window)
            and type(genesis) is int and window[0] <= window[1] < genesis):
        raise SystemExit("W1 refused: the manifest has no well-formed clock.operator_window before clock.genesis_start")
    opens, closes = window
    record = {"operator_window": [opens, closes], "genesis_start": genesis, "now": now}
    if not opens <= now <= closes:
        where = "before the window opens" if now < opens else "after the window closed"
        raise SystemExit("W1 refused: session start at %.3f is %s; operator window [%d, %d] (inclusive), genesis start %d"
                         % (now, where, opens, closes, genesis))
    return record


INNER = r'''
import hashlib, json, os, subprocess, sys, time
from pathlib import Path

def live_roles(guard):
    image = os.stat(guard["executable"])
    found = {r["id"]: [] for r in guard["roles"]}
    for entry in os.listdir("/proc"):
        if not entry.isdigit(): continue
        proc = Path("/proc") / entry
        try:
            exe = os.stat(proc / "exe")
            if (exe.st_dev, exe.st_ino) != (image.st_dev, image.st_ino): continue
            if os.readlink(proc / "cwd") != guard["cwd"]: continue
            argv = [os.fsdecode(v) for v in (proc / "cmdline").read_bytes().split(b"\0") if v]
            if argv.count("-working-directory") != 1: continue
            wd = argv[argv.index("-working-directory") + 1]
            for role in guard["roles"]:
                if wd == role["working_directory"]: found[role["id"]].append(int(entry))
        except (OSError, IndexError, ValueError): continue
    return found

plan = json.load(open(sys.argv[1])); results = []; started = False; failed = False
resolver = Path(plan["assembly"]) / "public_manifest_paths.py"
if hashlib.sha256(resolver.read_bytes()).hexdigest() != plan["public_path_resolver_sha256"]:
    raise SystemExit("public result path resolver differs from sealed identity")
sys.path.insert(0, plan["assembly"])
from public_manifest_paths import public_run_result
for step in plan["steps"]:
    if failed and step["name"] not in ("shutdown", "sp213exit"): continue
    if step["name"] in ("shutdown", "sp213exit") and not started: continue
    if step["name"] == "start": started = True
    o = open(plan["out"] + "/" + step["name"] + ".stdout", "wb"); e = open(plan["out"] + "/" + step["name"] + ".stderr", "wb")
    began = time.time()
    try:
        rc = subprocess.run(step["argv"], cwd=step["cwd"], stdout=o, stderr=e, stdin=subprocess.DEVNULL, timeout=step["timeout"]).returncode
    except subprocess.TimeoutExpired:
        rc = "timeout"
    except OSError as error:
        rc = "unavailable: " + type(error).__name__
    result = {"name": step["name"], "argv": step["argv"], "cwd": step["cwd"], "exit": rc,
              "began_unix": began, "ended_unix": time.time()}
    if step["name"] == "start" and rc == 0 and plan.get("native_role_guard"):
        guard = plan["native_role_guard"]
        until = time.monotonic() + 3
        while True:
            found = live_roles(guard)
            if all(len(pids) == 1 for pids in found.values()) or time.monotonic() >= until: break
            time.sleep(0.1)
        result["native_role_guard"] = {"present": sorted(k for k, pids in found.items() if len(pids) == 1),
                                       "missing": sorted(k for k, pids in found.items() if not pids),
                                       "duplicate": sorted(k for k, pids in found.items() if len(pids) > 1)}
        if any(len(pids) != 1 for pids in found.values()): result["exit"] = rc = 1
    results.append(result)
    failed = failed or rc != 0
links = subprocess.run(["/usr/sbin/ip", "-j", "link", "show"], capture_output=True, text=True).stdout
start_began = next((r["began_unix"] for r in results if r["name"] == "start"), None)
window = plan.get("operator_window")
inside = bool(start_began is not None and isinstance(window, list) and len(window) == 2
              and window[0] <= start_began <= window[1])
json.dump(public_run_result({"results": results, "interfaces": [l["ifname"] for l in json.loads(links)],
           "start_began_unix": start_began, "operator_window": window, "start_inside_window": inside},
          plan["assembly"], plan["work"], plan["out"]),
          open(plan["out"] + "/RESULT.json", "w"), indent=1)
sys.exit(1 if failed else 0)
'''

# The native terminal script addresses panes by an increasing numeric index.
# Tmux reuses that index when an earlier role exits. Keep the native script
# byte-identical and route only its immediately following send-keys calls to
# the stable ID returned by its most recent split-window. A dead new pane
# still refuses the send, and the ordinary health check still requires every
# role. This wrapper runs only inside a selected D16 session view.
STABLE_PANE_TMUX = r'''#!/bin/bash
set -euo pipefail
if (( $# < 5 )); then
  exec /usr/bin/tmux "$@"
fi
if [[ $1 != -f || $2 != /dev/null || $3 != -S || $4 != "$TMUX_SOCKET" ]]; then
  exec /usr/bin/tmux "$@"
fi
prefix=("$1" "$2" "$3" "$4")
shift 4
op=$1; shift
case "$op" in
  split-window)
    if [[ $# == 2 && $1 == -t && $2 =~ ^[A-Za-z0-9-]+:[0-9]+$ ]]; then
      pane=$(/usr/bin/tmux "${prefix[@]}" split-window -P -F '#{pane_id}' "$@")
      [[ $pane =~ ^%[0-9]+$ ]]
      state=${DRWA_TMUX_PANE_STATE:?}
      printf '%s %s\n' "$2" "$pane" > "$state.$$"
      mv -f -- "$state.$$" "$state"
      exit 0
    fi
    exec /usr/bin/tmux "${prefix[@]}" "$op" "$@" ;;
  send-keys)
    if [[ $# -ge 3 && $1 == -t && $2 =~ ^([A-Za-z0-9-]+:[0-9]+)\.[0-9]+$ && -f ${DRWA_TMUX_PANE_STATE:-} ]]; then
      requested_window=${BASH_REMATCH[1]}
      read -r split_window pane < "$DRWA_TMUX_PANE_STATE"
      if [[ $requested_window == "$split_window" && $pane =~ ^%[0-9]+$ ]]; then
        exec /usr/bin/tmux "${prefix[@]}" send-keys -t "$pane" "${@:3}"
      fi
    fi
    exec /usr/bin/tmux "${prefix[@]}" "$op" "$@" ;;
  *) exec /usr/bin/tmux "${prefix[@]}" "$op" "$@" ;;
esac
'''


def descends(pid, ancestor):
    """True only when each parent link up to the ancestor is read from a complete stat record; anything unreadable
    or incomplete is False (no grant is issued on it)."""
    for _ in range(64):
        if pid == ancestor: return True
        try:
            pid = int(proc_stat(Path(f"/proc/{pid}/stat").read_text(), pid)[1])
        except (OSError, ValueError):
            return False
        if pid <= 1: return False
    return False


def publisher(stop, bwrap_pid, roles, facts, adm, staging, log, selftest):
    """Publish one grant per role as soon as its process exists below our bubblewrap child."""
    by_wd = {r["working_directory"]: r for r in roles}; issued = {}; uid, gid = os.geteuid(), os.getegid()
    image = os.stat(facts["python" if selftest else "node_binary"])
    def inner(proc, kind, outer):
        for inside, start, count in proc_id_map((proc / kind).read_text()):
            if start <= outer < start + count: return inside + outer - start
        raise ValueError("unmapped id")
    def mount_id(proc, path):
        hits = [int(f[0]) for f in proc_mounts((proc / "mountinfo").read_text()) if mountinfo_path(f[4]) == path]
        if len(hits) != 1: raise ValueError("expected exactly one mount at " + path)
        return hits[0]
    while not stop.is_set():
        for entry in os.listdir("/proc"):
            if not entry.isdigit(): continue
            pid = int(entry); proc = Path("/proc") / entry
            try:
                exe = os.stat(proc / "exe")
            except OSError:
                continue                                  # not ours to read, or already gone
            try:
                if (exe.st_dev, exe.st_ino) != (image.st_dev, image.st_ino): continue
                argv = [os.fsdecode(a) for a in proc_cmdline((proc / "cmdline").read_bytes())]
                if "-working-directory" not in argv or (SELFTEST in argv) != selftest: continue
                role = by_wd.get(argv[argv.index("-working-directory") + 1])
                if role is None or role["id"] in issued or not descends(pid, bwrap_pid): continue
                ticks = int(proc_stat((proc / "stat").read_text(), pid)[19])
                status = proc_status((proc / "status").read_text())
                store = os.stat(role["view_database"])
                grant = {"backing_path": role["database"], "backing_mount_id": mount_id(proc, role["database"]),
                         "chain_id": facts["chain_id"], "deployment_identity_sha256": facts["identity_sha256"],
                         "device": store.st_dev, "inode": store.st_ino, "release_mount_id": mount_id(proc, RELEASE),
                         "role": role["id"],
                         "subject": {"gid": inner(proc, "gid_map", gid), "mountns": os.readlink(proc / "ns/mnt"),
                                     "netns": os.readlink(proc / "ns/net"), "pid": int(status["NSpid"].split()[-1]),
                                     "pidns": os.readlink(proc / "ns/pid"), "start_ticks": ticks,
                                     "uid": inner(proc, "uid_map", uid), "userns": os.readlink(proc / "ns/user")},
                         "startup_record_sha256": facts["startup_record_sha256"]}
                raw = (json.dumps(grant, indent=2) + "\n").encode()
                if len(raw) > facts["max_bytes"]: raise ValueError("grant exceeds OriginalReleaseMaxBytes")
                if int(proc_stat((proc / "stat").read_text(), pid)[19]) != ticks: continue  # pid reused meanwhile
                tmp = staging / (role["id"] + ".json")
                with tmp.open("xb") as f:
                    f.write(raw); f.flush(); os.fsync(f.fileno())
                os.rename(tmp, adm / (role["id"] + ".json"))                              # atomic appearance
                issued[role["id"]] = {"host_pid": pid, "grant": grant, "bytes": len(raw), "published_unix": time.time()}
            except (OSError, ValueError, KeyError) as err:
                log.setdefault("skipped", []).append({"pid": pid, "error": repr(err)[:200]})
        time.sleep(0.02)
    log["issued"] = issued


def _unique_json(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate native receipt field")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=unique)


def _native_receipt_wire(connection):
    connection.settimeout(2)
    raw = b""
    while True:
        chunk = connection.recv(65536)
        if not chunk:
            break
        if len(raw) + len(chunk) > 1 << 19:
            raise ValueError("native receipt bytes unavailable or oversized")
        raw += chunk
    if raw.count(b"\n") != 1 or not raw.endswith(b"\n"):
        raise ValueError("native receipt frame differs")
    return raw


def _selected_log_contains(file, line):
    needle = line.encode()
    digest = hashlib.sha256()
    tail = b""
    found = False
    with file.open("rb") as stream:
        while chunk := stream.read(65536):
            digest.update(chunk)
            block = tail + chunk
            found = found or needle in block
            tail = block[-(len(needle) - 1):] if len(needle) > 1 else b""
    return found, digest.hexdigest()


class NativeReceiptCollector:
    """Kernel-credentialed local evidence channel for the tagged node only."""

    def __init__(self, adm, roles, facts):
        self.roles = {r["id"]: r for r in roles}
        self.role_count = len(roles)
        self.facts = facts
        self.receipts = []
        self.errors = []
        self.stop = threading.Event()
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.path = adm / NATIVE_RECEIPT_SOCKET
        # AF_UNIX limits the *bind syscall argument* to 108 bytes. The sealed
        # assembly path may be longer; bind through this process's directory
        # fd while the socket file still resides in the private admission dir.
        directory_fd = os.open(adm, os.O_PATH | os.O_DIRECTORY)
        try:
            self.sock.bind(f"/proc/self/fd/{directory_fd}/{NATIVE_RECEIPT_SOCKET}")
        finally:
            os.close(directory_fd)
        os.chmod(self.path, 0o600)
        self.sock.listen(24)
        self.sock.settimeout(0.1)
        self.thread = None

    def start(self, bwrap_pid):
        self.thread = threading.Thread(target=self._run, args=(bwrap_pid,))
        self.thread.start()

    def close(self):
        self.stop.set()
        self.thread.join()
        self.sock.close()

    def _run(self, bwrap_pid):
        while True:
            try:
                connection, _ = self.sock.accept()
            except socket.timeout:
                if self.stop.is_set():
                    return
                continue
            except OSError:
                self.errors.append("native receipt accept failed")
                return
            with connection:
                try:
                    self.receipts.append(self._read(connection, bwrap_pid))
                except Exception as err:
                    # Any unexpected parser or process-inspection failure also
                    # invalidates the complete aggregate at seal.
                    self.errors.append(str(err)[:160])

    def _read(self, connection, bwrap_pid):
        peer = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        pid, uid, gid = struct.unpack("3i", peer)
        if uid != os.geteuid() or gid != os.getegid() or not descends(pid, bwrap_pid):
            raise ValueError("native receipt sender is not a selected child")
        proc = Path("/proc") / str(pid)
        image, executable = os.stat(proc / "exe"), os.stat(self.facts["node_binary"])
        if (image.st_dev, image.st_ino) != (executable.st_dev, executable.st_ino):
            raise ValueError("native receipt executable differs")
        stat = (proc / "stat").read_text()
        ticks = int(stat[stat.rindex(")") + 1:].split()[19])
        status = dict(line.split(":\t", 1) for line in (proc / "status").read_text().splitlines() if ":\t" in line)
        inside_pid = int(status["NSpid"].split()[-1])
        argv = [os.fsdecode(arg) for arg in (proc / "cmdline").read_bytes().split(b"\0")[:-1]]
        if "-working-directory" not in argv:
            raise ValueError("native receipt role argv unavailable")
        wd = argv[argv.index("-working-directory") + 1]
        matches = [role for role in self.roles.values() if role["working_directory"] == wd]
        if len(matches) != 1:
            raise ValueError("native receipt role selection differs")
        role = matches[0]
        if (argv != role["argv"][3:] or os.readlink(proc / "cwd") != role["cwd"]):
            raise ValueError("native receipt selected argv or working directory differs")
        writer_fds = set()
        for fd in (proc / "fd").iterdir():
            try:
                target = os.readlink(fd)
                if target.startswith(wd + "/logs/"):
                    fields = dict(line.split(":\t", 1) for line in
                                  (proc / "fdinfo" / fd.name).read_text().splitlines() if ":\t" in line)
                    flags = int(fields["flags"], 8)
                    if (flags & os.O_ACCMODE) not in (os.O_WRONLY, os.O_RDWR):
                        continue
                    info = os.stat(fd)
                    writer_fds.add((info.st_dev, info.st_ino))
            except OSError:
                pass
        if not writer_fds:
            raise ValueError("native receipt sender has no selected file logger")
        raw = _native_receipt_wire(connection)
        receipt = _unique_json(raw)
        if (set(receipt) != {"schema", "role", "accepted_grant_sha256", "process_pid", "writer",
                             "writer_directory", "observation_line"}
                or receipt["schema"] != NATIVE_RECEIPT_SCHEMA or receipt["role"] != role["id"]
                or receipt["process_pid"] != inside_pid or receipt["writer"] != "configured-file-logger"
                or receipt["writer_directory"] != wd + "/logs"
                or not re.fullmatch(r"[0-9a-f]{64}", receipt["accepted_grant_sha256"])):
            raise ValueError("native receipt binding differs")
        line = receipt["observation_line"]
        if not isinstance(line, str) or not line.startswith(NATIVE_OBSERVATION_PREFIX):
            raise ValueError("native receipt observation unavailable")
        observation = _unique_json(line[len(NATIVE_OBSERVATION_PREFIX):])
        if (observation.get("phase") not in NATIVE_PHASES or
                observation.get("binding", {}).get("role") != role["id"] or
                observation["binding"].get("startup_record_sha256") != self.facts["startup_record_sha256"]):
            raise ValueError("native receipt observation binding differs")
        return {"role": role["id"], "host_pid": pid, "start_ticks": ticks, "inside_pid": inside_pid,
                "writer_fds": writer_fds, "grant_sha256": receipt["accepted_grant_sha256"],
                "phase": observation["phase"], "line": line, "wire_sha256": hashlib.sha256(raw).hexdigest()}

    def seal(self, issued, out, manifest_sha256, native_sha256):
        """Refuse the entire aggregate on any missing or unauthenticated role phase."""
        if (self.errors or self.role_count != 12 or set(self.roles) != set(NATIVE_ROLE_IDS) or
                set(issued) != set(self.roles) or len(self.receipts) != 12 * len(NATIVE_PHASES)):
            raise ValueError("complete authenticated native receipt roster unavailable")
        by_role = {role: [] for role in self.roles}
        for entry in self.receipts:
            role = entry["role"]
            grant = issued[role]
            raw = (json.dumps(grant["grant"], indent=2) + "\n").encode()
            if (entry["host_pid"] != grant["host_pid"] or
                    entry["start_ticks"] != grant["grant"]["subject"]["start_ticks"] or
                    entry["inside_pid"] != grant["grant"]["subject"]["pid"] or
                    entry["grant_sha256"] != hashlib.sha256(raw).hexdigest()):
                raise ValueError("native receipt grant acceptance differs")
            files = [p for p in Path(self.roles[role]["view_logs"]).iterdir() if p.is_file() and not p.is_symlink()]
            matched = False
            for file in files:
                info = file.stat()
                if (info.st_dev, info.st_ino) in entry["writer_fds"]:
                    contains, log_digest = _selected_log_contains(file, entry["line"])
                else:
                    contains = False
                if contains:
                    matched = True
                    break
            if not matched:
                raise ValueError("native receipt selected log writer or bytes differ")
            entry["selected_log_sha256"] = log_digest
            by_role[role].append(entry)
        public = []
        for role in sorted(by_role):
            entries = by_role[role]
            if tuple(e["phase"] for e in entries) != NATIVE_PHASES:
                raise ValueError("native receipt phase sequence incomplete or duplicated")
            public.append({"role": role, "accepted_grant_sha256": entries[0]["grant_sha256"],
                           "writer": "configured-file-logger",
                           "phases": [{"phase": e["phase"], "receipt_sha256": e["wire_sha256"],
                        "selected_log_sha256": e["selected_log_sha256"],
                        "observation_sha256": hashlib.sha256(e["line"].encode()).hexdigest(),
                        "observation_line": e["line"]} for e in entries]})
        aggregate = {"schema": "drwa-d16-authenticated-native-aggregate-v1", "manifest_sha256": manifest_sha256,
                     "native_package_sha256": native_sha256, "roles": public,
                     "native_grant_acceptance_established": True, "aggregate_output_origin_established": True}
        from public_manifest_paths import require_public_paths
        require_public_paths(aggregate)
        target = out / "NATIVE_D16_AGGREGATE.json"
        with target.open("x") as file:
            json.dump(aggregate, file, sort_keys=True, indent=2)
            file.write("\n")
            file.flush()
            os.fsync(file.fileno())
        return {"path": str(target), "sha256": hashlib.sha256(target.read_bytes()).hexdigest()}



def private_lifecycle_source(man, manifest_path, digest, mode):
    """Exact scoped native client only; an ordinary readiness session has none."""
    if mode not in ("session", "diagnose") or "lifecycle_runtime_sha256" not in man:
        return None
    assembly = Path(man["package_root"]).parent
    if Path(manifest_path).resolve(strict=True) != assembly / "manifest.json":
        raise ValueError("private lifecycle manifest is not the sealed assembly member")
    runtime = assembly / "lifecycle-runtime.sha256"
    def sha(path):
        if path.resolve(strict=True) != path or not path.is_file():
            raise ValueError("private lifecycle source is not an exact regular member")
        return hashlib.sha256(path.read_bytes()).hexdigest()
    if sha(runtime) != man["lifecycle_runtime_sha256"]:
        raise ValueError("private lifecycle runtime identity differs")
    members = {}
    text = runtime.read_text()
    if not text.endswith("\n"):
        raise ValueError("private lifecycle runtime entry is invalid")
    for line in text[:-1].split("\n"):
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        if not match:
            raise ValueError("private lifecycle runtime entry is invalid")
        name = match[2]
        path = assembly / name
        if name in members or path.resolve(strict=True) != path or assembly not in path.parents:
            raise ValueError("ambiguous private lifecycle runtime member")
        if sha(path) != match[1]:
            raise ValueError("private lifecycle runtime member differs")
        members[name] = match[1]
    script = "runner-source/scripts/drwa-localnet-admin-ack-only.mjs"
    if script not in members or "runner-node.txt" not in members or "lifecycle-proof.py" not in members:
        raise ValueError("fixed private lifecycle caller unavailable")
    node = Path((assembly / "runner-node.txt").read_text().strip())
    if not node.is_absolute() or node.resolve(strict=True) != node or not node.is_file():
        raise ValueError("fixed private lifecycle runtime unavailable")
    return {"manifest_sha256": digest, "runtime_sha256": man["lifecycle_runtime_sha256"],
            "command_sha256": members[script], "node": str(node), "script": str(assembly / script),
            "supervisor": str(assembly / "lifecycle-proof.py")}


def publish_private_source_manifest(admission, manifest_path, digest):
    """Publish the exact admitted manifest reference in the original read-only view."""
    path = Path(manifest_path).resolve(strict=True)
    if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
        raise ValueError("private native source manifest digest differs")
    with (admission / "manifest.json").open("x", encoding="utf-8") as out:
        json.dump({"path": str(path), "sha256": digest}, out)
        out.write("\n")
        out.flush()
        os.fsync(out.fileno())


def private_lifecycle_publisher(stop, bwrap_pid, source, facts, admission, staging, log):
    """Bind the one sealed lifecycle process, never the ordinary read child."""
    if source is None:
        return
    image = os.stat(source["node"])
    python = os.stat(facts["python"])
    uid, gid = os.geteuid(), os.getegid()
    def mapped(proc, kind, outer):
        for local, start, count in proc_id_map((proc / kind).read_text()):
            if start <= outer < start + count:
                return local + outer - start
        raise ValueError("unmapped private lifecycle caller")
    while not stop.is_set():
        for name in os.listdir("/proc"):
            if not name.isdigit():
                continue
            proc = Path("/proc") / name
            try:
                exe = os.stat(proc / "exe")
                if (exe.st_dev, exe.st_ino) != (image.st_dev, image.st_ino):
                    continue
                argv = [os.fsdecode(a) for a in proc_cmdline((proc / "cmdline").read_bytes())]
                if argv != [source["node"], source["script"]] or not descends(int(name), bwrap_pid):
                    continue
                fields = proc_stat((proc / "stat").read_text(), int(name))
                parent = Path("/proc") / fields[1]
                parent_exe = os.stat(parent / "exe")
                if (parent_exe.st_dev, parent_exe.st_ino) != (python.st_dev, python.st_ino):
                    continue
                parent_argv = [os.fsdecode(a) for a in proc_cmdline((parent / "cmdline").read_bytes())]
                if parent_argv != ["/usr/bin/python3", "-I", "-B", source["supervisor"]]:
                    continue
                if hashlib.sha256(Path(source["script"]).read_bytes()).hexdigest() != source["command_sha256"]:
                    continue
                status = proc_status((proc / "status").read_text())
                mounts = [int(f[0]) for f in proc_mounts((proc / "mountinfo").read_text())
                          if mountinfo_path(f[4]) == RELEASE]
                if len(mounts) != 1:
                    continue
                ticks = int(fields[19])
                grant = {"command_sha256": source["command_sha256"], "manifest_sha256": source["manifest_sha256"],
                         "release_mount_id": mounts[0], "role": "registration-admin-ack-only",
                         "runtime_sha256": source["runtime_sha256"],
                         "startup_record_sha256": facts["startup_record_sha256"],
                         "subject": {"gid": mapped(proc, "gid_map", gid), "mountns": os.readlink(proc / "ns/mnt"),
                                     "netns": os.readlink(proc / "ns/net"), "pid": int(status["NSpid"].split()[-1]),
                                     "pidns": os.readlink(proc / "ns/pid"), "start_ticks": ticks,
                                     "uid": mapped(proc, "uid_map", uid), "userns": os.readlink(proc / "ns/user")}}
                raw = (json.dumps(grant, indent=2) + "\n").encode()
                if len(raw) > facts["max_bytes"]:
                    continue
                if int(proc_stat((proc / "stat").read_text(), int(name))[19]) != ticks:
                    continue
                tmp = staging / "registration-admin-ack-only.json"
                with tmp.open("xb") as out:
                    out.write(raw); out.flush(); os.fsync(out.fileno())
                os.rename(tmp, admission / tmp.name)
                log["private_registration_client_issued"] = True
                return
            except (OSError, ValueError, KeyError, IndexError):
                continue
        stop.wait(0.02)


def d16_role_log_selection(man, manifest_role, native_role):
    """Select the existing configured role file-log leaf, without reading it."""
    argv = manifest_role["argv"]
    wd = Path(native_role["working_directory"])
    # The selected native flags use WorkingDir when no logs-path is given.
    # The logger appends its existing "logs" default; no override is inferred.
    log_flags = [part.split("=", 1)[0] for part in argv
                 if part.startswith("-") and part.lstrip("-").split("=", 1)[0] in ("log-save", "logs-path")]
    if (log_flags != ["-log-save"] or argv.count("-log-save") != 1
            or argv.count("-working-directory") != 1
            or argv[argv.index("-working-directory") + 1] != str(wd)
            or "logs" not in manifest_role["writer_leaves"]
            or str(wd / "logs") not in native_role["writer_leaves"]):
        return None
    return {"sink": "native-role-file-logger",
            "selected_role_log_leaf": str((wd / "logs").relative_to(man["package_root"]))}


def d16_role_log_handoff(issuance, role, log_sha256, public_log_receipt, native_payload, bound_payload):
    """Associate already public owner bytes; never open logs or authenticate their origin.

    The log receipt supplies the existing public role-to-log digest inventory.
    The caller supplies native public Observation bytes and the separately
    bound native receipt. Neither the digest membership nor equal parsed
    observations proves that the running role supplied those bytes.
    """
    if issuance.get("status") != "PUBLISHED-GRANT-ROSTER":
        raise ValueError("D16 role grant issuance unavailable")
    matches = [row for row in issuance["role_grants"] if row["role"] == role]
    if len(matches) != 1 or matches[0]["role_log_selection"] is None:
        raise ValueError("D16 role log selection unavailable")
    grant = matches[0]

    def public_object(raw):
        if type(raw) is not bytes:
            raise ValueError("expected exact public receipt bytes")
        def unique(pairs):
            obj = {}
            for key, value in pairs:
                if key in obj:
                    raise ValueError("repeated public receipt field")
                obj[key] = value
            return obj
        obj = json.loads(raw, object_pairs_hook=unique)
        if not isinstance(obj, dict):
            raise ValueError("expected public receipt object")
        return obj

    logs = public_object(public_log_receipt)
    sources = logs["sources"]
    roster = logs["role_log_sha256"]
    if (logs["manifest_sha256"] != issuance["manifest_sha256"]
            or logs["native_identity"] != issuance["native_package_sha256"]
            or sources["node"] != issuance["node"]["commit"]
            or sources["builder"] != issuance["deploy_commit"]
            or not isinstance(roster, dict)
            or type(logs["issued_role_count"]) is not int
            or logs["issued_role_count"] != len(roster)
            or not set(roster) <= {row["role"] for row in issuance["role_grants"]}
            or not isinstance(roster.get(role), list)
            or not re.fullmatch(r"[0-9a-f]{64}", log_sha256)
            or log_sha256 not in roster[role]):
        raise ValueError("D16 selected public role log digest unavailable")
    observation = public_object(native_payload)
    bound = public_object(bound_payload)
    subject = {"manifest_sha256": issuance["manifest_sha256"],
               "native_package_sha256": issuance["native_package_sha256"],
               "node_commit": issuance["node"]["commit"],
               "node_tree": issuance["node"]["tree"],
               "deploy_commit": issuance["deploy_commit"]}
    binding = {"role": role,
               "startup_record_sha256": grant["startup_record_sha256"],
               "main_config_sha256": grant["selected_main_config_sha256"],
               "release_binary_sha256": grant["selected_release_binary_sha256"]}
    def canonical(obj):
        return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)
    if (any(bound[key] != value for key, value in subject.items())
            or observation["schema"] != "drwa-d16-native-owner-qualification-v1"
            or observation["binding"] != binding
            or canonical(bound["observation"]) != canonical(observation)):
        raise ValueError("D16 public aggregate association unavailable")
    return {"schema": "drwa-d16-operator-role-log-handoff-v1",
            "scope": "PUBLIC-AGGREGATE-ASSOCIATION-ONLY",
            **subject, "role": role, "role_log_selection": grant["role_log_selection"],
            "publisher_grant_sha256": grant["publisher_grant_sha256"],
            "public_role_log_receipt_sha256": hashlib.sha256(public_log_receipt).hexdigest(),
            "declared_role_log_sha256": log_sha256,
            "native_public_observation_sha256": hashlib.sha256(native_payload).hexdigest(),
            "bound_observation_sha256": hashlib.sha256(bound_payload).hexdigest(),
            "native_grant_acceptance_established": False,
            "aggregate_output_origin_established": False,
            "qualification_claim": False}


def d16_role_grant_issuance(man, digest, mode, facts, roles, record, issued):
    """Public projection of the existing host publisher, not a role-output attestation."""
    if mode != "session" or "node_build_selection" not in man:
        return None
    result = {"schema": "drwa-d16-operator-grant-issuance-v1",
              "scope": "GRANT-ISSUANCE-ONLY",
              "manifest_sha256": digest,
              "native_grant_acceptance_established": False,
              "aggregate_output_origin_established": False,
              "qualification_claim": False}
    try:
        selected = man["node_build_selection"]
        members = man["members"]
        if (selected["build_tag"] != "drwa_d16_qualification"
                or selected["scope"] != "QUALIFICATION-ONLY-NOT-ADMITTED"
                or selected["node"] != man["node"]
                or selected["executable"] != members["node/node"]
                or facts["startup_record_sha256"] != members["node/config/drwa-startup-record.json"]["sha256"]
                or issued is None):
            raise ValueError("selection or publisher result unavailable")
        native_roles = {r["id"]: r for r in roles}
        manifest_roles = {r["id"]: r for r in man["roles"]}
        record_roles = {r["WorkingDirectory"]: r for r in record["Roles"]}
        if (len(native_roles) != len(roles) or len(manifest_roles) != len(man["roles"])
                or set(native_roles) != set(manifest_roles) or len(record_roles) != len(record["Roles"])
                or set(record_roles) != {r["working_directory"] for r in roles}):
            raise ValueError("role selection unavailable")
        published = []
        for role, entry in sorted(issued.items()):
            native = native_roles[role]
            rec_role = record_roles[native["working_directory"]]
            argv = manifest_roles[role]["argv"]
            main = rec_role["MainConfig"]
            relative = str(Path(main["Path"]).relative_to(man["package_root"]))
            if (argv[argv.index("-config") + 1] != main["Path"]
                    or members[relative] != {"sha256": main["SHA256"], "bytes": main["Bytes"]}):
                raise ValueError("selected role configuration unavailable")
            grant = entry["grant"]
            if (grant["role"] != role or grant["backing_path"] != native["database"]
                    or grant["startup_record_sha256"] != facts["startup_record_sha256"]
                    or grant["deployment_identity_sha256"] != facts["identity_sha256"]
                    or grant["chain_id"] != facts["chain_id"]):
                raise ValueError("publisher role binding unavailable")
            # The publisher retains precisely this host-created grant object and
            # its byte length after atomic publication. No private grant field
            # or process subject is exported; only the digest of its encoding.
            raw = (json.dumps(grant, indent=2) + "\n").encode()
            if len(raw) != entry["bytes"]:
                raise ValueError("publisher grant encoding unavailable")
            published.append({"role": role,
                              "startup_record_sha256": grant["startup_record_sha256"],
                              "selected_main_config_sha256": main["SHA256"],
                              "selected_release_binary_sha256": selected["executable"]["sha256"],
                              "publisher_grant_sha256": hashlib.sha256(raw).hexdigest(),
                              "role_log_selection": d16_role_log_selection(man, manifest_roles[role], native)})
        return result | {"status": "PUBLISHED-GRANT-ROSTER",
                         "native_package_sha256": man["native_package_identity"]["sha256"],
                         "selected_release_binary_sha256": selected["executable"]["sha256"],
                         "node": man["node"],
                         "deploy_commit": man["frozen_operator"]["canonical_deploy_commit"],
                         "published_grant_count": len(published),
                         "role_grants": published}
    except (AttributeError, IndexError, KeyError, TypeError, ValueError):
        # A missing public projection does not alter launch or shutdown results
        # and cannot turn a grant into an authenticated aggregate observation.
        return result | {"status": "UNAVAILABLE", "published_grant_count": None, "role_grants": None}


OP01_ATTEMPTS = "p7-op01-attempts"


def op01_attempt_journal(man, assembly):
    """OP01 only: the runner's no-rebroadcast journal lies beside (never in) the sealed
    package. Provision it on the host and mount it writable at the same path over the
    otherwise read-only assembly; refuse a launch of an assembly that already has an entry."""
    if "p7/op01-runner.py" not in man.get("members", {}):
        return []
    journal = Path(assembly) / OP01_ATTEMPTS
    if journal.is_symlink() or (journal.exists() and not journal.is_dir()):
        raise SystemExit("OP01 attempt journal is not a directory: " + str(journal))
    journal.mkdir(mode=0o700, exist_ok=True)
    if any(journal.iterdir()):
        raise SystemExit("previous OP01 original may have been submitted; this assembly is not launched again")
    return ["--bind", str(journal), str(journal)]


def namespace_argv(env, root, work, role_mounts, ro_files, adm, journal_binds, plan):
    """The one launch-view mount layout: everything read-only except the package root,
    the fresh work directory, the role stores/writer leaves and the OP01 journal."""
    argv = ["/usr/bin/bwrap", "--die-with-parent", "--new-session", "--unshare-all", "--cap-drop", "ALL", "--clearenv"]
    for k, v in env.items(): argv += ["--setenv", k, v]
    argv += ["--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp",
             "--bind", str(root), str(root), "--bind", str(work), str(work), *role_mounts, *journal_binds]
    for f in ro_files: argv += ["--ro-bind", f, f]
    argv += ["--tmpfs", "/opt", "--ro-bind", str(adm), RELEASE, "--remount-ro", "/opt",
             "--chdir", str(root), "--", "/usr/bin/python3", "-I", "-B", "-c", INNER, str(plan)]
    return argv


def main():
    manifest_path, digest, work, mode, *rest = sys.argv[1:]
    raw = Path(manifest_path).read_bytes()
    if hashlib.sha256(raw).hexdigest() != digest:
        raise SystemExit("manifest digest differs")
    public = json.loads(raw)
    expected_resolver = public.get("public_path_resolver_sha256")
    if not isinstance(expected_resolver, str) or len(expected_resolver) != 64:
        raise SystemExit("public path resolver identity missing")
    assembly = Path(manifest_path).resolve(strict=True).parent
    for resolver in (assembly / "public_manifest_paths.py", OPERATOR_ROOT / "public_manifest_paths.py"):
        if not resolver.is_file() or resolver.is_symlink() or hashlib.sha256(resolver.read_bytes()).hexdigest() != expected_resolver:
            raise SystemExit("public path resolver differs from sealed identity")
    from public_manifest_paths import runtime_manifest
    man = runtime_manifest(public, assembly)
    if "node_build_selection" in man and man.get("d16_native_receipt_contract") != {
            "schema": NATIVE_RECEIPT_SCHEMA, "socket_leaf": NATIVE_RECEIPT_SOCKET,
            "required_roles": 12, "phases": list(NATIVE_PHASES)}:
        raise SystemExit("sealed D16 native receipt contract unavailable")
    root = Path(man["package_root"]); env_m = man["operator_env"]
    anchor = env_m["NATIVE_DRWA_STARTUP_RECORD"]; overlay = env_m["NATIVE_DRWA_OVERLAY"]
    identity = man["native_package_identity"]["sha256"]
    record_sha, record_bytes, record = anchor.split(":", 2)
    ro_files = [record, overlay, str(root / "node/config/config_validator.toml"),
                str(root / "node/config/config_observer.toml"), str(root / "node/config/nodesSetup.json")]
    for f in ro_files:
        p = Path(f)
        if p.resolve(strict=True) != p or not p.is_file() or root not in p.parents:
            raise SystemExit("unexpected package operand: " + f)
    rec_raw = Path(record).read_bytes()
    if hashlib.sha256(rec_raw).hexdigest() != record_sha or len(rec_raw) != int(record_bytes):
        raise SystemExit("start-up record differs from its anchor")
    rec = tomllib.loads(rec_raw.decode())
    if mode in ("session", "diagnose"):
        if len(rest) != 2 or rest[0] != "--owner-sealed" or rest[1] != identity:
            raise SystemExit("session requires --owner-sealed <package sha256> equal to the manifest identity")
        window_record = operator_window_check(man, time.time())
        p9_record = None
        phases = session_phases(man, mode)
    elif mode == "preflight" and not rest:
        window_record = None; p9_record = None
        phases = ["preflight", "gascheck"]
    elif mode == "viewtest" and not rest:
        window_record = None; p9_record = None
        phases = ["preflight", "gascheck", "viewtest"]
    else:
        raise SystemExit(__doc__)
    client_source = private_lifecycle_source(man, manifest_path, digest, mode)
    journal_binds = op01_attempt_journal(man, Path(manifest_path).resolve(strict=True).parent)
    work = Path(work); os.umask(0o077); work.mkdir()          # must be fresh
    adm = work / "admission"; adm.mkdir(); staging = work / "grant-staging"; staging.mkdir()
    (adm / "operator.json").write_text(json.dumps({"mode": "original", "startup_anchor": anchor, "overlay": overlay}) + "\n")
    if client_source is not None:
        publish_private_source_manifest(adm, manifest_path, digest)
    out = work / "out"; out.mkdir()
    # role views: read-only working directories, fresh writable store and writer leaves (requirement B)
    nwd = root / "node_working_dirs"; view = work / "view-node_working_dirs"; view.mkdir()
    role_mounts = ["--ro-bind", str(view), str(nwd)]; roles = []
    record_roles = {r["WorkingDirectory"]: r["OriginalDatabasePath"] for r in rec["Roles"]}
    for r in man["roles"]:
        wd = r["argv"][r["argv"].index("-working-directory") + 1]; db = record_roles[wd]
        if Path(wd).parent != nwd or Path(wd).name != r["id"] or Path(db) != Path(wd) / "db" / rec["ChainID"]:
            raise SystemExit("unexpected role paths: " + r["id"])
        leaves = [str(Path(wd) / leaf) for leaf in r["writer_leaves"]]
        for target in [db, *leaves]:
            src = view / Path(target).relative_to(nwd); src.mkdir(parents=True)
            role_mounts += ["--bind", str(src), target]
        roles.append({"id": r["id"], "working_directory": wd, "database": db, "writer_leaves": leaves,
                      "argv": r["argv"], "cwd": r["cwd"],
                      "view_database": str(view / Path(db).relative_to(nwd)),
                      "view_logs": str(view / Path(wd, "logs").relative_to(nwd))})
    facts = {"chain_id": rec["ChainID"], "identity_sha256": rec["Identity"]["SHA256"], "startup_record_sha256": record_sha,
             "max_bytes": rec["OriginalReleaseMaxBytes"], "wait_ms": rec["OriginalReleaseWaitMilliseconds"],
             "node_binary": str(root / "node/node"), "python": os.path.realpath("/usr/bin/python3")}
    path = "/usr/bin:/bin:/usr/sbin"
    if mode == "session" and "node_build_selection" in man:
        bindir = work / "bin"; bindir.mkdir()
        wrapper = bindir / "tmux"
        wrapper.write_text(STABLE_PANE_TMUX)
        wrapper.chmod(0o700)
        path = str(bindir) + ":" + path
    elif mode == "diagnose":
        panes = out / "panes"; panes.mkdir(); bindir = work / "bin"; bindir.mkdir()
        wrapper = bindir / "tmux"
        wrapper.write_text("""#!/bin/bash
/usr/bin/tmux "$@"; rc=$?
case " $* " in
  *" new-session "*|*" split-window "*)
    for pane in $(/usr/bin/tmux -f /dev/null -S "$TMUX_SOCKET" list-panes -a -F '#{pane_id}' 2>/dev/null); do
      /usr/bin/tmux -f /dev/null -S "$TMUX_SOCKET" if-shell -F -t "$pane" '#{==:#{pane_pipe},0}' "pipe-pane -o -t $pane \\"cat >> '%s/pane-${pane#%%}.log'\\"" 2>/dev/null
    done ;;
esac
exit $rc
""" % panes)
        wrapper.chmod(0o700)
        path = str(bindir) + ":" + path
    op = man["operator_argv"]
    steps = []
    for name in phases:
        if name == "status":
            url = "http://" + man["termui"]["target_endpoint"] + "/node/status"
            steps.append({"name": name, "argv": ["/usr/bin/curl", "--silent", "--show-error", "--max-time", "10", url],
                          "cwd": str(root), "timeout": 15})
        elif name == "gascheck":
            (work / "gascheck.json").write_text(json.dumps(gas_expectation(man, root) | {"roles": [
                {"id": r["id"], "cwd": r["cwd"], "argv": r["argv"]} for r in man["roles"]]}, indent=1) + "\n")
            steps.append({"name": name, "argv": [facts["python"], "-I", "-B", "-c", GASCHECK, str(work / "gascheck.json")],
                          "cwd": str(root), "timeout": 20})
        elif name == "listeners":
            steps.append({"name": name, "argv": [facts["python"], "-I", "-B", "-c", LISTENERS], "cwd": str(root), "timeout": 10})
        elif name == "termui":
            if man["termui"]["argv"][1:] != ["--address", man["termui"]["target_endpoint"]] or \
                    not man["termui"]["target_endpoint"].startswith("127.0.0.1:") or "sp2-termui" not in man["sessions"]:
                raise SystemExit("unexpected termui entry in the manifest")
            steps.append({"name": name, "argv": [facts["python"], "-I", "-B", "-c", TERMUI_READ, man["tmux_socket"],
                                                 man["termui"]["target_endpoint"]],
                          "cwd": str(root), "timeout": 20})
        elif name == "sdkread":
            base = "http://" + man["proxy"]["loopback"]
            if not re.fullmatch(r"http://127\.0\.0\.1:[0-9]{1,5}", base):
                raise SystemExit("SDK read refused: proxy endpoint is not exactly 127.0.0.1: " + base)
            for f in (NODE_RUNTIME, SDK_DRIVER, SDK_CHECKOUT + "/out/networkProviders/index.js"):
                if not Path(f).is_file():
                    raise SystemExit("SDK read input missing: " + f)
            steps.append({"name": name, "argv": ["/usr/bin/timeout", "--kill-after=3s", "15s", NODE_RUNTIME, SDK_DRIVER,
                                                  SDK_CHECKOUT, base], "cwd": str(root), "timeout": 25})
        elif name == "platformread":
            base = "http://" + man["proxy"]["loopback"]
            if not re.fullmatch(r"http://127\.0\.0\.1:[0-9]{1,5}", base):
                raise SystemExit("platform read refused: proxy endpoint is not exactly 127.0.0.1: " + base)
            if facts["chain_id"] != P9_EXPECTED_CHAIN_ID:
                raise SystemExit("platform read refused: start-up record ChainID is not " + P9_EXPECTED_CHAIN_ID)
            p9_addresses = p9_genesis_addresses(root / "node/config/genesis.json")
            p9_record = {"rule": "first genesis.json entry in file order per shard; shards " + str(list(P9_SHARDS))
                                 + "; ComputeIdFromBytes with " + str(P9_NUM_SHARDS) + " shards",
                         "genesis": str(root / "node/config/genesis.json"),
                         "selected": dict(zip([str(s) for s in P9_SHARDS], p9_addresses))}
            for rel, want in PLATFORM_FILES.items():
                p = Path(PLATFORM_ROOT) / rel
                if hashlib.sha256(p.read_bytes()).hexdigest() != want:
                    raise SystemExit("platform read refused: platform file differs from its reviewed hash: " + rel)
            sdk = Path(PLATFORM_ROOT) / "packages/multiversx-execution-driver/node_modules/@multiversx/sdk-core/package.json"
            if json.loads(sdk.read_text()).get("version") != PLATFORM_SDK_VERSION or not Path(NODE_RUNTIME).is_file():
                raise SystemExit("platform read refused: sdk-core is not " + PLATFORM_SDK_VERSION + " or Node is missing")
            steps.append({"name": name, "argv": [facts["python"], "-I", "-B", "-c", P9_READ, NODE_RUNTIME,
                                                  str(Path(PLATFORM_ROOT) / PLATFORM_CLI), base, facts["chain_id"],
                                                  *p9_addresses], "cwd": PLATFORM_ROOT, "timeout": 60})
        elif name == "viewtest":
            (work / "checker.py").write_text(CHECKER)
            (work / "checker.json").write_text(json.dumps({"release": RELEASE, "roles": roles, "out": str(out)} | facts))
            steps.append({"name": name, "argv": [facts["python"], "-I", "-B", str(work / "checker.py"), str(work / "checker.json"),
                                                  SELFTEST, "-working-directory", roles[0]["working_directory"]],
                          "cwd": str(root), "timeout": 30})
        elif name == "op10":
            steps.append(op10_step(man, manifest_path, digest, out, facts["python"]))
        elif name in SP213_PHASES or name == SP213_EXIT:
            steps.append(sp213_step(name, man, manifest_path, digest, out, facts["python"]))
        else:
            steps.append({"name": name, "argv": op[name]["argv"], "cwd": op[name]["cwd"], "timeout": op[name]["timeout_seconds"]})
    role_guard = None
    if mode == "session" and "node_build_selection" in man:
        role_guard = {"executable": facts["node_binary"], "cwd": str(root / "node"),
                      "roles": [{"id": r["id"], "working_directory": r["working_directory"]} for r in roles]}
    (work / "plan.json").write_text(json.dumps({"steps": steps, "out": str(out), "work": str(work),
                                                "assembly": str(assembly),
                                                "public_path_resolver_sha256": expected_resolver, "operator_window":
                                                (window_record or {}).get("operator_window"),
                                                "native_role_guard": role_guard}, indent=1) + "\n")
    env = {"PATH": path, "LC_ALL": "C.UTF-8", "HOME": str(work), "TERM": "xterm"} | env_m
    if mode == "session" and "node_build_selection" in man:
        env["DRWA_TMUX_PANE_STATE"] = str(work / "pane-state")
    argv = namespace_argv(env, root, work, role_mounts, ro_files, adm, journal_binds, work / "plan.json")
    (work / "COMMAND.json").write_text(json.dumps({"argv": argv, "manifest": {"path": manifest_path, "sha256": digest},
                                                   "mode": mode, "read_only_file_mounts": ro_files, "admission": RELEASE,
                                                   "writable_journal_mounts": journal_binds,
                                                   "roles": roles, "facts": facts,
                                                   "operator_window_check": window_record,
                                                   "p9_addresses": p9_record}, indent=1) + "\n")
    collector = NativeReceiptCollector(adm, roles, facts) if mode in ("session", "diagnose") and "node_build_selection" in man else None
    child = subprocess.Popen(argv, stdin=subprocess.DEVNULL)
    if collector is not None:
        collector.start(child.pid)
    stop = threading.Event(); log = {}
    thread = threading.Thread(target=publisher, args=(stop, child.pid, roles, facts, adm, staging, log, mode == "viewtest"))
    thread.start()
    client_thread = threading.Thread(target=private_lifecycle_publisher, args=(stop, child.pid, client_source, facts, adm, staging, log))
    client_thread.start()
    rc = child.wait(); stop.set(); thread.join(); client_thread.join()
    if collector is not None:
        collector.close()
    # The full grant contains host paths and process subjects. Keep it in the
    # private operator work area; publish only role IDs and grant digests.
    (work / "OPERATOR_PUBLISHER_PRIVATE.json").write_text(json.dumps(log, indent=1) + "\n")
    from public_manifest_paths import public_publisher_record, require_public_paths
    public_publisher = public_publisher_record(log)
    (out / "PUBLISHER.json").write_text(json.dumps(public_publisher, indent=1) + "\n")
    try:
        inner_result = json.loads((out / "RESULT.json").read_text())
    except (OSError, ValueError):
        inner_result = {}
    inside = inner_result.get("start_inside_window") is True
    summary = {"bwrap_exit": rc, "result": "out/RESULT.json", "grants_issued": sorted(log.get("issued", {})),
               "start_began_unix": inner_result.get("start_began_unix"), "start_inside_window": inside,
               "window_report": "inside the operator window" if inside else "OUTSIDE the operator window"}
    issuance = d16_role_grant_issuance(man, digest, mode, facts, roles, rec, log.get("issued"))
    if issuance is not None:
        summary["d16_role_grant_issuance"] = issuance
    if collector is not None:
        try:
            sealed = collector.seal(log.get("issued", {}), out, digest, identity)
            summary["d16_authenticated_native_aggregate"] = sealed
            summary["native_grant_acceptance_established"] = True
            summary["aggregate_output_origin_established"] = True
        except (OSError, ValueError, KeyError, TypeError) as err:
            summary["d16_authenticated_native_aggregate"] = None
            summary["native_grant_acceptance_established"] = False
            summary["aggregate_output_origin_established"] = False
            summary["native_receipt_refusal"] = str(err)[:160]
            rc = 1
    require_public_paths(summary)
    print(json.dumps(summary))
    return rc


if __name__ == "__main__":
    sys.exit(main())
