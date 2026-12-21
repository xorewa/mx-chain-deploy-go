"""SP2-13 composed-fault dry preflight: every precondition of the composed step, evaluated before the window against
the assembled package, with the assembly's sealed composed_fault.py / restart_procedure.py / role_restart.py, its
sealed ordinary runner and its frozen launcher, the same code the live step runs. No node is started, signalled or
read; the runner's read-only pair selection runs without any network (bubblewrap --unshare-net); nothing is written
into the assembly.

A precondition that can only be evaluated against running nodes is reported LIVE and counted as failed: the dry
preflight passes only when every precondition is evaluated and passes.

Usage: python3 -I -B composed_dry_preflight.py ASSEMBLY OUTPUT_FILE   (exit 0 only when every precondition passes)
"""
import json
import importlib.util
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from op05_dry_preflight import PASS, FAIL, LIVE, Preconditions, inventory, load, render, sha256, tree, unchanged  # noqa: E402,F401

CHAIN_ENTRY = re.compile(r'^\s*\{ EnableEpoch = ([0-9]+),[^}]*\}', re.M)
FIELD = re.compile(r'(\w+) = ([^,}]+?)\s*[,}]')
COUNT = re.compile(r'^export (SHARD_VALIDATORCOUNT|META_VALIDATORCOUNT)=([0-9]+)$', re.M)
# Read-only root, new namespaces of every kind (no network device but a down loopback).
BWRAP = ['/usr/bin/bwrap', '--die-with-parent', '--unshare-all', '--ro-bind', '/', '/', '--dev', '/dev', '--proc',
         '/proc']


def consensus_groups(configs, overrides):
    """Every validator of a shard is in every consensus group of that shard, from the sealed files: in each main
    config, every ChainParametersByEpoch entry has ShardConsensusGroupSize == ShardMinNumNodes,
    MetachainConsensusGroupSize == MetachainMinNumNodes, Hysteresis 0 and Adaptivity false, and the sealed
    local-overrides.sh starts exactly that many validators per shard and in the metachain (include/validators.sh).
    Then one stopped validator of the destination shard leaves it without a consensus quorum, and the transfer
    stays in flight while it is down."""
    counts = dict((k, int(v)) for k, v in COUNT.findall(Path(overrides).read_text()))
    if sorted(counts) != ['META_VALIDATORCOUNT', 'SHARD_VALIDATORCOUNT']:
        raise ValueError('validator counts unreadable from local-overrides.sh')
    entries, ok = {}, True
    for config in configs:
        text = Path(config).read_text()
        start = text.index('\n    ChainParametersByEpoch = [\n')
        block = text[start:text.index('\n    ]\n', start)]
        rows = []
        for match in CHAIN_ENTRY.finditer(block):
            fields = dict(FIELD.findall(match.group(0)))
            rows.append({k: fields.get(k) for k in ('EnableEpoch', 'ShardConsensusGroupSize', 'ShardMinNumNodes',
                                                    'MetachainConsensusGroupSize', 'MetachainMinNumNodes',
                                                    'Hysteresis', 'Adaptivity')})
        if not rows or len(rows) != block.count('EnableEpoch'):
            raise ValueError('ChainParametersByEpoch unreadable: ' + str(config))
        for row in rows:
            ok = ok and row['ShardConsensusGroupSize'] == row['ShardMinNumNodes'] == str(counts['SHARD_VALIDATORCOUNT']) \
                and row['MetachainConsensusGroupSize'] == row['MetachainMinNumNodes'] == \
                str(counts['META_VALIDATORCOUNT']) and row['Hysteresis'] in ('0', '0.0') and row['Adaptivity'] == 'false'
        entries[Path(config).name] = rows
    if not entries:
        raise ValueError('no main config given')
    return ok, {'validator_counts': counts, 'chain_parameters': entries}


def runner_plan(assembly, man, seconds):
    """The sealed ordinary runner's session plan (ordinary-composed.mjs session), as the live step starts it
    (composed_fault.OrdinaryRunner.select), inside a namespace with no network and with its input closed at once, so
    that it plans and ends without any transaction; the rows, the exit and the measured time."""
    node = (assembly / 'ordinary-runner-node.txt').read_text().strip()
    entry = assembly / 'ordinary-runner-source/packages/multiversx-execution-driver/ordinary-composed.mjs'
    env = {'PATH': '/usr/bin:/bin', 'RWA_CHAIN_PROVIDER_URL': 'http://127.0.0.1:7950',
           'RWA_CHAIN_EXPECTED_ID': 'local-testnet', 'RWA_DRWA_LOCALNET_PACKAGE': str(assembly / 'package'),
           'RWA_DRWA_LOCALNET_MANIFEST': str(assembly / 'manifest.json')}
    began = time.monotonic()
    done = subprocess.run(BWRAP + ['--chdir', str(assembly), node, str(entry), 'session'], env=env,
                          stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=seconds)
    elapsed = time.monotonic() - began
    # A row is a JSON object on a line ending in its newline, as the live step reads it (composed_fault.parse_row):
    # a last line without its newline is runner output, never a row.
    rows, lines = [], done.stdout.split('\n')
    for index, line in enumerate(lines):
        if index == len(lines) - 1:
            if line:
                rows.append({'kind': 'runner-output', 'message': line, 'incomplete': True})
            continue
        try:
            rows.append(json.loads(line))
        except ValueError:
            rows.append({'kind': 'runner-output', 'message': line})
    return done.returncode, [r for r in rows if isinstance(r, dict)], elapsed


def plan_holds(code, rows, elapsed, seconds, genesis, reserved, shards):
    """One plan and a close with nothing funded or submitted, exit 0, within the bound; a genesis funder; sender and
    receiver fresh (no reserved address), in two execution shards with a sealed observer each."""
    plans = [r for r in rows if r.get('kind') == 'composed-plan']
    closed = [r for r in rows if r.get('kind') == 'composed-closed']
    sent = [r for r in rows if r.get('kind') in ('composed-funding-submitted', 'composed-funded', 'ordinary-submitted')]
    if code != 0 or len(plans) != 1 or len(closed) != 1 or sent or elapsed > seconds:
        return False
    p, c = plans[0], closed[0]
    src, dst = p.get('sourceShard'), p.get('destinationShard')
    return c.get('funded') is False and c.get('submitted') is False and p.get('funder') in genesis and \
        p.get('sender') not in reserved and p.get('receiver') not in reserved and p.get('sender') != p.get('receiver') \
        and src != dst and src in shards and dst in shards and 4294967295 not in (src, dst) and \
        bool(shards[src]['observers']) and bool(shards[dst]['observers'])


def evaluate(assembly, code=None):
    """The composed-fault preconditions in the order the step meets them (composed_fault.main, run_composed,
    session, _composed). code: the directory of composed_fault.py, restart_procedure.py and role_restart.py, by
    default the assembly's sealed copies (tests pass the source tree to evaluate a real package with the current
    code)."""
    assembly = Path(assembly).resolve(strict=True)
    code = assembly if code is None else Path(code).resolve(strict=True)
    manifest_path = assembly / 'manifest.json'
    manifest_sha = sha256(manifest_path)
    resolver = assembly / 'public_manifest_paths.py'
    if not resolver.is_file(): resolver = Path(__file__).resolve().parent.parent / 'public_manifest_paths.py'
    spec = importlib.util.spec_from_file_location('composed_selected_public_paths', resolver)
    paths = importlib.util.module_from_spec(spec); spec.loader.exec_module(paths)
    man = paths.selected_runtime_manifest(manifest_path)
    package = Path(man['package_root'])
    before, members = tree(assembly), {n: (m['sha256'], m['bytes']) for n, m in man['members'].items()}
    out = Preconditions()
    out.run('P01', 'launcher lists composed and runs it as the sealed composed_fault.py (launch_startup_view '
            'session_phases, sp213_step)', lambda: launcher_step(assembly, man, manifest_path, manifest_sha))
    out.run('P02', 'ordinary runtime inventory equals the manifest and every listed file its digest '
            '(restart_procedure.main)', lambda: inventory(assembly, man))
    # composed_fault.py imports restart_procedure and role_restart by name: bind those names to the copies here.
    saved = {name: sys.modules.get(name) for name in ('role_restart', 'restart_procedure')}
    try:
        rr = sys.modules['role_restart'] = load('role_restart', code / 'role_restart.py')
        sys.modules['restart_procedure'] = load('restart_procedure', code / 'restart_procedure.py')
        cf = load('composed_fault', code / 'composed_fault.py')
    finally:
        for name, module in saved.items():
            if module is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = module
    rp = cf.rp
    with tempfile.TemporaryDirectory(prefix='composed-dry-') as tmp:
        derived = Path(os.path.realpath(tmp)) / 'sp2-13-persisted-startup'
        derived.mkdir(mode=0o700)
        held = {}

        def derivation():
            held['persisted'] = rr.PersistedStartup(man['operator_env']['NATIVE_DRWA_STARTUP_RECORD'], derived, man)
            evidence = held['persisted'].evidence()
            return True, {'sealed_members': sorted(v['member'] for v in evidence['sealed_members'].values()),
                          'restart_configs': sorted(Path(v).name for v in evidence['restart_configs'].values())}
        out.run('P03', 'persisted start-up derivation: record and main configs are the sealed members, only the '
                'programme input tables removed (role_restart.PersistedStartup)', derivation)
        bounds = {}
        out.run('P04', 'sealed SP2-13 bounds (role_restart.restart_bounds)',
                lambda: (True, bounds.update(rr.restart_bounds(man)) or dict(bounds)))
        out.run('P05', 'native runtime limit from the sealed local-overrides.sh (role_restart.native_runtime_seconds)',
                lambda: (True, rr.native_runtime_seconds(man)))
        extra = {}

        def composed_bounds():
            extra.update(cf.composed_bounds(man))
            if not bounds:
                return False, 'needs P04'
            role = sum(bounds[k] for k in ('stop_seconds', 'ready_seconds', 'reload_seconds', 'agreement_seconds'))
            worst = extra['submit_seconds'] + extra['window_seconds'] + 2 * role + extra['canonical_seconds'] + \
                bounds['agreement_seconds']
            return True, dict(extra, bound_after_submission_seconds=worst,
                              bound_before_funding_seconds=extra['fund_seconds'] + worst,
                              replacement_stop_reserve_seconds=bounds['stop_seconds'] + 2,
                              cap_without_elapsed_seconds=rr.native_runtime_seconds(man) - bounds['spare_seconds'])
        out.run('P14', 'sealed composed-fault bounds and the worst case from the funding on '
                '(composed_fault.composed_bounds, ComposedContext.bound_before_funding)', composed_bounds)
        out.run('P12', 'sealed stop floor: stop_seconds >= maxTimeToClose + the largest RoundDuration of '
                'ChainParametersByEpoch (node/nodeRunner.go:81, :725, :1221); the same role_restart.stop_floor the live '
                'session requires (require_stop_floor)',
                lambda: rr.stop_floor(man, assembly / 'pinned/node-source/node/nodeRunner.go'))
        out.live('P06', 'start time of every sealed node process, and from it the cap and the budget fit of the worst '
                 'case after the submission (role_restart.first_node_start, restart_procedure.Budget, '
                 'composed_fault._composed "budget")',
                 'reads the running node processes; none runs before the start. Live: composed_fault.session refuses '
                 'the session before any role; _composed fails "budget" before the submission')
        out.live('P07', 'validator shards (restart_procedure.topology: each validator\'s erd_shard_id from its '
                 'status)', 'read from each running validator. Live: composed_fault.session (topology) refuses the '
                 'session; _composed fails "topology" before the submission')
        shards = {}

        def observer_shards():
            observers = dict(man, roles=[r for r in man['roles'] if r['id'].startswith('observer')])
            shards.update(rp.topology(observers, rp.Chain(lambda port, path: None)))
            return True, {str(k): [o['id'] for o in v['observers']] for k, v in sorted(shards.items(), key=str)}
        out.run('P08', 'observer shards from the sealed argv, the metachain included (restart_procedure.topology)',
                observer_shards)

        def probes():
            if not shards:
                return False, 'needs P08'
            launcher = load('frozen_launcher', assembly / 'operator/launch_startup_view.py')
            found = rp.genesis_probes(package, launcher.p9_shard_of)
            failed = rp.probe_precondition(shards, found)
            return failed is None, failed['observed'] if failed else {str(k): v for k, v in found.items()}
        out.run('P09', 'one genesis probe account per execution shard, none for the metachain, from the real sealed '
                'genesis (restart_procedure.genesis_probes, probe_precondition, the frozen launcher p9_shard_of): the '
                'same predicate as the OP-05 dry preflight P09', probes)

        def pair():
            if not extra:
                return False, 'needs P14'
            genesis, reserved = cf.reserved_addresses(package)
            runs, ok = [], True
            for _ in range(2):          # two plans: fresh run-time accounts differ between sessions
                code_, rows, elapsed = runner_plan(assembly, man, extra['submit_seconds'])
                plans = [r for r in rows if r.get('kind') == 'composed-plan']
                runs.append({'exit': code_, 'plan': plans[0] if len(plans) == 1 else plans,
                             'closed': [r for r in rows if r.get('kind') == 'composed-closed'],
                             'plan_seconds_measured': round(elapsed, 3),
                             'runner_failure': [r for r in rows if r.get('kind') == 'ordinary-step'][:1]})
                ok = ok and plan_holds(code_, rows, elapsed, extra['submit_seconds'], genesis, set(reserved), shards)
            ok = ok and runs[0]['plan']['sender'] != runs[1]['plan']['sender'] and \
                runs[0]['plan']['receiver'] != runs[1]['plan']['receiver']
            return ok, {'pairs': runs, 'genesis_accounts': len(genesis), 'reserved_addresses': len(reserved)}
        out.run('P15', 'the sealed ordinary runner plans a genesis funder and a fresh cross-shard pair (no genesis, '
                'staking, delegation or reward role) between two execution shards with a sealed observer each, '
                'within the submit bound, and ends on closed input with nothing funded or submitted; two sessions '
                'plan different accounts (ordinary-composed.mjs session, composed_fault.reserved_addresses)', pair)

        def groups():
            configs = sorted({rr.flag_value(role['argv'], '-config') for role in man['roles']})
            return consensus_groups(configs, man['operator_env']['LOCAL_OVERRIDES'])
        out.run('P16', 'every validator of a shard is in its consensus group (ChainParametersByEpoch of every sealed '
                'main config, local-overrides.sh validator counts): one stopped destination validator holds the '
                'transfer in flight', groups)

        def statics():
            if 'persisted' not in held or not bounds:
                return False, 'needs P03 and P04'
            restarter = rr.RoleRestarter(man, held['persisted'], rr.LinuxProcesses(), None, Path(tmp),
                                         stop_seconds=bounds['stop_seconds'], ready_seconds=bounds['ready_seconds'])
            return True, {role['id']: sorted(restarter.static(role['id'])) for role in man['roles']}
        if all(os.path.isdir(rr.flag_value(r['argv'], '-working-directory')) for r in man['roles']):
            out.run('P10', 'both destination roles: working directory, sealed ./node, main config and the two '
                    'persisted operands (role_restart.RoleRestarter.static)', statics)
        else:
            out.live('P10', 'both destination roles: working directory, sealed ./node, main config and the two '
                     'persisted operands (role_restart.RoleRestarter.static)',
                     'the role working directories are created by the native start. Live: _composed '
                     '(ctx.check_roles) fails "roles" before the submission')
    out.run('P11', 'the assembly is unchanged by the dry preflight: no file added, removed or modified, every '
            'manifest member at its digest', lambda: unchanged(assembly, package, before, members, manifest_sha))
    return manifest_sha, out.rows


def launcher_step(assembly, man, manifest_path, manifest_sha):
    launcher = load('frozen_launcher_step', assembly / 'operator/launch_startup_view.py')
    phases = launcher.session_phases(man, 'session')
    steps = [launcher.sp213_step(name, man, manifest_path, manifest_sha, assembly / 'unused', sys.executable)
             for name in ('composed', launcher.SP213_EXIT)]
    ok = phases[-3:] == ['composed', 'shutdown', launcher.SP213_EXIT] and 'op05' not in phases and \
        steps[0]['argv'][3:5] == [str(assembly / 'composed_fault.py'), 'composed'] and \
        steps[1]['argv'][3:5] == [str(assembly / 'restart_procedure.py'), 'exit']
    return ok, {'phases': phases, 'timeouts': [s['timeout'] for s in steps]}


def main(argv):
    if len(argv) != 2:
        raise SystemExit(__doc__)
    manifest_sha, rows = evaluate(argv[0])
    text, ok = render(argv[0], manifest_sha, rows)
    with open(argv[1], 'x') as stream:
        stream.write(text)
    print(text, end='')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
