"""SP2-18-only composition over the qualified SP2-13 restart implementation."""
import contextlib
import hashlib
import signal
import subprocess
from pathlib import Path
import time
from types import SimpleNamespace

import restart_procedure as rp
from restart_procedure import (PASS, BudgetExceeded, Budget, Chain, Context, check, procedure_error,
                               replacement_shutdown, topology, loopback_get)
from role_restart import (RoleRestarter, RestartRefused, role_entry, flag_value, loopback_port,
                          LinuxProcesses, op05_roles, first_node_start, require_stop_floor, restart_bounds)



def wait_native_health(snapshot, clock=time.monotonic, sleep=time.sleep):
    """Same four-shard 20-round/20-nonce criterion as the candidate monitor."""
    first = snapshot()
    if set(first) != {"0", "1", "2", "4294967295"}:
        raise ValueError("native health shard roster differs")
    deadline = clock() + 180
    while True:
        now = snapshot()
        if set(now) != set(first):
            raise ValueError("native health shard roster differs")
        if all(now[k]["round"] - first[k]["round"] >= 20 and
               now[k]["nonce"] - first[k]["nonce"] >= 20 for k in first):
            return
        if clock() >= deadline:
            raise ValueError("20 rounds of observed block production not achieved")
        sleep(6)


def stop_native_wrappers(entries, start, runtime_seconds=600):
    """Stop our exact children, not their timeout wrappers. The selected native
    cap and 5s escalation at the wrapper's own timeout remain in force.
    Missing/ambiguous child identity or any nonzero/late exit is a failure.
    """
    linux = LinuxProcesses()
    clean = True
    watched = []
    deadline = start + runtime_seconds
    for process, argv, cwd in entries:
        if process.poll() is not None:
            continue
        try:
            children = Path(f"/proc/{process.pid}/task/{process.pid}/children").read_text().split()
            if len(children) != 1:
                raise RestartRefused("native shutdown child identity unavailable")
            child = linux.facts(int(children[0]))
            native = argv[3:] if argv[:2] == ["nice", "-n"] else argv
            if child is None or child["ppid"] != process.pid or child["cwd"] != str(cwd) or \
               child["argv"] != native or child["exe"] != linux.identity(Path(cwd) / native[0]):
                raise RestartRefused("native shutdown child identity differs")
            linux.interrupt(child)
            watched.append(child)
        except (OSError, ValueError, RestartRefused):
            # Fail-closed emergency stop of the wrapper we own. Never signal
            # an unidentified child or credit this fallback as graceful.
            clean = False
            if process.poll() is None:
                process.send_signal(signal.SIGINT)
    for process, _, _ in entries:
        try:
            process.wait(timeout=max(0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            clean = False
            process.kill()
            process.wait()
        clean = clean and process.returncode == 0 and time.monotonic() <= deadline
    for child in watched:
        if not linux.exited(child):
            clean = False
    return clean

def label_native_checks(checks):
    for item in checks:
        if (item['id'].endswith('.persisted_store_validated') and
                str(item['observed'].get('persisted_anchor', '')).startswith('native-reference:')):
            role = item['id'].split('.')[0]
            item['condition'] = ('new process of %s (native sealed configuration, same working directory and binary) '
                                 'serves its status in the same shard' % role)


class NativeReferenceRestarter(RoleRestarter):
    """Only the separately admitted v2.1.9 reference has no DRWA record.
    Keep the original native command, config, DB and executable, and retain
    the same process, reload and reconciliation checks as the candidate."""
    def static(self, role_id):
        if self.manifest.get("schema") != "sp218-upstream-reference-v1" or \
                self.manifest.get("node") != {"commit":"5123176d1fa9237e52df2680d4e8bbcdc3ceb11a",
                                             "tree":"d25f0246d6904754fee4b9270c7baec495366a2d"}:
            raise RestartRefused("native reference identity differs")
        kind,index,role=role_entry(self.manifest,role_id)
        root=Path(self.manifest["package_root"])
        argv,cwd=list(role["argv"]),role["cwd"]
        wd=flag_value(argv,"-working-directory")
        config=flag_value(argv,"-config")
        binary=str(root/"node/node")
        want=self.manifest["members"]["node/node"]["sha256"]
        rel="node/config/config_"+kind+".toml"
        if cwd!=str(root/"node") or "./node" not in argv or any(x.startswith("--drwa") for x in argv) or \
                wd!=str(root/"node_working_dirs"/role_id) or not self.processes.canonical(wd) or \
                config!=str(root/rel) or self.processes.digest(config)!=self.manifest["members"][rel]["sha256"] or \
                self.processes.digest(binary)!=want:
            raise RestartRefused("native reference role members differ")
        return {"kind":kind,"index":index,"argv":argv,"new_argv":argv,"restart_config":config,
                "cwd":cwd,"binary":binary,"binary_sha256":want,"working_directory":wd,
                "database":str(Path(wd)/"db/local-testnet"),
                "rest_port":loopback_port(flag_value(argv,"-rest-api-interface")),"replaced_operands":[]}

    def restart_role(self, role_id, observe=None):
        evidence = super().restart_role(role_id, observe)
        evidence["replaced_operands"] = []
        return evidence


def op05(ctx, probes, after_reconcile=None):
    """One observer and one validator per shard, one role at a time, each followed by a read-only reconciliation,
    all inside the cap when a budget is given; then the graceful stop of every replacement, on success and on
    failure."""
    checks, roles = [], []
    try:
        with (ctx.budget.alarm() if ctx.budget is not None else contextlib.nullcontext()):
            rp._op05(ctx, probes, checks, roles)
            label_native_checks(checks)
            if after_reconcile is not None and checks and all(x["status"] == PASS for x in checks):
                after_reconcile(checks, roles)
    except BudgetExceeded as error:
        checks.append(check('budget', False, 'OP-05 ends within the cap', {'reason': str(error),
                                                                            **ctx.budget.evidence()}))
    except Exception as error:      # recorded with the roles reached so far, never an escape
        checks.append(procedure_error('OP-05', error, {'roles_recorded': [r.get('role') for r in roles
                                                                          if isinstance(r, dict)]}))
    finally:
        label_native_checks(checks)
        replacement_shutdown(ctx, checks)
    return checks, roles


def native_session(mode, manifest, persisted, processes, read, evidence, emit, clock=time.time, sleep=time.sleep,
                   context=None, node_runner=None, **extra):
    """The procedure context from the sealed manifest: restart, reload and agreement bounds from sp2_13_bounds and,
    for OP-05, the stop floor from the pinned node_runner (the same stop_floor predicate as dry preflight P12) and
    the cap from the start time of the earliest running sealed node process. Every wait for a process exit is
    bounded by that cap. Refusals raise RestartRefused before any role is touched."""
    if manifest.get("schema") != "sp218-upstream-reference-v1" or mode != "op05":
        raise RestartRefused("native SP2-18 restart selection differs")
    bounds = restart_bounds(manifest)
    restarter = NativeReferenceRestarter(manifest, persisted, processes, read, evidence, emit, clock=clock, sleep=sleep,
                              stop_seconds=bounds['stop_seconds'], ready_seconds=bounds['ready_seconds'])
    budget, selected = None, None
    if mode == 'op05':
        selected = op05_roles(manifest)
        require_stop_floor(manifest, node_runner)
        first, starts = first_node_start(manifest, processes)
        budget = Budget(first, restarter.runtime_seconds, bounds['spare_seconds'], clock, starts,
                        reserve=bounds['stop_seconds'] + 2)
        restarter.exit_deadline = lambda: budget.deadline
        restarter.replacements_deadline = lambda: budget.cap_deadline
    chain = Chain(read)
    ctx = (context or Context)(chain, topology(manifest, chain), restarter.restart_role, restarter.restart_log, clock=clock,
                  sleep=sleep, emit=lambda line: emit(json.loads(line)),
                  reload_seconds=bounds['reload_seconds'], agreement_seconds=bounds['agreement_seconds'],
                  budget=budget, role_bound_seconds=sum(bounds[k] for k in ('stop_seconds', 'ready_seconds',
                                                                            'reload_seconds', 'agreement_seconds')),
                  restart_timing=lambda: dict(restarter.timing), stop_replacements=restarter.stop_replacements,
                  check_roles=lambda role_ids: [restarter.static(role_id) for role_id in role_ids],
                  selected_roles=selected, original_log=restarter.original_log, **extra)
    return ctx, bounds


def procedure_context(mode, assembly, manifest, evidence, row, record, context=None, **extra):
    """The persisted start-up derivation and the session context; RestartRefused before any role is touched."""
    if manifest.get('schema') != 'sp218-upstream-reference-v1':
        return rp.procedure_context(mode, assembly, manifest, evidence, row, record, context=context, **extra)
    # Native reference has no DRWA startup record; bind its sealed manifest.
    anchor = 'native-reference:' + hashlib.sha256((Path(assembly)/'manifest.json').read_bytes()).hexdigest()
    persisted = SimpleNamespace(anchor=anchor, evidence=lambda: {"persisted_anchor":anchor,"mode":"native-reference"})
    row({'kind': 'composed-persisted-startup', **persisted.evidence()})
    record['persisted_startup'] = persisted.evidence()
    ctx, bounds = native_session(mode, manifest, persisted, LinuxProcesses(), loopback_get, evidence, row,
                          context=context, node_runner=Path(assembly) / 'pinned/node-source/node/nodeRunner.go',
                          **extra)
    record['bounds'] = bounds
    if ctx.budget is not None:
        row({'kind': 'composed-budget', **ctx.budget.evidence()})
    return ctx
