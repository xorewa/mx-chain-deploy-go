#!/usr/bin/env python3
"""Read-only commit-pinned OP01 rehearsal timing prerequisites. No build or signing."""
import json
import re
import subprocess
import sys


def git(repo, *args):
    return subprocess.run(["git", "-C", repo, *args], check=True, capture_output=True,
                          text=True).stdout.strip()


def inspect(node_repo, node_commit, deploy_repo, deploy_commit):
    assert re.fullmatch(r"[0-9a-f]{40}", node_commit)
    assert re.fullmatch(r"[0-9a-f]{40}", deploy_commit)
    assert git(node_repo, "rev-parse", node_commit + "^{commit}") == node_commit
    assert git(deploy_repo, "rev-parse", deploy_commit + "^{commit}") == deploy_commit
    launcher = git(node_repo, "show", node_commit + ":scripts/testnet/include/terminal.sh")
    composer = git(deploy_repo, "show", deploy_commit + ":operator/localnet/package/p7-op01-compose.py")
    overrides = git(deploy_repo, "show", deploy_commit + ":operator/localnet/package/templates/local-overrides.sh")
    override_writer = git(deploy_repo, "show", deploy_commit + ":operator/localnet/package/write-overrides.py")
    op01_template = git(deploy_repo, "show", deploy_commit + ":operator/localnet/package/templates/op01-local-overrides.sh") if "op01-local-overrides.sh" in override_writer else ""
    cap = re.search(r'\[\[ "\$seconds" -ge 1 && "\$seconds" -le ([0-9]+)', launcher)
    selected_cap = (3600 if all(part in launcher for part in (
        'local limit=3600', 'case ${LOCALNET_RUNTIME_PROFILE:-legacy} in',
        'legacy|op01) ;;', '"$seconds" -le "$limit"')) else
        int(cap[1]) if cap else None)
    runtime = re.search(r'export LOCALNET_MAX_SECONDS=([0-9]+)', overrides)
    polls = re.search(r'"gas_limit": numbers\["gas_limit"\], "poll_attempts": ([0-9]+)', composer)
    values = {"node_commit": node_commit, "node_tree": git(node_repo, "rev-parse", node_commit + "^{tree}"),
              "deploy_commit": deploy_commit, "deploy_tree": git(deploy_repo, "rev-parse", deploy_commit + "^{tree}"),
              "node_launcher_cap_seconds": selected_cap,
              "package_lifetime_seconds": (3600 if "--op01-timing" in override_writer and
                                           "LOCALNET_MAX_SECONDS=3600" in op01_template else
                                           int(runtime[1]) if runtime else None),
              "op01_receipt_poll_attempts": int(polls[1]) if polls else None,
              "receipt_window_seconds": (int(polls[1]) * 5 + int(polls[1]) - 1) if polls else None,
              "node_signature": git(node_repo, "show", "-s", "--format=%G?", node_commit),
              "deploy_signature": git(deploy_repo, "show", "-s", "--format=%G?", deploy_commit)}
    values["timing_source_ready"] = (values["node_launcher_cap_seconds"] == 3600 and
                                     values["package_lifetime_seconds"] == 3600 and
                                     values["op01_receipt_poll_attempts"] == 60 and
                                     values["node_signature"] == values["deploy_signature"] == "G")
    return values


if __name__ == "__main__":
    if len(sys.argv) != 5:
        raise SystemExit("usage: op01-timing-preseal-check.py NODE_REPO NODE_COMMIT DEPLOY_REPO DEPLOY_COMMIT")
    print(json.dumps(inspect(*sys.argv[1:]), sort_keys=True, indent=2))
