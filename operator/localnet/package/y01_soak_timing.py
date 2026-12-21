#!/usr/bin/env python3
"""Offline lower bound for Y01's post-OP01 pruning schedule.

Inputs are the Y05 corrected 01D capture end and the selected Node config.
No wall clock, network, transaction, or key is used.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import tomllib


def epoch_duration(config, epoch):
    rows = config["GeneralSettings"]["ChainParametersByEpoch"]
    eligible = [r for r in rows if r["EnableEpoch"] <= epoch]
    if not eligible:
        raise ValueError("epoch parameters missing")
    row = eligible[-1]
    return row["RoundDuration"] * row["RoundsPerEpoch"]


def lower_bound(config, op01_capture_end_ms, launch_before_genesis_ms=60000,
                node_process_cap_ms=3600000, quiet_intervals=2):
    if type(op01_capture_end_ms) is not int or op01_capture_end_ms <= 0:
        raise ValueError("Y05 01D capture end missing")
    if type(quiet_intervals) is not int or quiet_intervals not in (1, 2):
        raise ValueError("one or two evidenced quiet intervals required")
    pruning = config["StoragePruning"]
    if not (pruning["Enabled"] is True and
            pruning["ValidatorCleanOldEpochsData"] is True and
            pruning["NumEpochsToKeep"] == 4 and
            pruning["NumActivePersisters"] == 4):
        raise ValueError("pruning profile changed")
    # Five whole post-01D epochs guarantee an interval strictly longer than
    # the four retained epochs, even when 01D ends just before a boundary.
    quiet_epochs = pruning["NumEpochsToKeep"] + 1
    durations = [epoch_duration(config, e) for e in range(11)]
    epoch11 = sum(durations)
    post01d = sum(durations[6:6 + quiet_epochs])
    if len(durations[6:6 + quiet_epochs]) != quiet_epochs:
        raise ValueError("epoch-11 duration absent")
    # The two intervals are serialized: first after all OP01 capture, second
    # after H2. H1/H2/M1 execution time is deliberately omitted here.
    first = op01_capture_end_ms + post01d
    second = first + post01d if quiet_intervals == 2 else None
    latest = second if second is not None else first
    return {"schema": "y01-soak-time-lower-bound-v1",
            "op01_capture_end_ms": op01_capture_end_ms,
            "epoch11_start_ms_nominal": epoch11,
            "quiet_epochs_each": quiet_epochs,
            "quiet_intervals": quiet_intervals,
            "quiet_ms_each_nominal": post01d,
            "first_quiet_end_ms_earliest": first,
            "second_quiet_end_ms_earliest": second,
            "earliest_required_process_lifetime_ms": launch_before_genesis_ms + max(latest, epoch11),
            "integrated_node_process_cap_ms": node_process_cap_ms,
            "integrated_cap_insufficient": launch_before_genesis_ms + max(latest, epoch11) > node_process_cap_ms,
            "limit": "lower bound only; excludes post-quiet transactions, capture and recovery time"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--op01-capture-end-ms", type=int, required=True)
    parser.add_argument("--quiet-intervals", type=int, choices=(1, 2), default=2)
    args = parser.parse_args()
    print(json.dumps(lower_bound(tomllib.loads(args.config.read_text()),
                                 args.op01_capture_end_ms, quiet_intervals=args.quiet_intervals), sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
