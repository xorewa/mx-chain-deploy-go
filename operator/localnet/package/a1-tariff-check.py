#!/usr/bin/env python3
"""Refuse A1 config/profile reserve drift before a native genesis is derived."""
import json
from pathlib import Path
import sys
import tomllib

RESERVES = {"ProgrammeEnrolmentGas": 255404800, "IssuerAdmissionGas": 185000000,
            "IntentGas": 351000000, "AuthorityInstallationGas": 194936000,
            "AdmissionWithdrawalGas": 161289600}
PROFILE = {"enrol": "255404800", "admit": "185000000", "intent": "351000000",
           "install": "194936000"}


def check(config_raw, profile_raw):
    config = tomllib.loads(config_raw.decode())["DRWASyntheticLifecycle"]
    profile = json.loads(profile_raw)
    for name, expected in RESERVES.items():
        if type(config.get(name)) is not int or config[name] != expected:
            raise ValueError("A1 admitted config reserve differs: " + name)
    selected = profile["lifecycle"]["gasReserveByStep"]
    for name, expected in PROFILE.items():
        if selected.get(name) != expected:
            raise ValueError("A1 selected profile reserve differs: " + name)
    if config.get("IntentCancellationGas") != 98992000 or config.get("ActivationGas") != 83710350 or config.get("PhaseAcknowledgementGas") != 87900800:
        raise ValueError("unadmitted sibling synthetic config drift")
    return True


def main(argv):
    if len(argv) != 3:
        raise ValueError("usage: a1-tariff-check.py DRWA_TOML PROFILE_JSON")
    config, profile = (Path(p) for p in argv[1:])
    if not config.is_file() or config.is_symlink() or not profile.is_file() or profile.is_symlink():
        raise ValueError("A1 selected tariff input absent")
    check(config.read_bytes(), profile.read_bytes())


if __name__ == "__main__":
    main(sys.argv)
