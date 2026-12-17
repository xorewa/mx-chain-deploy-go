"""Install only the reviewed synthetic U epoch selection into a fresh package."""
import hashlib
from pathlib import Path
import re
import sys


def install(cfg: Path, selected: Path, expected_sha: str, mode: str) -> None:
    if mode not in ("enabled", "disabled") or re.fullmatch(r"[0-9a-f]{64}", expected_sha) is None:
        raise ValueError("SP2-18 U feature selection differs")
    if selected.is_symlink() or not selected.is_file():
        raise ValueError("SP2-18 U feature input absent")
    raw = selected.read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected_sha:
        raise ValueError("SP2-18 U feature input hash differs")
    target = cfg / "drwa.toml"
    if target.is_symlink() or not target.is_file():
        raise ValueError("SP2-18 U native config absent")
    original = target.read_bytes()
    before = b"DRWAEnforcementEnableEpoch = 2\n"
    after = b"DRWAEnforcementEnableEpoch = " + (b"2" if mode == "enabled" else b"1000000") + b"\n"
    if original.count(before) != 1 or original.replace(before, after) != raw:
        raise ValueError("SP2-18 U feature input changes another native field")
    target.write_bytes(raw)


def manifest_selection(cfg: Path, feature: str, account: str, expected_sha: str) -> dict:
    if feature not in ("enabled", "disabled") or account != "unmarked" or \
            re.fullmatch(r"[0-9a-f]{64}", expected_sha) is None:
        raise ValueError("SP2-18 U manifest mode differs")
    target = cfg / "drwa.toml"
    if target.is_symlink() or not target.is_file():
        raise ValueError("SP2-18 U native overlay missing")
    raw = target.read_bytes()
    value = b"DRWAEnforcementEnableEpoch = " + (b"2" if feature == "enabled" else b"1000000") + b"\n"
    if raw.count(value) != 1 or hashlib.sha256(raw).hexdigest() != expected_sha:
        raise ValueError("SP2-18 U native overlay differs")
    return {"sp218_feature_mode": feature, "sp218_account_mode": account}


if __name__ == "__main__":
    if len(sys.argv) != 5:
        raise SystemExit("usage: sp218_feature_overlay.py CONFIG INPUT SHA256 MODE")
    install(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], sys.argv[4])
