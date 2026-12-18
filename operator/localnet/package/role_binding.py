"""The DRWA sections seal-package.py binds into both role configurations, defined once.

seal-package.py appends these sections to config_validator.toml and config_observer.toml. The OP01 exact node tuple
binds the SHA-256 of both files; prepare.sh captures that tuple and composes the four-step plan before the seal, so the
tuple must bind the bytes the seal will write, not the unsealed bytes (R9 ordering defect: load_selected refused
"OP01 tuple config bytes differ from sealed package"). Both use the definitions here, and the seal refuses a tuple whose
digests differ from the configuration it seals."""
import hashlib
import json
from pathlib import Path

ROLES = ("validator", "observer")
MARKER = "\n[[GeneralSettings.DRWAInitialProgrammeInputs]]\n"
SEALED = "DRWADeploymentIdentity"
# The configuration members the OP01 exact node tuple binds (p7-op01-exact-tuple.py, p7-op01-runner.py load_selected).
TUPLE_CONFIGS = ("nodesSetup.json", "genesis.json", "profile.json", "release.json", "drwa-synthetic-inputs.json",
                 "initial-programme.bin", "deployment-identity.bin", "drwa.toml", "config_validator.toml",
                 "config_observer.toml")


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def toml_fields(values):
    return "".join(f"{key} = {json.dumps(value, ensure_ascii=True)}\n" for key, value in values.items())


def selection(cfg):
    """The initial programme, deployment identity and its DB settings the seal binds."""
    cfg = Path(cfg)
    program = {"Path": str(cfg / "initial-programme.bin"), "SHA256": digest(cfg / "initial-programme.bin")}
    identity = {"Path": str(cfg / "deployment-identity.bin"), "SHA256": digest(cfg / "deployment-identity.bin"),
                "MaxBytes": 2097152, "MaxChainIDBytes": 13, "MaxHeaderBytes": 1048576}
    db = {"MaxBatchSize": 1, "BatchDelaySeconds": 1, "MaxOpenFiles": 1}
    return program, identity, db


def binding(cfg):
    """The exact text the seal appends to each role configuration."""
    program, identity, db = selection(cfg)
    return (MARKER + toml_fields(program) + "\n[GeneralSettings.DRWADeploymentIdentity]\n" + toml_fields(identity) +
            "\n[GeneralSettings.DRWADeploymentIdentity.DB]\n" + toml_fields(db))


def sealed_role_config(cfg, role):
    """The bytes of one role configuration as the seal leaves it.

    An unsealed configuration gets the binding appended; an already bound one must be exactly its unbound prefix plus
    this binding (anything else is refused)."""
    raw = (Path(cfg) / f"config_{role}.toml").read_bytes()
    appended = binding(cfg).encode()
    if SEALED.encode() not in raw:
        return raw + appended
    marker = MARKER.encode()
    if raw.count(marker) != 1 or not raw.endswith(appended) or raw[:-len(appended)].count(SEALED.encode()):
        raise ValueError("role configuration binding differs from the seal: " + role)
    return raw


def tuple_config_digests(cfg):
    """SHA-256 of every tuple-bound configuration member as the seal leaves the package."""
    cfg = Path(cfg)
    sealed = {f"config_{role}.toml": hashlib.sha256(sealed_role_config(cfg, role)).hexdigest() for role in ROLES}
    return {name: sealed.get(name) or digest(cfg / name) for name in TUPLE_CONFIGS}
