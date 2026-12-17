#!/usr/bin/env python3
"""Install an exact, privately retained native-generation input set.

Native filegen and seednode keygen deliberately use fresh randomness. A paired
replay instead selects their generated outputs by a hash-pinned private archive.
Only these generated inputs are replaced; all public loaders still validate the
result before a package is sealed. No key material or private path is logged.
"""
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import sys
import tarfile

GENERATION = (
    "filegen/output/genesis.json",
    "filegen/output/nodesSetup.json",
    "filegen/output/validatorKey.pem",
    "filegen/output/walletKey.pem",
    "seednode/config/p2pKey.pem",
    "node/config/p2p.toml",
)
MATERIAL = ("node/config/initial-programme.bin", "synthetic-authority-private.json")
MEMBERS = GENERATION + MATERIAL


def install(assembly: Path, archive: Path, expected: str, phase="generation"):
    if (len(expected) != 64 or any(c not in "0123456789abcdef" for c in expected)
            or not archive.is_file() or archive.is_symlink()):
        raise ValueError("selected generation fixture unavailable")
    data = archive.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected or len(data) > 200_000:
        raise ValueError("selected generation fixture hash or size differs")
    root = assembly / "package"
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as bundle:
        found = bundle.getmembers()
        if (tuple(x.name for x in found) != MEMBERS or
                any(not x.isfile() or x.size > 100_000 for x in found)):
            raise ValueError("selected generation fixture roster differs")
        if phase not in ("generation", "material"):
            raise ValueError("selected generation fixture phase differs")
        issuer_file = root / "node/config/drwa-sp218-issuer.json"
        if phase == "material" and (issuer_file.exists() or issuer_file.is_symlink()):
            if issuer_file.is_symlink() or not issuer_file.is_file():
                raise ValueError("selected issuer file differs")
            choice = json.loads(issuer_file.read_bytes())
            material = bundle.extractfile(bundle.getmember("synthetic-authority-private.json"))
            if material is None or choice.get("schema") != "sp218-synthetic-issuer-v1" or \
                    json.loads(material.read()).get("Issuer") != choice.get("issuer"):
                raise ValueError("selected issuer differs from pinned private fixture")
        selected = GENERATION if phase == "generation" else MATERIAL
        for member in found:
            if member.name not in selected:
                continue
            target = root / member.name
            if target.is_symlink() or not target.is_file():
                raise ValueError("generated native input target differs")
            source = bundle.extractfile(member)
            if source is None:
                raise ValueError("selected generation fixture member unavailable")
            target.write_bytes(source.read())
            os.chmod(target, 0o600)
    if phase == "generation":
        generated = root / "filegen/output"
        for name in ("genesis.json", "nodesSetup.json", "validatorKey.pem", "walletKey.pem"):
            shutil.copyfile(generated / name, root / "node/config" / name)
        shutil.copyfile(generated / "walletKey.pem", root / "proxy/config/walletKey.pem")
        # The selected node P2P peer must match the selected seednode private key.
        peer = (root / "node/config/p2p.toml").read_text()
        if "InitialPeerList = [\"/ip4/127.0.0.1/tcp/9999/p2p/" not in peer:
            raise ValueError("selected seed peer differs")
    (assembly / "sp218-generation-fixture.sha256").write_text(expected + "\n")


if __name__ == "__main__":
    try:
        if len(sys.argv) != 5:
            raise ValueError("selected generation fixture operands missing")
        install(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], sys.argv[4])
    except Exception as error:
        print("SP2-18 generation fixture refused: " + str(error), file=sys.stderr)
        sys.exit(1)
