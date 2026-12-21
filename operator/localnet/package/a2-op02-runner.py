#!/usr/bin/env python3
"""One offline, read-only OP02 stopped-copy attempt; no node, signer or network route."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys


HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("a2_op02_collector", HERE / "a2-op02-collector.py")
collector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collector)


def prepare(binary, binary_sha, op01_index, trie, cold_input, finality):
    _, actual_binary = collector.pinned(binary, binary_sha)
    index, index_sha = collector.read(op01_index)
    attachment, trie_sha = collector.read(trie)
    cold, cold_sha = collector.read(cold_input)
    selected, finality_sha = collector.read(finality)
    collector.need(index.get("schema") == "a2-op01-original-index-v1" and
                   attachment.get("schema") == "a2-op01-trie-attachment-v1" and
                   cold.get("schema") == "drwa-op02-cold-v1" and
                   cold.get("chain_id") == index.get("chain_id") and
                   cold.get("b_reg_hash") == index["b_reg"]["hash"] and
                   cold.get("shard_genesis_hash") == index["genesis_readback"]["genesis_shard_hash"] and
                   cold.get("files", {}).get("op01_original_index", {}).get("sha256") == index_sha and
                   cold.get("files", {}).get("op01_trie_proof", {}).get("sha256") == trie_sha and
                   selected.get("canonical") is True and
                   selected.get("hash") == cold.get("s_hash") == cold.get("finalized_s_hash") and
                   selected.get("shard") == index["b_reg"]["shard"] and
                   type(selected.get("nonce")) is int and
                   selected["nonce"] > index["b_reg"]["nonce"],
                   "cold source, OP01 attachment or finalized S differs")
    return {"schema": "a2-op02-cold-attempt-v1", "status": "ATTEMPT-RESERVED",
            "binary_sha256": actual_binary, "op01_index_sha256": index_sha,
            "op01_trie_proof_sha256": trie_sha, "input_sha256": cold_sha,
            "input_bytes": len(Path(cold_input).read_bytes()), "s_finality_sha256": finality_sha}


def run(binary, binary_sha, op01_index, trie, cold_input, finality, output):
    record = prepare(binary, binary_sha, op01_index, trie, cold_input, finality)
    output = Path(output)
    collector.need(not output.exists(), "attempt output already exists")
    output.mkdir(mode=0o700)
    (output / "ATTEMPT.json").write_text(json.dumps(record, sort_keys=True, indent=2) + "\n")
    command = [str(Path(binary).resolve()), "--input", str(Path(cold_input).resolve()),
               "--sha256", record["input_sha256"], "--bytes", str(record["input_bytes"])]
    with (output / "READBACK.json").open("xb") as stdout, (output / "STDERR.txt").open("xb") as stderr:
        try:
            result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                                    check=False, timeout=600)
        except subprocess.TimeoutExpired:
            (output / "RESULT.json").write_text(json.dumps({"status": "TIMEOUT; STOP; NO RETRY"}) + "\n")
            raise ValueError("OP02 cold read timed out; preserve attempt") from None
    if result.returncode != 0:
        (output / "RESULT.json").write_text(json.dumps({"status": "REFUSED; STOP; NO RETRY",
                                                          "exit_code": result.returncode}) + "\n")
        raise ValueError("OP02 cold read refused; preserve attempt")
    index, _ = collector.read(op01_index)
    linked = collector.collect_op02(index, trie, cold_input, output / "READBACK.json", finality)
    (output / "LINK.json").write_text(json.dumps(linked, sort_keys=True, indent=2) + "\n")
    (output / "RESULT.json").write_text(json.dumps({"status": "READ_ONLY_COLD_REOPEN_MATCH",
                                                     "link_sha256": hashlib.sha256(
                                                         (output / "LINK.json").read_bytes()).hexdigest()},
                                                    sort_keys=True, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("binary", "binary_sha256", "op01_index", "op01_trie_proof", "cold_input",
                 "s_finality", "output_dir"):
        parser.add_argument(name)
    args = parser.parse_args()
    run(args.binary, args.binary_sha256, args.op01_index, args.op01_trie_proof,
        args.cold_input, args.s_finality, args.output_dir)


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
