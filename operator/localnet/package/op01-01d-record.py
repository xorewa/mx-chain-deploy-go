#!/usr/bin/env python3
"""Decode the rooted OP01 01D native record; fail closed on mismatch."""
import importlib.util
import json
from pathlib import Path
import sys

source = Path(__file__).with_name("op01-record-common.py")
spec = importlib.util.spec_from_file_location("op01_record_common", source)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
json.dump(module.decode_01d(json.load(sys.stdin)), sys.stdout, sort_keys=True)
sys.stdout.write("\n")
