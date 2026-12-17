#!/usr/bin/env python3
"""Capture original CScriptNum decoding and interpreter CastToBool results."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

from generate_script_instructions import ROOT

SOURCES = ["src/script/script.h", "src/script/interpreter.cpp"]


def requests():
    values = {b""}
    for value in range(256):
        values.add(bytes([value]))
        for last in [0, 0x7f, 0x80, 0xff]:
            values.add(bytes([value, last]))
    for length in range(2, 10):
        for fill in [0, 1, 0x7f, 0x80, 0xff]:
            for last in [0, 1, 0x7f, 0x80, 0x81, 0xff]:
                values.add(bytes([fill]) * (length - 1) + bytes([last]))
        for offset in range(length):
            for value in [1, 0x7f, 0x80, 0xff]:
                data = bytearray(length)
                data[offset] = value
                values.add(bytes(data))
                data[-1] |= 0x80
                values.add(bytes(data))
    # Boolean conversion has no numeric-size bound. These are byte-value
    # comparisons, not claims that oversized stack elements execute in scripts.
    for length in [520, 521, 10000]:
        for offset in [0, length // 2, length - 1]:
            for value in [0, 1, 0x80]:
                data = bytearray(length)
                data[offset] = value
                values.add(bytes(data))
                data[-1] |= 0x80
                values.add(bytes(data))
    return [{"op": "script_number", "data": data.hex()} for data in sorted(values)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--node-repo", type=Path, required=True)
    parser.add_argument("--oracle", type=Path, default=ROOT / "target/node-oracle/tidecoin-validation-oracle")
    parser.add_argument("--output", type=Path, default=ROOT / "primitives/tests/data/script_numbers.json")
    args = parser.parse_args()
    node = args.node_repo.resolve()
    revision = (ROOT / "node-parity/NODE_REVISION").read_text().strip()
    actual = subprocess.check_output(["git", "-C", str(node), "rev-parse", "HEAD"], text=True).strip()
    if actual != revision:
        raise SystemExit(f"node revision {actual} differs from pinned {revision}")
    if subprocess.check_output(["git", "-C", str(node), "status", "--porcelain", "--untracked-files=no"], text=True):
        raise SystemExit("node checkout has tracked modifications")
    inputs = requests()
    with tempfile.TemporaryDirectory(prefix="tidecoin-script-numbers-") as directory:
        process = subprocess.run([str(args.oracle.resolve()), directory],
            input=json.dumps({"requests": inputs}), text=True, capture_output=True, check=True)
    response = json.loads(process.stdout)
    if (response["revision"] != revision or response["validation_sha256"] !=
            hashlib.sha256((node / "src/validation.cpp").read_bytes()).hexdigest()):
        raise SystemExit("oracle was not built from the pinned node")
    if len(response["results"]) != len(inputs) or any("error" in result for result in response["results"]):
        raise SystemExit("oracle did not return every script case")
    fixture = {
        "node_revision": revision,
        "source_sha256": {name: hashlib.sha256((node / name).read_bytes()).hexdigest() for name in SOURCES},
        "cases": [{"request": request, "node": result} for request, result in zip(inputs, response["results"])],
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(fixture, indent=2) + "\n")
    print(f"Wrote {args.output}: {len(inputs)} cases")


if __name__ == "__main__":
    main()
