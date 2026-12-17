#!/usr/bin/env python3
"""Capture original script inspection and integer construction for helper tests."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

from generate_script_instructions import ROOT, scripts as instruction_scripts

SOURCES = ["src/script/script.cpp", "src/script/script.h", "src/script/miniscript.h",
           "src/consensus/tx_verify.cpp", "src/policy/policy.cpp"]


def requests():
    scripts = set(instruction_scripts())
    for previous in [0x51, 0x52, 0x60]:
        for middle in range(256):
            for check in [0xac, 0xad, 0xae, 0xaf]:
                scripts.add(bytes([previous, middle, check]).hex())
    for previous in range(256):
        for check in [0xae, 0xaf]:
            scripts.add(bytes([previous, check]).hex())
    scripts.update(["006352acae6851", "006352aeae6851", "52acae4c01", "52ac01aeae"])
    values = set(range(-20, 21))
    for value in [127, 128, 255, 256, 32767, 32768, 65535, 65536, 2**31-1,
                  2**31, 2**32-1, 2**32, 2**39-1, 2**39, 2**63-1]:
        values.update([value, -value])
    values.add(-(2**63))
    return ([{"op": "script_inspection", "script": script} for script in sorted(scripts)] +
            [{"op": "script_integer", "value": value} for value in sorted(values)])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--node-repo", type=Path, required=True)
    parser.add_argument("--oracle", type=Path, default=ROOT / "target/node-oracle/tidecoin-validation-oracle")
    parser.add_argument("--output", type=Path, default=ROOT / "primitives/tests/data/script_build.json")
    args = parser.parse_args()
    node = args.node_repo.resolve()
    revision = (ROOT / "node-parity/NODE_REVISION").read_text().strip()
    actual = subprocess.check_output(["git", "-C", str(node), "rev-parse", "HEAD"], text=True).strip()
    if actual != revision:
        raise SystemExit(f"node revision {actual} differs from pinned {revision}")
    if subprocess.check_output(["git", "-C", str(node), "status", "--porcelain", "--untracked-files=no"], text=True):
        raise SystemExit("node checkout has tracked modifications")
    inputs = requests()
    with tempfile.TemporaryDirectory(prefix="tidecoin-script-build-") as directory:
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
