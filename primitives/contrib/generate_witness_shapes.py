#!/usr/bin/env python3
"""Capture witness recognition and Solver results from the pinned original node."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
SOURCES = ["src/script/script.cpp", "src/script/script.h", "src/script/solver.cpp",
           "src/script/solver.h", "src/script/interpreter.cpp", "src/policy/policy.cpp"]


def scripts():
    cases = {b"", b"\x00", b"\x51", b"\x00\x02", b"\x51\x02\x4e"}
    for version in [0, *range(0x51, 0x61)]:
        for size in range(77):
            body = bytes((i * 37 + 3) % 256 for i in range(size))
            cases.add(bytes([version, size]) + body)
        for size in [2, 20, 32, 40, 41, 63, 64, 65]:
            body = bytes([0x42]) * size
            direct = bytes([version, size]) + body
            cases.update([direct[:-1], direct + b"\x00"])
            for opcode, width in [(0x4c, 1), (0x4d, 2), (0x4e, 4)]:
                cases.add(bytes([version, opcode]) + size.to_bytes(width, "little") + body)
    # Every possible first opcode, including all invalid version encodings.
    for opcode in range(256):
        for size in [2, 64]:
            cases.add(bytes([opcode, size]) + bytes([0x42]) * size)
    # P2A is a Rust shape label; the node's Solver calls it nonstandard.
    for version in [0, 0x51, 0x52, 0x60]:
        for body in [b"\x4e\x73", b"\x4f\x73", b"\x4e\x72"]:
            cases.add(bytes([version, 2]) + body)
    return sorted(item.hex() for item in cases)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--node-repo", type=Path, required=True)
    parser.add_argument("--oracle", type=Path, default=ROOT / "target/node-oracle/tidecoin-validation-oracle")
    parser.add_argument("--output", type=Path, default=ROOT / "primitives/tests/data/witness_shapes.json")
    args = parser.parse_args()
    node = args.node_repo.resolve()
    revision = (ROOT / "node-parity/NODE_REVISION").read_text().strip()
    actual = subprocess.check_output(["git", "-C", str(node), "rev-parse", "HEAD"], text=True).strip()
    if actual != revision:
        raise SystemExit(f"node revision {actual} differs from pinned {revision}")
    if subprocess.check_output(["git", "-C", str(node), "status", "--porcelain", "--untracked-files=no"], text=True):
        raise SystemExit("node checkout has tracked modifications")
    inputs = scripts()
    with tempfile.TemporaryDirectory(prefix="tidecoin-witness-shapes-") as directory:
        process = subprocess.run(
            [str(args.oracle.resolve()), directory],
            input=json.dumps({"requests": [{"op": "witness_shape", "script": script} for script in inputs]}),
            text=True, capture_output=True, check=True,
        )
    response = json.loads(process.stdout)
    if (response["revision"] != revision or response["validation_sha256"] !=
            hashlib.sha256((node / "src/validation.cpp").read_bytes()).hexdigest()):
        raise SystemExit("oracle was not built from the pinned node")
    if len(response["results"]) != len(inputs) or any("recognized" not in result for result in response["results"]):
        raise SystemExit("oracle did not return every witness shape")
    fixture = {
        "node_revision": revision,
        "source_sha256": {name: hashlib.sha256((node / name).read_bytes()).hexdigest() for name in SOURCES},
        "cases": [{"script": script, "node": result} for script, result in zip(inputs, response["results"])],
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(fixture, indent=2) + "\n")
    print(f"Wrote {args.output}: {len(inputs)} witness shapes")


if __name__ == "__main__":
    main()
