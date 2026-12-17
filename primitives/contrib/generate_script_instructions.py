#!/usr/bin/env python3
"""Capture original GetScriptOp, CheckMinimalPush, CScriptNum and push serialization."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
SOURCES = ["src/script/script.cpp", "src/script/script.h", "src/script/interpreter.cpp"]


def scripts():
    cases = {b""}
    for opcode in range(256):
        cases.add(bytes([opcode]))
    for value in range(256):
        cases.add(bytes([1, value]))
    for size in [0, 1, 2, 4, 5, 6, 74, 75, 76, 77, 254, 255, 256, 257, 65535, 65536]:
        body = bytes([0x42]) * size
        headers = []
        if size <= 75:
            headers.append(bytes([size]))
        for opcode, width in [(0x4c, 1), (0x4d, 2), (0x4e, 4)]:
            if size < 1 << (8 * width):
                headers.append(bytes([opcode]) + size.to_bytes(width, "little"))
        for header in headers:
            # Prefix and suffix expose iterator offsets and successful continuation.
            cases.add(b"\x51\x02\xaa\xbb" + header + body + b"\x00\x61")
            cases.add(header + body[:-1])
            for cut in range(1, len(header)):
                cases.add(header[:cut])
    for text in ["80", "0080", "0100", "ff00", "ff80", "ffffff7f", "ffffffff",
                 "0000008000", "ffffffff7f", "ffffffff80", "0000000000", "010000000000"]:
        body = bytes.fromhex(text)
        cases.add(bytes([len(body)]) + body)
    cases.update([bytes.fromhex(s) for s in ["4effffffff", "4e00000080", "4c0101", "4c0181",
                                            "4d010001", "4e0100000081", "5102aa", "514c02aa"]])
    return sorted(case.hex() for case in cases)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--node-repo", type=Path, required=True)
    parser.add_argument("--oracle", type=Path, default=ROOT / "target/node-oracle/tidecoin-validation-oracle")
    parser.add_argument("--output", type=Path, default=ROOT / "primitives/tests/data/script_instructions.json")
    args = parser.parse_args()
    node = args.node_repo.resolve()
    revision = (ROOT / "node-parity/NODE_REVISION").read_text().strip()
    actual = subprocess.check_output(["git", "-C", str(node), "rev-parse", "HEAD"], text=True).strip()
    if actual != revision:
        raise SystemExit(f"node revision {actual} differs from pinned {revision}")
    if subprocess.check_output(["git", "-C", str(node), "status", "--porcelain", "--untracked-files=no"], text=True):
        raise SystemExit("node checkout has tracked modifications")
    inputs = scripts()
    with tempfile.TemporaryDirectory(prefix="tidecoin-instructions-") as directory:
        process = subprocess.run(
            [str(args.oracle.resolve()), directory],
            input=json.dumps({"requests": [{"op": "script_instructions", "script": script} for script in inputs]}),
            text=True, capture_output=True, check=True,
        )
    response = json.loads(process.stdout)
    if (response["revision"] != revision or response["validation_sha256"] !=
            hashlib.sha256((node / "src/validation.cpp").read_bytes()).hexdigest()):
        raise SystemExit("oracle was not built from the pinned node")
    if len(response["results"]) != len(inputs) or any("steps" not in result for result in response["results"]):
        raise SystemExit("oracle did not return every instruction case")
    fixture = {
        "node_revision": revision,
        "source_sha256": {name: hashlib.sha256((node / name).read_bytes()).hexdigest() for name in SOURCES},
        "cases": [{"script": script, "node": result} for script, result in zip(inputs, response["results"])],
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(fixture, indent=2) + "\n")
    print(f"Wrote {args.output}: {len(inputs)} instruction cases")


if __name__ == "__main__":
    main()
