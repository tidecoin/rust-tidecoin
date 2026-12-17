#!/usr/bin/env python3
"""Capture opcode and PQ metadata from the pinned, original-node oracle."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
SOURCES = [
    "src/script/script.h",
    "src/script/script.cpp",
    "src/script/sign.cpp",
    "src/pq/pq_scheme.h",
    "src/pq/pq_txsize.h",
    "src/pq/pqhd_keygen.cpp",
    "src/pq/falcon-512/api.h",
    "src/pq/falcon-1024/api.h",
    "src/pq/ml-dsa-44/api.h",
    "src/pq/ml-dsa-65/api.h",
    "src/pq/ml-dsa-87/api.h",
]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--node-repo", type=Path, required=True)
    parser.add_argument("--oracle", type=Path, default=ROOT / "target/node-oracle/tidecoin-validation-oracle")
    parser.add_argument("--output", type=Path, default=ROOT / "primitives/tests/data/node_metadata.json")
    args = parser.parse_args()
    node = args.node_repo.resolve()
    revision = (ROOT / "node-parity/NODE_REVISION").read_text().strip()
    actual = subprocess.check_output(["git", "-C", str(node), "rev-parse", "HEAD"], text=True).strip()
    if actual != revision:
        raise SystemExit(f"node revision {actual} differs from pinned {revision}")
    dirty = subprocess.check_output(
        ["git", "-C", str(node), "status", "--porcelain", "--untracked-files=no"], text=True
    )
    if dirty:
        raise SystemExit("node checkout has tracked modifications")
    with tempfile.TemporaryDirectory(prefix="tidecoin-metadata-") as directory:
        process = subprocess.run(
            [str(args.oracle.resolve()), directory],
            input=json.dumps({"requests": [{"op": "primitive_metadata"}]}),
            text=True, capture_output=True, check=True,
        )
    response = json.loads(process.stdout)
    validation_hash = hashlib.sha256((node / "src/validation.cpp").read_bytes()).hexdigest()
    if response["revision"] != revision or response["validation_sha256"] != validation_hash:
        raise SystemExit("oracle was not built from the pinned node")
    results = response["results"]
    if len(results) != 1 or len(results[0].get("opcodes", [])) != 256 or len(results[0].get("schemes", [])) != 5:
        raise SystemExit("oracle did not return the complete metadata table")
    fixture = {
        "node_revision": revision,
        "source_sha256": {name: hashlib.sha256((node / name).read_bytes()).hexdigest() for name in SOURCES},
        "metadata": results[0],
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(fixture, indent=2) + "\n")
    print(f"Wrote {args.output}: 256 opcodes, 5 schemes, 140 activation points")


if __name__ == "__main__":
    main()
