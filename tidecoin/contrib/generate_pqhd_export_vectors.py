#!/usr/bin/env python3
"""Capture public test-seed export/derivation vectors from the pinned node.

Starts an isolated regtest wallet with networking disabled. Only the three
public test seeds below are imported; no existing wallet is opened. The node
binaries must have been built from the clean pinned checkout.
"""

import argparse
import hashlib
import json
from pathlib import Path
import socket
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
SEEDS = [bytes(range(32)).hex(), "00" * 31 + "01", "11" * 32]
SOURCES = [
    "src/wallet/rpc/wallet.cpp",
    "src/wallet/rpc/addresses.cpp",
    "src/script/descriptor.cpp",
    "src/pq/pqhd_kdf.cpp",
    "src/pq/pqhd_keygen.cpp",
    "test/functional/wallet_pqhd_seed_lifecycle.py",
]


def capture(repo, output):
    revision = subprocess.check_output(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], text=True
    ).strip()
    assert revision == (ROOT / "node-parity/NODE_REVISION").read_text().strip()
    assert not subprocess.check_output(
        ["git", "-C", str(repo), "status", "--porcelain", "--untracked-files=no"], text=True
    ).strip(), "node checkout must be clean"
    binaries = repo / "build/bin"
    with tempfile.TemporaryDirectory(prefix="rust-tidecoin-pqhd-export-") as temporary:
        datadir = Path(temporary)
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        common = ["-regtest", f"-datadir={datadir}", f"-rpcport={port}"]

        def rpc(method, *args, wallet=False):
            command = [str(binaries / "tidecoin-cli"), *common, "-rpcwait", "-rpcwaittimeout=30"]
            if wallet:
                command.append("-rpcwallet=export-vectors")
            command += [method, *(a if isinstance(a, str) else json.dumps(a) for a in args)]
            result = subprocess.run(command, check=True, capture_output=True, text=True, timeout=120)
            # CLI strings are unquoted. A numeric-only hex seed must remain text.
            return result.stdout.rstrip("\n") if method in {"exportpqhdseed", "stop"} else json.loads(result.stdout)

        with (datadir / "process.log").open("w") as log:
            process = subprocess.Popen(
                [str(binaries / "tidecoind"), *common, "-server", "-listen=0", "-connect=0",
                 "-dnsseed=0", "-discover=0", "-keypool=1", "-nosettings", "-printtoconsole"],
                stdout=log, stderr=subprocess.STDOUT,
            )
            try:
                version = rpc("getnetworkinfo")["subversion"]
                assert version == "/Tidecoin:1.0.1/", version
                rpc("createwallet", "export-vectors", False, True)
                cases = []
                for seed_index, seed_hex in enumerate(SEEDS):
                    seed_id = rpc("importpqhdseed", seed_hex, wallet=True)["seed_id"]
                    exported = rpc("exportpqhdseed", seed_id, wallet=True)
                    assert exported == seed_hex
                    for scheme in range(7, 12):
                        for branch in (0, 1):
                            # Explicit paths exercise both coin types and several purposes.
                            purpose = [10007, 10084, 10087][seed_index]
                            coin_type = 6868 if seed_index == 0 else 1
                            path = [purpose, coin_type, scheme, 2, branch, 7]
                            expression = f"pqhd({seed_id})/" + "/".join(f"{v}h" for v in path)
                            descriptor = rpc("getdescriptorinfo", f"wpkh({expression})")["descriptor"]
                            imported = rpc("importdescriptors", [{"desc": descriptor, "timestamp": "now"}], wallet=True)
                            assert imported[0]["success"], imported
                            address = rpc("deriveaddresses", descriptor, wallet=True)[0]
                            pubkey = rpc("getaddressinfo", address, wallet=True)["pubkey"]
                            cases.append({"exported_seed": exported, "seed_id": seed_id,
                                          "key_expression": expression, "public_key": pubkey})
                fixture = {"schema_version": 1, "source_node_commit": revision,
                           "node_subversion": version,
                           "source_files": {p: hashlib.sha256((repo / p).read_bytes()).hexdigest() for p in SOURCES},
                           "cases": cases}
                output.parent.mkdir(parents=True, exist_ok=True)
                output.write_text(json.dumps(fixture, indent=2) + "\n")
                print(f"Wrote {len(cases)} node RPC vectors to {output}")
            finally:
                if process.poll() is None:
                    try:
                        rpc("stop")
                    finally:
                        try:
                            process.wait(timeout=30)
                        except subprocess.TimeoutExpired:
                            process.terminate()
                            process.wait(timeout=30)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--node-repo", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=ROOT / "tidecoin/tests/data/pqhd_export_vectors.json")
    args = parser.parse_args()
    capture(args.node_repo.resolve(), args.output)
