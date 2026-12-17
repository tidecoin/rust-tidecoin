#!/usr/bin/env python3
"""Capture transaction helper fixtures through the original-node test harness."""
import argparse
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[2]

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--node-repo', type=Path, required=True)
    parser.add_argument('--oracle', type=Path, default=ROOT / 'target/node-oracle/tidecoin-validation-oracle')
    parser.add_argument('--output', type=Path, default=ROOT / 'primitives/tests/data/transaction_helpers.json')
    args = parser.parse_args()
    node = args.node_repo.resolve()
    revision = (ROOT / 'node-parity/NODE_REVISION').read_text().strip()
    if subprocess.check_output(['git', '-C', str(node), 'rev-parse', 'HEAD'], text=True).strip() != revision:
        raise SystemExit('node checkout differs from the pinned revision')
    if subprocess.check_output(['git', '-C', str(node), 'status', '--porcelain', '--untracked-files=no'], text=True):
        raise SystemExit('node checkout has tracked modifications')
    env = os.environ.copy()
    env.update(TIDECOIN_NODE_REPO=str(node), TIDECOIN_NODE_PARITY_REQUIRED='1',
               TIDECOIN_NODE_VALIDATION_ORACLE=str(args.oracle.resolve()),
               TIDECOIN_CAPTURE_TRANSACTION_FIXTURE=str(args.output.resolve()))
    subprocess.run(['cargo', '+1.99.1', 'test', '-p', 'tidecoin', '--all-features',
                    '--test', 'transaction_helpers_node', 'transaction_helper_fixtures_match_original_node'], cwd=ROOT, env=env, check=True)

if __name__ == '__main__':
    main()
