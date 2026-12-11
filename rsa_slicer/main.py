"""Command-line interface for rsa-slicer."""

import argparse
import time

from rsa_slicer.attacks.fermat import solve as solve_fermat
from rsa_slicer.parser import load_challenge
from rsa_slicer.reporter import format_result

ATTACKS = {"fermat": solve_fermat}


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="rsa-slicer",
        description="Break weak RSA keys from challenge files.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    analyze = sub.add_parser("analyze", help="solve a challenge file")
    analyze.add_argument("file", help="path to a challenge file, e.g. challenges/fermat.txt")
    analyze.add_argument(
        "--attack",
        default="fermat",
        choices=sorted(ATTACKS),
        help="attack to run (default: fermat)",
    )

    args = parser.parse_args(argv)

    challenge = load_challenge(args.file)
    start = time.perf_counter()
    result = ATTACKS[args.attack](challenge)
    elapsed = time.perf_counter() - start
    print(format_result(args.attack, result, elapsed))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())