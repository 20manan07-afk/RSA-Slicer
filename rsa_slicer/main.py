import argparse
import sys
import time

from rsa_slicer.attacks.fermat import solve as solve_fermat
from rsa_slicer.attacks.small_exponent import solve as solve_small_exponent
from rsa_slicer.parser import load_challenge
from rsa_slicer.reporter import format_result

ATTACKS = {"fermat": solve_fermat, "small_exponent": solve_small_exponent}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rsa-slicer",
        description="Break weak RSA keys from challenge files.",
    )
    subcommands = parser.add_subparsers(dest="command", required=True)

    analyze = subcommands.add_parser("analyze", help="solve a challenge file")
    analyze.add_argument("file", help="path to a challenge file, e.g. challenges/fermat.txt")
    analyze.add_argument(
        "--attack",
        default="fermat",
        choices=sorted(ATTACKS),
        help="attack to run (default: fermat)",
    )
    return parser


def run_analyze(path: str, attack_name: str) -> int:
    try:
        challenge = load_challenge(path)
    except FileNotFoundError:
        print(f"Error: file not found: {path}", file=sys.stderr)
        return 1
    except ValueError as error:
        print(f"Error: invalid challenge file: {error}", file=sys.stderr)
        return 1

    start = time.perf_counter()
    try:
        result = ATTACKS[attack_name](challenge)
        error_message = None
    except ValueError as error:
        result = None
        error_message = str(error)
    elapsed = time.perf_counter() - start

    print(format_result(attack_name, result, elapsed, error=error_message))
    return 0 if error_message is None else 2


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "analyze":
        return run_analyze(args.file, args.attack)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())