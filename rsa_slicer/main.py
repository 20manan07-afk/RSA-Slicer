"""Command-line interface for rsa-slicer.

Without --attack, the tool diagnoses the challenge and runs the recommended
attacks in priority order. With --attack, it runs only the named attack.
"""

import argparse
import sys
import time
from dataclasses import dataclass

from rsa_slicer.attacks.fermat import solve as solve_fermat
from rsa_slicer.attacks.small_exponent import solve as solve_small_exponent
from rsa_slicer.diagnosis import diagnose
from rsa_slicer.number_theory import mod_pow
from rsa_slicer.parser import load_challenge
from rsa_slicer.reporter import format_result
from rsa_slicer.verifier import verify_decryption, verify_factors

ATTACKS = {"fermat": solve_fermat, "small_exponent": solve_small_exponent}

# Cheapest and most exact attacks come first.
ATTACK_PRIORITY = ("small_exponent", "fermat")

EXIT_SOLVED = 0
EXIT_INPUT_ERROR = 1
EXIT_ATTACK_FAILED = 2
EXIT_NOTHING_TO_RUN = 3


@dataclass
class AttackOutcome:
    attack: str
    result: dict | None
    error: str | None
    elapsed: float
    verified: bool
    verification_detail: str

    @property
    def succeeded(self) -> bool:
        return self.verified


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
        default=None,
        choices=sorted(ATTACKS),
        help="run only this attack instead of automatic selection",
    )
    return parser


def verify_recovered(challenge: dict, result: dict) -> tuple[bool, str]:
    n, e, c = challenge["n"], challenge["e"], challenge["c"]
    m = result.get("m")
    if m is None:
        return False, "the attack returned no plaintext"
    if not 0 <= m < n:
        return False, "the recovered plaintext is outside 0 to n - 1"
    if mod_pow(m, e, n) != c:
        return False, "encrypting the recovered plaintext does not give the ciphertext"
    if "p" in result and "q" in result:
        if not verify_factors(n, result["p"], result["q"]):
            return False, "the recovered factors are not two distinct primes whose product is n"
    if "d" in result and not verify_decryption(c, result["d"], n, m):
        return False, "the recovered private exponent does not decrypt the ciphertext"
    return True, "encrypting the recovered plaintext gives the ciphertext"


def run_attack(attack_name: str, challenge: dict) -> AttackOutcome:
    start = time.perf_counter()
    try:
        result = ATTACKS[attack_name](challenge)
    except (ValueError, ArithmeticError) as error:
        elapsed = time.perf_counter() - start
        return AttackOutcome(attack_name, None, str(error), elapsed, False, "no result to check")

    elapsed = time.perf_counter() - start
    verified, detail = verify_recovered(challenge, result)
    if not verified:
        return AttackOutcome(
            attack_name, None, f"verification failed: {detail}", elapsed, False, detail
        )
    return AttackOutcome(attack_name, result, None, elapsed, True, detail)


def plan_attacks(recommended: list[str]) -> tuple[list[str], list[str]]:
    runnable = [name for name in ATTACK_PRIORITY if name in recommended and name in ATTACKS]
    runnable += [name for name in recommended if name in ATTACKS and name not in runnable]
    unavailable = [name for name in recommended if name not in ATTACKS]
    return runnable, unavailable


def selection_reason(report, attack_name: str) -> str:
    for check in report.checks:
        if check.detected and check.recommended_attack == attack_name:
            return check.reason
    return "recommended by diagnosis"

def print_diagnosis(report) -> None:
    print("RSA parameters analysed:")
    print(f"  n = {report.n}")
    print(f"  e = {report.e}")
    print(f"  c = {report.c}")

    print("Checks performed:")
    for number, check in enumerate(report.checks, start=1):
        print(f"  {number}. {check.weakness} [{check.stage}]: {check.status}")
        print(f"     Evidence: {check.evidence}")

    print(f"Overall status: {report.overall_status}")
    detected = report.detected_weaknesses
    print("Detected weaknesses: " + ("; ".join(detected) if detected else "none"))

    attacks = report.recommended_attacks
    print("Recommended attacks: " + (", ".join(attacks) if attacks else "none"))

    for check in report.checks:
        if check.detected:
            print(f"Reason for {check.recommended_attack}: {check.reason}")
    print(f"Note: {report.note}")


def print_outcome(outcome: AttackOutcome) -> None:
    print(format_result(outcome.attack, outcome.result, outcome.elapsed, error=outcome.error))
    status = "passed" if outcome.verified else "not passed"
    print(f"Verification:      {status} ({outcome.verification_detail})")
    if outcome.succeeded and "d" in outcome.result:
        print(f"Private exponent:  d = {outcome.result['d']}")


def run_manual(challenge: dict, report, attack_name: str) -> int:
    if report is not None:
        print_diagnosis(report)
    print(f"Attack selected manually: {attack_name}")
    outcome = run_attack(attack_name, challenge)
    print_outcome(outcome)
    return EXIT_SOLVED if outcome.succeeded else EXIT_ATTACK_FAILED


def run_automatic(challenge: dict, report) -> int:
    print_diagnosis(report)
    runnable, unavailable = plan_attacks(report.recommended_attacks)

    for name in unavailable:
        print(f"Skipped {name}: this attack is not implemented yet.")

    if not runnable:
        if report.recommended_attacks:
            print("No implemented attack matches the recommendations, so nothing was run.")
        else:
            print("No weakness was detected, so no attack was run.")
        return EXIT_NOTHING_TO_RUN

    for name in runnable:
        print(f"Selected attack: {name}")
        print(f"Reason: {selection_reason(report, name)}")
        outcome = run_attack(name, challenge)
        print_outcome(outcome)
        if outcome.succeeded:
            return EXIT_SOLVED

    print("None of the recommended attacks recovered the plaintext.")
    return EXIT_ATTACK_FAILED


def run_analyze(path: str, attack_name: str | None = None) -> int:
    try:
        challenge = load_challenge(path)
    except FileNotFoundError:
        print(f"Error: file not found: {path}", file=sys.stderr)
        return EXIT_INPUT_ERROR
    except ValueError as error:
        print(f"Error: invalid challenge file: {error}", file=sys.stderr)
        return EXIT_INPUT_ERROR

    try:
        report = diagnose(challenge["n"], challenge["e"], challenge["c"])
    except (ValueError, TypeError) as error:
        if attack_name is None:
            print(f"Error: cannot diagnose this challenge: {error}", file=sys.stderr)
            return EXIT_INPUT_ERROR
        print(f"Note: diagnosis skipped: {error}")
        report = None

    if attack_name is not None:
        return run_manual(challenge, report, attack_name)
    return run_automatic(challenge, report)


COMMANDS = {"analyze"}


def normalise_argv(argv: list[str]) -> list[str]:
    # Allow `rsa-slicer FILE` as a shorthand for `rsa-slicer analyze FILE`.
    if argv and argv[0] not in COMMANDS and not argv[0].startswith("-"):
        return ["analyze"] + argv
    return argv


def main(argv=None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    try:
        args = build_parser().parse_args(normalise_argv(list(argv)))
        if args.command == "analyze":
            return run_analyze(args.file, args.attack)
        return EXIT_INPUT_ERROR
    except SystemExit:
        raise
    except Exception as error:
        print(f"Error: unexpected problem: {error}", file=sys.stderr)
        return EXIT_INPUT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())