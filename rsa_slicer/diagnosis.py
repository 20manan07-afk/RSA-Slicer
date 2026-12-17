"""Preliminary diagnosis: find evidence of weaknesses and suggest implemented attacks.

Nothing here solves a challenge. Each check only looks for evidence that a weakness
may be present, and the report records that evidence and a status for each check.
"""

from dataclasses import asdict, dataclass

from rsa_slicer.attacks.fermat import search_factors
from rsa_slicer.number_theory import iroot
from rsa_slicer.rsa_core import validate_public_exponent
from rsa_slicer.verifier import verify_factors

SMALL_E_LIMIT = 17
FERMAT_PROBE_STEPS = 1000

PRELIMINARY_STAGE = "preliminary check"
DISCLAIMER = (
    "This is a preliminary diagnosis. No attack was run to completion. "
    "A check that is not detected does not prove the modulus is secure."
)
SMALL_EXPONENT_WEAKNESS = "ciphertext is an exact small-exponent power"
FERMAT_WEAKNESS = "prime factors are close together"

# Status values, from strongest to weakest evidence.
CONFIRMED = "confirmed vulnerability"
POTENTIAL = "potential vulnerability"
NO_WEAKNESS = "no known weakness detected"
INCONCLUSIVE = "attack unsuccessful or inconclusive"

STATUS_ORDER = (CONFIRMED, POTENTIAL, INCONCLUSIVE, NO_WEAKNESS)


@dataclass(frozen=True)
class DiagnosisConfig:
    """Thresholds used by the preliminary checks."""

    small_e_limit: int = SMALL_E_LIMIT
    fermat_probe_steps: int = FERMAT_PROBE_STEPS

    def __post_init__(self) -> None:
        if self.small_e_limit < 3:
            raise ValueError("small_e_limit must be at least 3")
        if self.fermat_probe_steps < 1:
            raise ValueError("fermat_probe_steps must be at least 1")


DEFAULT_CONFIG = DiagnosisConfig()


@dataclass(frozen=True)
class Check:
    """The result of one preliminary check, with the evidence behind it.

    status is one of the four categories above:
    - CONFIRMED: the weakness's mathematical condition is proven by the numbers.
    - POTENTIAL: the numbers suggest a weakness, but a missing value prevents proof.
    - INCONCLUSIVE: an attack was run and its result could not be trusted.
    - NO_WEAKNESS: the check's condition is not met.
    """

    weakness: str
    detected: bool
    evidence: str
    recommended_attack: str | None
    reason: str
    stage: str = PRELIMINARY_STAGE
    status: str = NO_WEAKNESS


@dataclass(frozen=True)
class DiagnosisReport:
    """All checks for one modulus, plus the attacks they point to."""

    n: int
    e: int
    c: int | None
    checks: tuple[Check, ...]
    note: str = DISCLAIMER

    @property
    def detected_weaknesses(self) -> list[str]:
        return [check.weakness for check in self.checks if check.detected]

    @property
    def recommended_attacks(self) -> list[str]:
        attacks = []
        for check in self.checks:
            if check.detected and check.recommended_attack not in attacks:
                attacks.append(check.recommended_attack)
        return attacks

    @property
    def overall_status(self) -> str:
        """The strongest status found by any check."""
        statuses = {check.status for check in self.checks}
        for status in STATUS_ORDER:
            if status in statuses:
                return status
        return NO_WEAKNESS

    def to_dict(self) -> dict:
        data = asdict(self)
        data["overall_status"] = self.overall_status
        return data


def validate_inputs(n: int, e: int, c: int | None) -> None:
    """Raise an error if n, e, or c cannot be used for a diagnosis."""
    if not isinstance(n, int) or not isinstance(e, int):
        raise TypeError("n and e must be integers")
    if c is not None and not isinstance(c, int):
        raise TypeError("c must be an integer or None")
    validate_public_exponent(e)
    if n < 3 or n % 2 == 0:
        raise ValueError("n must be an odd integer of at least 3")
    if c is not None and not 0 <= c < n:
        raise ValueError("ciphertext c must satisfy 0 <= c < n")


def has_exact_root(c: int, e: int) -> bool:
    """Return True if c is exactly the e-th power of some whole number."""
    return iroot(c, e) ** e == c


def check_small_exponent(e: int, c: int | None, config: DiagnosisConfig) -> Check:
    """Detect whether c is an exact small-exponent power."""
    if c is None:
        return Check(
            weakness=SMALL_EXPONENT_WEAKNESS,
            detected=False,
            evidence="no ciphertext was supplied, so the exact root test was not run",
            recommended_attack=None,
            reason="the small exponent attack needs the ciphertext c",
            status=POTENTIAL if e <= config.small_e_limit else NO_WEAKNESS,
        )
    if e > config.small_e_limit:
        return Check(
            weakness=SMALL_EXPONENT_WEAKNESS,
            detected=False,
            evidence=f"e = {e} is above the small-e limit of {config.small_e_limit}",
            recommended_attack=None,
            reason="a large e is not checked for this weakness",
            status=NO_WEAKNESS,
        )
    if has_exact_root(c, e):
        return Check(
            weakness=SMALL_EXPONENT_WEAKNESS,
            detected=True,
            evidence=f"c is an exact {e}-th power of a whole number",
            recommended_attack="small_exponent",
            reason="if c = m^e with no reduction, m is the e-th root of c",
            status=CONFIRMED,
        )
    return Check(
        weakness=SMALL_EXPONENT_WEAKNESS,
        detected=False,
        evidence=f"c is not an exact {e}-th power",
        recommended_attack=None,
        reason="a small e alone is not a weakness; c must also be an exact power",
        status=NO_WEAKNESS,
    )


def check_fermat_factors(n: int, config: DiagnosisConfig) -> Check:
    """Run a bounded Fermat probe and check whether it finds valid close factors."""
    steps = config.fermat_probe_steps
    try:
        p, q, used_steps = search_factors(n, max_steps=steps)
    except ValueError:
        return Check(
            weakness=FERMAT_WEAKNESS,
            detected=False,
            evidence=f"no factor pair was found within {steps} probe steps",
            recommended_attack=None,
            reason="no evidence that the factors are close; this does not prove n is secure",
            status=NO_WEAKNESS,
        )
    if not verify_factors(n, p, q):
        return Check(
            weakness=FERMAT_WEAKNESS,
            detected=False,
            evidence=f"the probe returned {p} and {q}, which are not two distinct primes "
            "whose product is n",
            recommended_attack=None,
            reason="an invalid factorisation is not evidence of close factors",
            status=INCONCLUSIVE,
        )
    return Check(
        weakness=FERMAT_WEAKNESS,
        detected=True,
        evidence=f"found p = {p}, q = {q} after {used_steps} step(s); both are prime, "
        "distinct, and multiply to n",
        recommended_attack="fermat",
        reason="the factors are close together, so Fermat's method should recover them",
        status=CONFIRMED,
    )


def factors_are_close(n: int) -> bool:
    """Return True if the bounded Fermat probe finds valid close factors."""
    return check_fermat_factors(n, DEFAULT_CONFIG).detected


def diagnose(n: int, e: int, c: int | None = None, config: DiagnosisConfig = DEFAULT_CONFIG) -> DiagnosisReport:
    """Run every preliminary check and return a structured report."""
    validate_inputs(n, e, c)
    checks = (
        check_small_exponent(e, c, config),
        check_fermat_factors(n, config),
    )
    return DiagnosisReport(n=n, e=e, c=c, checks=checks)


def suggest_attacks(n: int, e: int, c: int | None = None) -> list[str]:
    """Return the names of attacks recommended by the preliminary checks."""
    return diagnose(n, e, c).recommended_attacks