"""Fermat factorization: breaks RSA when the two primes p and q are close together."""

from rsa_slicer.number_theory import isqrt, mod_inverse
from rsa_slicer.rsa_core import decrypt
from rsa_slicer.verifier import verify_factors


def fermat_factor(n: int, max_steps: int = 1_000_000) -> tuple[int, int]:
    """Return (p, q) with p * q == n, by searching for a and b where a*a - n == b*b."""
    a = isqrt(n)
    if a * a < n:
        a += 1
    for _ in range(max_steps):
        b2 = a * a - n
        b = isqrt(b2)
        if b * b == b2:
            return a - b, a + b
        a += 1
    raise ValueError("Fermat failed: the primes are not close enough")


def solve(challenge: dict) -> dict:
    """Recover p, q, d and the message from a challenge with public n, e, c."""
    n, e, c = challenge["n"], challenge["e"], challenge["c"]
    p, q = fermat_factor(n)
    if not verify_factors(n, p, q):
        raise ValueError("recovered factors do not multiply to n")
    phi = (p - 1) * (q - 1)
    d = mod_inverse(e, phi)
    m = decrypt(c, d, n)
    return {"p": p, "q": q, "d": d, "m": m}