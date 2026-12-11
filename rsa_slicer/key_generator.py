"""Generate small RSA keys and encrypted messages for the challenges."""

from rsa_slicer.number_theory import gcd, mod_inverse
from rsa_slicer.prime_generator import is_prime, random_prime
from rsa_slicer.rsa_core import DEFAULT_E, encrypt, generate_keypair


def generate_challenge(bits: int = 64, message: int = 42) -> dict:
    """Return a dict with the public values (n, e, c) and the secret values (p, q, d, m)."""
    n, e, d, p, q = generate_keypair(bits=bits)
    if message >= n:
        raise ValueError("message is too large for this key size")
    c = encrypt(message, e, n)
    return {"n": n, "e": e, "c": c, "p": p, "q": q, "d": d, "m": message}


def generate_close_primes_challenge(bits: int = 64, message: int = 42) -> dict:
    """Return a challenge whose primes p and q are neighbours, so Fermat can break it."""
    while True:
        p = random_prime(bits // 2)
        q = p + 2
        while not is_prime(q):
            q += 2
        phi = (p - 1) * (q - 1)
        if gcd(DEFAULT_E, phi) == 1:
            break
    n = p * q
    if message >= n:
        raise ValueError("message is too large for this key size")
    d = mod_inverse(DEFAULT_E, phi)
    c = encrypt(message, DEFAULT_E, n)
    return {"n": n, "e": DEFAULT_E, "c": c, "p": p, "q": q, "d": d, "m": message}


if __name__ == "__main__":
    from pathlib import Path

    challenge = generate_close_primes_challenge()
    path = Path("challenges") / "fermat.txt"
    path.write_text(
        f"n = {challenge['n']}\ne = {challenge['e']}\nc = {challenge['c']}\n",
        encoding="utf-8",
    )
    print(f"Wrote {path}")