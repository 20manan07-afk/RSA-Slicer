"""Generate small RSA keys and encrypted messages for the challenges."""

from rsa_slicer.rsa_core import encrypt, generate_keypair


def generate_challenge(bits: int = 64, message: int = 42) -> dict:
    """Return a dict with the public values (n, e, c) and the secret values (p, q, d, m)."""
    n, e, d, p, q = generate_keypair(bits=bits)
    if message >= n:
        raise ValueError("message is too large for this key size")
    c = encrypt(message, e, n)
    return {"n": n, "e": e, "c": c, "p": p, "q": q, "d": d, "m": message}