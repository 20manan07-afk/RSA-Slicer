"""Core RSA operations: key generation, encryption, and decryption."""

from rsa_slicer.number_theory import gcd, mod_inverse, mod_pow
from rsa_slicer.prime_generator import random_prime

DEFAULT_E = 65537


def generate_keypair(bits: int = 512, e: int = DEFAULT_E) -> tuple[int, int, int, int, int]:
    """Return (n, e, d, p, q) for a new RSA key pair with an n of about `bits` bits."""
    half = bits // 2
    while True:
        p = random_prime(half)
        q = random_prime(half)
        if p == q:
            continue
        n = p * q
        phi = (p - 1) * (q - 1)
        if gcd(e, phi) == 1:
            d = mod_inverse(e, phi)
            return n, e, d, p, q


def encrypt(message: int, e: int, n: int) -> int:
    """Return message**e % n."""
    if not 0 <= message < n:
        raise ValueError("message must be between 0 and n - 1")
    return mod_pow(message, e, n)


def decrypt(ciphertext: int, d: int, n: int) -> int:
    """Return ciphertext**d % n."""
    return mod_pow(ciphertext, d, n)