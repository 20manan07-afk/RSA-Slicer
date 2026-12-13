from pathlib import Path

from rsa_slicer.number_theory import gcd, mod_inverse
from rsa_slicer.prime_generator import is_prime, random_prime
from rsa_slicer.rsa_core import (
    DEFAULT_E,
    MIN_KEY_BITS,
    decrypt,
    encrypt,
    generate_keypair,
    validate_public_exponent,
)


def validate_key_size(bits: int) -> None:
    if bits < MIN_KEY_BITS:
        raise ValueError(f"key size must be at least {MIN_KEY_BITS} bits")


def validate_message(message: int, n: int) -> None:
    if not 0 <= message < n:
        raise ValueError("message must be between 0 and n - 1")


def build_challenge(n: int, e: int, d: int, p: int, q: int, message: int) -> dict:
    c = encrypt(message, e, n)
    if decrypt(c, d, n) != message:
        raise RuntimeError("generated challenge does not decrypt to the message")
    return {"n": n, "e": e, "c": c, "p": p, "q": q, "d": d, "m": message}


def generate_challenge(bits: int = 64, message: int = 42) -> dict:
    validate_key_size(bits)
    n, e, d, p, q = generate_keypair(bits=bits)
    validate_message(message, n)
    return build_challenge(n, e, d, p, q, message)


def generate_close_primes_challenge(bits: int = 64, message: int = 42) -> dict:
    validate_key_size(bits)
    while True:
        p = random_prime(bits // 2)
        q = p + 2
        while not is_prime(q):
            q += 2
        n = p * q
        if n.bit_length() != bits:
            continue
        phi = (p - 1) * (q - 1)
        if gcd(DEFAULT_E, phi) == 1:
            break
    validate_message(message, n)
    d = mod_inverse(DEFAULT_E, phi)
    return build_challenge(n, DEFAULT_E, d, p, q, message)


def generate_small_exponent_challenge(bits: int = 64, e: int = 3, message: int = 42) -> dict:
    validate_key_size(bits)
    validate_public_exponent(e)
    if message < 0 or message**e >= 1 << (bits - 1):
        raise ValueError("message ** e must be smaller than 2^(bits - 1) for this attack")
    n, e, d, p, q = generate_keypair(bits=bits, e=e)
    return build_challenge(n, e, d, p, q, message)


def write_challenge(challenge: dict, path) -> None:
    text = f"n = {challenge['n']}\ne = {challenge['e']}\nc = {challenge['c']}\n"
    Path(path).write_text(text, encoding="utf-8")


if __name__ == "__main__":
    path = Path("challenges") / "fermat.txt"
    write_challenge(generate_close_primes_challenge(), path)
    print(f"Wrote {path}")