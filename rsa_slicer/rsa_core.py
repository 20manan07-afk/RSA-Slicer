from rsa_slicer.number_theory import gcd, mod_inverse, mod_pow
from rsa_slicer.prime_generator import random_prime

DEFAULT_E = 65537
MIN_KEY_BITS = 8


def validate_public_exponent(e: int) -> None:
    if e < 3 or e % 2 == 0:
        raise ValueError("public exponent must be an odd integer of at least 3")


def validate_modulus(n: int) -> None:
    if n < 2:
        raise ValueError("modulus must be at least 2")


def generate_keypair(bits: int = 512, e: int = DEFAULT_E) -> tuple[int, int, int, int, int]:
    if bits < MIN_KEY_BITS:
        raise ValueError(f"key size must be at least {MIN_KEY_BITS} bits")
    validate_public_exponent(e)

    # For an odd key size, p gets one extra bit. The product can still be one bit
    # short, so such pairs are rejected and a new pair is drawn.
    p_bits = (bits + 1) // 2
    q_bits = bits // 2
    while True:
        p = random_prime(p_bits)
        q = random_prime(q_bits)
        if p == q:
            continue
        n = p * q
        if n.bit_length() != bits:
            continue
        phi = (p - 1) * (q - 1)
        if gcd(e, phi) != 1:
            continue
        d = mod_inverse(e, phi)
        return n, e, d, p, q


def encrypt(message: int, e: int, n: int) -> int:
    validate_modulus(n)
    validate_public_exponent(e)
    if not 0 <= message < n:
        raise ValueError("message must be between 0 and n - 1")
    return mod_pow(message, e, n)


def decrypt(ciphertext: int, d: int, n: int) -> int:
    validate_modulus(n)
    if d < 1:
        raise ValueError("private exponent must be positive")
    if not 0 <= ciphertext < n:
        raise ValueError("ciphertext must be between 0 and n - 1")
    return mod_pow(ciphertext, d, n)


SIGNATURE_WARNING = (
    "Textbook RSA signatures are for education only. They sign the raw number "
    "without hashing or padding, so they are not secure in practice. "
    "Real systems use RSA-PSS."
)


def sign(message: int, d: int, n: int) -> int:
    validate_modulus(n)
    if d < 1:
        raise ValueError("private exponent must be positive")
    if not 0 <= message < n:
        raise ValueError("message must be between 0 and n - 1")
    return mod_pow(message, d, n)


def verify_signature(message: int, signature: int, e: int, n: int) -> bool:
    validate_modulus(n)
    validate_public_exponent(e)

    if not (0 <= message < n and 0 <= signature < n):
        return False

    return mod_pow(signature, e, n) == message