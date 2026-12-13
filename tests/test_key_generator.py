import pytest

from rsa_slicer.key_generator import (
    generate_challenge,
    generate_close_primes_challenge,
    generate_small_exponent_challenge,
    write_challenge,
)
from rsa_slicer.parser import load_challenge
from rsa_slicer.prime_generator import is_prime
from rsa_slicer.rsa_core import decrypt


def test_challenge_has_all_fields():
    c = generate_challenge(bits=64)
    assert set(c) == {"n", "e", "c", "p", "q", "d", "m"}


def test_challenge_decrypts_to_message():
    c = generate_challenge(bits=64, message=42)
    assert decrypt(c["c"], c["d"], c["n"]) == 42


def test_challenge_primes_are_distinct():
    c = generate_challenge(bits=64)
    assert c["p"] != c["q"]


def test_challenge_rejects_message_too_large():
    with pytest.raises(ValueError):
        generate_challenge(bits=16, message=10**9)


def test_challenge_rejects_negative_message():
    with pytest.raises(ValueError):
        generate_challenge(bits=64, message=-1)


def test_challenge_rejects_small_key_size():
    with pytest.raises(ValueError):
        generate_challenge(bits=4)


def test_close_primes_challenge_primes_are_prime_and_close():
    c = generate_close_primes_challenge(bits=64)
    assert is_prime(c["p"])
    assert is_prime(c["q"])
    assert 0 < c["q"] - c["p"] < 1000


def test_close_primes_challenge_has_exact_bit_length():
    c = generate_close_primes_challenge(bits=64)
    assert c["n"].bit_length() == 64


def test_close_primes_challenge_decrypts_to_message():
    c = generate_close_primes_challenge(bits=64, message=42)
    assert decrypt(c["c"], c["d"], c["n"]) == 42


def test_close_primes_challenge_rejects_message_too_large():
    with pytest.raises(ValueError):
        generate_close_primes_challenge(bits=16, message=10**9)


def test_close_primes_challenge_rejects_small_key_size():
    with pytest.raises(ValueError):
        generate_close_primes_challenge(bits=4)


def test_small_exponent_challenge_ciphertext_is_plain_power():
    c = generate_small_exponent_challenge(bits=64, e=3, message=42)
    assert c["c"] == 42**3


def test_small_exponent_challenge_decrypts_to_message():
    c = generate_small_exponent_challenge(bits=64, e=3, message=42)
    assert decrypt(c["c"], c["d"], c["n"]) == 42


def test_small_exponent_challenge_rejects_large_message():
    with pytest.raises(ValueError):
        generate_small_exponent_challenge(bits=16, e=3, message=100)


def test_small_exponent_challenge_rejects_even_exponent():
    with pytest.raises(ValueError):
        generate_small_exponent_challenge(bits=64, e=4)


def test_write_challenge_round_trip(tmp_path):
    c = generate_challenge(bits=64)
    path = tmp_path / "challenge.txt"
    write_challenge(c, path)
    assert load_challenge(path) == {"n": c["n"], "e": c["e"], "c": c["c"]}