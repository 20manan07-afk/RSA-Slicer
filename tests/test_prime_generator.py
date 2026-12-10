import pytest

from rsa_slicer.prime_generator import is_prime, random_prime


def test_is_prime_known_primes():
    for p in [2, 3, 5, 7, 97, 7919]:
        assert is_prime(p), f"{p} should be prime"


def test_is_prime_known_non_primes():
    for n in [0, 1, 4, 9, 91, 561]:
        assert not is_prime(n), f"{n} should not be prime"


def test_is_prime_large_mersenne_prime():
    assert is_prime(2**61 - 1)


def test_random_prime_has_requested_bits():
    p = random_prime(64)
    assert p.bit_length() == 64
    assert is_prime(p)


def test_random_prime_rejects_small_bits():
    with pytest.raises(ValueError):
        random_prime(1)