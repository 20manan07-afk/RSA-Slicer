import pytest

from rsa_slicer.prime_generator import is_prime, random_prime


def test_is_prime_known_primes():
    for p in [2, 3, 5, 7, 97, 7919]:
        assert is_prime(p)


def test_is_prime_known_non_primes():
    for n in [0, 1, 4, 9, 91, 561]:
        assert not is_prime(n)


def test_is_prime_negative_numbers_are_not_prime():
    assert not is_prime(-7)


def test_is_prime_large_mersenne_prime():
    assert is_prime(2**61 - 1)


def test_is_prime_rejects_carmichael_numbers():
    for n in [561, 1105, 1729, 2465, 2821]:
        assert not is_prime(n)


def test_is_prime_large_composite():
    assert not is_prime((2**61 - 1) * (2**31 - 1))


def test_is_prime_square_of_large_prime():
    p = 1000003
    assert not is_prime(p * p)


def test_is_prime_rejects_zero_rounds():
    with pytest.raises(ValueError):
        is_prime(97, rounds=0)


def test_random_prime_has_requested_bits():
    p = random_prime(64)
    assert p.bit_length() == 64
    assert is_prime(p)


def test_random_prime_two_bits_is_three():
    assert random_prime(2) == 3


def test_random_prime_rejects_small_bits():
    with pytest.raises(ValueError):
        random_prime(1)