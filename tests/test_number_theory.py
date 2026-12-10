import pytest

from rsa_slicer.number_theory import (
    extended_gcd,
    gcd,
    is_perfect_square,
    isqrt,
    mod_inverse,
    mod_pow,
)


def test_gcd_known_values():
    assert gcd(12, 18) == 6
    assert gcd(17, 5) == 1
    assert gcd(0, 9) == 9


def test_extended_gcd_identity():
    g, x, y = extended_gcd(240, 46)
    assert g == 2
    assert 240 * x + 46 * y == g


def test_mod_inverse_known_value():
    assert mod_inverse(3, 7) == 5
    assert (3 * mod_inverse(3, 7)) % 7 == 1


def test_mod_inverse_no_inverse_raises():
    with pytest.raises(ValueError):
        mod_inverse(6, 9)


def test_mod_pow_known_values():
    assert mod_pow(2, 10, 1000) == 24
    assert mod_pow(4, 13, 497) == 445
    assert mod_pow(5, 0, 7) == 1


def test_isqrt_known_values():
    assert isqrt(0) == 0
    assert isqrt(15) == 3
    assert isqrt(16) == 4
    assert isqrt(10**40) == 10**20


def test_is_perfect_square():
    assert is_perfect_square(144)
    assert not is_perfect_square(145)
    assert not is_perfect_square(-4)