import pytest

from rsa_slicer.number_theory import (
    extended_gcd,
    gcd,
    is_perfect_square,
    iroot,
    isqrt,
    mod_inverse,
    mod_pow,
)


def test_gcd_known_values():
    assert gcd(12, 18) == 6
    assert gcd(17, 5) == 1
    assert gcd(0, 9) == 9


def test_gcd_negative_inputs():
    assert gcd(-12, 18) == 6


def test_extended_gcd_identity():
    g, x, y = extended_gcd(240, 46)
    assert g == 2
    assert 240 * x + 46 * y == g


def test_extended_gcd_negative_input_keeps_identity():
    g, x, y = extended_gcd(-240, 46)
    assert g == 2
    assert -240 * x + 46 * y == g


def test_extended_gcd_with_zero():
    g, x, y = extended_gcd(0, 5)
    assert g == 5
    assert 0 * x + 5 * y == g


def test_mod_inverse_known_value():
    assert mod_inverse(3, 7) == 5
    assert (3 * mod_inverse(3, 7)) % 7 == 1


def test_mod_inverse_no_inverse_raises():
    with pytest.raises(ValueError):
        mod_inverse(6, 9)


def test_mod_inverse_rejects_small_modulus():
    with pytest.raises(ValueError):
        mod_inverse(3, 1)
    with pytest.raises(ValueError):
        mod_inverse(3, 0)


def test_mod_pow_known_values():
    assert mod_pow(2, 10, 1000) == 24
    assert mod_pow(4, 13, 497) == 445
    assert mod_pow(5, 0, 7) == 1


def test_mod_pow_negative_exponent():
    assert mod_pow(3, -1, 7) == 5
    assert mod_pow(3, -2, 7) == 4


def test_mod_pow_rejects_non_positive_modulus():
    with pytest.raises(ValueError):
        mod_pow(2, 3, 0)
    with pytest.raises(ValueError):
        mod_pow(2, 3, -5)


def test_isqrt_known_values():
    assert isqrt(0) == 0
    assert isqrt(2) == 1
    assert isqrt(15) == 3
    assert isqrt(16) == 4
    assert isqrt(10**40) == 10**20


def test_isqrt_rejects_negative():
    with pytest.raises(ValueError):
        isqrt(-1)


def test_is_perfect_square():
    assert is_perfect_square(144)
    assert not is_perfect_square(145)
    assert not is_perfect_square(-4)


def test_iroot_known_values():
    assert iroot(3233, 2) == 56
    assert iroot(27, 3) == 3
    assert iroot(26, 3) == 2
    assert iroot(0, 3) == 0
    assert iroot(1, 5) == 1


def test_iroot_rejects_bad_inputs():
    with pytest.raises(ValueError):
        iroot(-1, 2)
    with pytest.raises(ValueError):
        iroot(10, 0)