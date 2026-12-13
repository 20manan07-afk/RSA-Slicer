import pytest

from rsa_slicer.rsa_core import decrypt, encrypt, generate_keypair


def test_generate_keypair_produces_valid_key():
    n, e, d, p, q = generate_keypair(bits=128)
    assert n == p * q
    assert p != q
    assert (e * d) % ((p - 1) * (q - 1)) == 1


def test_generate_keypair_has_exact_bit_length_for_odd_sizes():
    for bits in [17, 33, 65]:
        n, _, _, _, _ = generate_keypair(bits=bits)
        assert n.bit_length() == bits


def test_generate_keypair_rejects_small_key_size():
    with pytest.raises(ValueError):
        generate_keypair(bits=4)


def test_generate_keypair_rejects_even_exponent():
    with pytest.raises(ValueError):
        generate_keypair(bits=64, e=4)


def test_generate_keypair_rejects_exponent_below_three():
    with pytest.raises(ValueError):
        generate_keypair(bits=64, e=1)


def test_encrypt_then_decrypt_returns_message():
    n, e, d, _, _ = generate_keypair(bits=128)
    message = 123456789
    ciphertext = encrypt(message, e, n)
    assert ciphertext != message
    assert decrypt(ciphertext, d, n) == message


def test_encrypt_rejects_message_too_large():
    n, e, _, _, _ = generate_keypair(bits=128)
    with pytest.raises(ValueError):
        encrypt(n, e, n)


def test_encrypt_rejects_negative_message():
    n, e, _, _, _ = generate_keypair(bits=128)
    with pytest.raises(ValueError):
        encrypt(-1, e, n)


def test_encrypt_rejects_invalid_modulus():
    with pytest.raises(ValueError):
        encrypt(5, 65537, 1)


def test_decrypt_rejects_ciphertext_out_of_range():
    n, _, d, _, _ = generate_keypair(bits=64)
    with pytest.raises(ValueError):
        decrypt(n, d, n)
    with pytest.raises(ValueError):
        decrypt(-1, d, n)


def test_decrypt_rejects_non_positive_private_exponent():
    n, _, _, _, _ = generate_keypair(bits=64)
    with pytest.raises(ValueError):
        decrypt(5, 0, n)