import pytest

from rsa_slicer.rsa_core import decrypt, encrypt, generate_keypair


def test_generate_keypair_produces_valid_key():
    n, e, d, p, q = generate_keypair(bits=128)
    assert n == p * q
    assert p != q
    assert (e * d) % ((p - 1) * (q - 1)) == 1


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