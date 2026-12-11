"""Tests for jwskate.jwa.signature submodule."""

from __future__ import annotations

import pytest
from cryptography.hazmat.primitives.asymmetric import ed448, ed25519

from jwskate import ES256, HS256, PrivateKeyRequired
from jwskate.jwa import Ed448Dsa, Ed25519Dsa, EdDsa


def test_ec_signature_exceptions() -> None:
    es256 = ES256.with_random_key()
    with pytest.raises(ValueError):
        es256.public_alg().verify(b"foo", b"bar")


def test_hmac_verify() -> None:
    hs256 = HS256.with_random_key()
    data = b"signing is easy"
    signature = hs256.sign(data)

    assert hs256.verify(data, signature)
    assert not hs256.verify(data, b"wrong signature")
    assert not hs256.verify(b"other data", signature)

    # a signature that only differs in the last byte must be rejected
    tampered = bytes(signature[:-1]) + bytes([signature[-1] ^ 0x01])
    assert not hs256.verify(data, tampered)


@pytest.mark.parametrize("alg_class", [EdDsa, Ed25519Dsa, Ed448Dsa])
def test_eddsa_sign_verify(alg_class: type[EdDsa]) -> None:
    alg = alg_class.with_random_key()
    data = b"signing is easy"
    signature = alg.sign(data)

    assert alg.public_alg().verify(data, signature)
    assert not alg.public_alg().verify(data, b"wrong signature")
    assert not alg.public_alg().verify(b"other data", signature)


def test_fully_specified_eddsa_alg_names() -> None:
    """RFC 9964 registers fully-specified 'Ed25519' and 'Ed448' alg identifiers."""
    assert EdDsa.name == "EdDSA"
    assert Ed25519Dsa.name == "Ed25519"
    assert Ed448Dsa.name == "Ed448"

    alg_25519 = Ed25519Dsa.with_random_key()
    assert isinstance(alg_25519.key, ed25519.Ed25519PrivateKey)
    alg_448 = Ed448Dsa.with_random_key()
    assert isinstance(alg_448.key, ed448.Ed448PrivateKey)

    # an Ed25519 alg must reject Ed448 keys and vice versa
    with pytest.raises(PrivateKeyRequired):
        Ed25519Dsa(alg_448.key).sign(b"foo")
    with pytest.raises(PrivateKeyRequired):
        Ed448Dsa(alg_25519.key).sign(b"foo")
