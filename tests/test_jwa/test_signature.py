"""Tests for jwskate.jwa.signature submodule."""

from __future__ import annotations

import pytest

from jwskate import ES256, HS256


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
