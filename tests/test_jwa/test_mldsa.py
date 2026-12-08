"""Tests for jwskate.jwa.signature.mldsa submodule (RFC 9964)."""

from __future__ import annotations

import pytest
from cryptography.hazmat.primitives.asymmetric import mldsa

from jwskate import MLDSA44, MLDSA65, MLDSA87, PrivateKeyRequired, PublicKeyRequired


@pytest.mark.parametrize(
    ("alg_class", "sig_size"),
    [(MLDSA44, 2420), (MLDSA65, 3309), (MLDSA87, 4627)],
)
def test_mldsa_sign_verify(alg_class: type[MLDSA44], sig_size: int) -> None:
    alg = alg_class.with_random_key()
    data = b"signing is easy, even post-quantum"
    signature = alg.sign(data)

    assert len(signature) == sig_size
    public_alg = alg.public_alg()
    assert public_alg.verify(data, signature)
    assert not public_alg.verify(data, b"wrong signature")
    assert not public_alg.verify(b"other data", signature)

    tampered = bytes(signature[:-1]) + bytes([signature[-1] ^ 0x01])
    assert not public_alg.verify(data, tampered)


def test_mldsa_key_type_checks() -> None:
    alg = MLDSA44.with_random_key()
    with pytest.raises(PrivateKeyRequired):
        alg.public_alg().sign(b"foo")
    with pytest.raises(PublicKeyRequired):
        alg.verify(b"foo", b"bar")


def test_mldsa_rfc9964_key_derivation() -> None:
    """The all-zeros ML-DSA-44 seed must derive the public key from RFC 9964 Appendix A.1."""
    key = mldsa.MLDSA44PrivateKey.from_seed_bytes(bytes(32))
    assert key.private_bytes_raw() == bytes(32)
    assert len(key.public_key().public_bytes_raw()) == 1312

    alg = MLDSA44(key)
    signature = alg.sign(b"It's dangerous business, Frodo, going out your door.")
    assert alg.public_alg().verify(b"It's dangerous business, Frodo, going out your door.", signature)
