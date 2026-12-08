"""This module implements the Edwards-curve Digital Signature Algorithm (EdDSA)."""

from __future__ import annotations

from typing import SupportsBytes

from binapy import BinaPy
from cryptography import exceptions
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ed448, ed25519
from typing_extensions import Self, override

from jwskate.jwa.base import BaseAsymmetricAlg, BaseSignatureAlg


class EdDsa(
    BaseAsymmetricAlg[
        ed25519.Ed25519PrivateKey | ed448.Ed448PrivateKey,
        ed25519.Ed25519PublicKey | ed448.Ed448PublicKey,
    ],
    BaseSignatureAlg,
):
    """EdDSA signature algorithms.

    Deprecated by RFC 9864 in favor of the fully-specified Ed25519 and Ed448 algorithms;
    kept for verifying existing tokens.

    """

    private_key_class = (ed25519.Ed25519PrivateKey, ed448.Ed448PrivateKey)
    public_key_class = (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)

    name = "EdDSA"
    description = __doc__

    @classmethod
    @override
    def with_random_key(cls) -> Self:
        return cls(ed25519.Ed25519PrivateKey.generate())

    @override
    def sign(self, data: bytes | SupportsBytes) -> BinaPy:
        if not isinstance(data, bytes):
            data = bytes(data)

        with self.private_key_required() as key:
            return BinaPy(key.sign(data))

    @override
    def verify(self, data: bytes | SupportsBytes, signature: bytes | SupportsBytes) -> bool:
        if not isinstance(data, bytes):
            data = bytes(data)
        if not isinstance(signature, bytes):
            signature = bytes(signature)

        with self.public_key_required() as key:
            try:
                key.verify(signature, data)
            except exceptions.InvalidSignature:
                return False
            else:
                return True


class Ed25519Dsa(EdDsa):
    """EdDSA signature algorithm with Ed25519 curve (fully-specified alg 'Ed25519', RFC 9864)."""

    name = "Ed25519"
    description = __doc__
    hashing_alg = hashes.SHA256()

    private_key_class = ed25519.Ed25519PrivateKey  # type: ignore[assignment]
    public_key_class = ed25519.Ed25519PublicKey  # type: ignore[assignment]

    @classmethod
    @override
    def with_random_key(cls) -> Self:
        return cls(ed25519.Ed25519PrivateKey.generate())


class Ed448Dsa(EdDsa):
    """EdDSA signature algorithm with Ed448 curve (fully-specified alg 'Ed448', RFC 9864)."""

    name = "Ed448"
    description = __doc__
    hashing_alg = hashes.SHAKE256(114)

    private_key_class = ed448.Ed448PrivateKey  # type: ignore[assignment]
    public_key_class = ed448.Ed448PublicKey  # type: ignore[assignment]

    @classmethod
    @override
    def with_random_key(cls) -> Self:
        return cls(ed448.Ed448PrivateKey.generate())
