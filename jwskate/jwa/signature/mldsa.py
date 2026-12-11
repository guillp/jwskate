"""This module implements the ML-DSA signature algorithms defined in [RFC9964].

ML-DSA (Module-Lattice-Based Digital Signature Algorithm) is the post-quantum
signature scheme standardized by NIST in FIPS 204. RFC9964 registers the
ML-DSA-44, ML-DSA-65 and ML-DSA-87 parameter sets for use in JOSE.

[RFC9964]: https://www.rfc-editor.org/rfc/rfc9964

"""

from __future__ import annotations

from typing import SupportsBytes

from binapy import BinaPy
from cryptography import exceptions
from cryptography.hazmat.primitives.asymmetric import mldsa
from typing_extensions import Self, override

from jwskate.jwa.base import BaseAsymmetricAlg, BaseSignatureAlg

MLDSAPrivateKey = mldsa.MLDSA44PrivateKey | mldsa.MLDSA65PrivateKey | mldsa.MLDSA87PrivateKey
MLDSAPublicKey = mldsa.MLDSA44PublicKey | mldsa.MLDSA65PublicKey | mldsa.MLDSA87PublicKey


class BaseMLDSASigAlg(BaseAsymmetricAlg[MLDSAPrivateKey, MLDSAPublicKey], BaseSignatureAlg):
    """Base class for ML-DSA signature algorithms (RFC9964)."""

    description = __doc__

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


class MLDSA44(BaseMLDSASigAlg):
    """ML-DSA-44 signature algorithm (RFC9964), NIST security level 2."""

    name = "ML-DSA-44"

    private_key_class = mldsa.MLDSA44PrivateKey
    public_key_class = mldsa.MLDSA44PublicKey

    @classmethod
    @override
    def with_random_key(cls) -> Self:
        return cls(mldsa.MLDSA44PrivateKey.generate())


class MLDSA65(BaseMLDSASigAlg):
    """ML-DSA-65 signature algorithm (RFC9964), NIST security level 3."""

    name = "ML-DSA-65"

    private_key_class = mldsa.MLDSA65PrivateKey
    public_key_class = mldsa.MLDSA65PublicKey

    @classmethod
    @override
    def with_random_key(cls) -> Self:
        return cls(mldsa.MLDSA65PrivateKey.generate())


class MLDSA87(BaseMLDSASigAlg):
    """ML-DSA-87 signature algorithm (RFC9964), NIST security level 5."""

    name = "ML-DSA-87"

    private_key_class = mldsa.MLDSA87PrivateKey
    public_key_class = mldsa.MLDSA87PublicKey

    @classmethod
    @override
    def with_random_key(cls) -> Self:
        return cls(mldsa.MLDSA87PrivateKey.generate())
