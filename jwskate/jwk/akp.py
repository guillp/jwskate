"""This module implements JWK representing Algorithm Key Pairs (AKP) from [RFC9964].

The AKP key type is a generic key type for algorithms such as ML-DSA. It requires
an `alg` parameter, a `pub` parameter with the public key, and, for private keys,
a `priv` parameter with the private key (for ML-DSA, the 32 bytes seed).

[RFC9964]: https://www.rfc-editor.org/rfc/rfc9964

"""

from __future__ import annotations

from functools import cached_property
from typing import TYPE_CHECKING, Any

from binapy import BinaPy
from cryptography.hazmat.primitives.asymmetric import mldsa
from typing_extensions import override

from jwskate import KeyTypes
from jwskate.jwa import MLDSA44, MLDSA65, MLDSA87, BaseSignatureAlg

from .alg import UnsupportedAlg
from .base import Jwk
from .exceptions import InvalidJwk
from .parameters import JwkParameter

if TYPE_CHECKING:
    from collections.abc import Mapping


class AKPJwk(Jwk):
    """Represent an Algorithm Key Pair (AKP) key in JWK format.

    AKP keys have Key Type `"AKP"`, as defined in RFC9964. Currently, only
    ML-DSA keys (ML-DSA-44, ML-DSA-65, ML-DSA-87) are supported.

    """

    KEY_TYPE = KeyTypes.AKP

    CRYPTOGRAPHY_PRIVATE_KEY_CLASSES = (
        mldsa.MLDSA44PrivateKey,
        mldsa.MLDSA65PrivateKey,
        mldsa.MLDSA87PrivateKey,
    )

    CRYPTOGRAPHY_PUBLIC_KEY_CLASSES = (
        mldsa.MLDSA44PublicKey,
        mldsa.MLDSA65PublicKey,
        mldsa.MLDSA87PublicKey,
    )

    PARAMS: Mapping[str, JwkParameter] = {
        "alg": JwkParameter(description="Algorithm", is_private=False, is_required=True, kind="name"),
        "pub": JwkParameter(description="Public Key", is_private=False, is_required=True, kind="b64u"),
        "priv": JwkParameter(description="Private Key (seed)", is_private=True, is_required=True, kind="b64u"),
    }

    SIGNATURE_ALGORITHMS: Mapping[str, type[BaseSignatureAlg]] = {alg.name: alg for alg in (MLDSA44, MLDSA65, MLDSA87)}

    ALG_KEY_CLASSES: Mapping[str, tuple[type[Any], type[Any]]] = {
        "ML-DSA-44": (mldsa.MLDSA44PrivateKey, mldsa.MLDSA44PublicKey),
        "ML-DSA-65": (mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey),
        "ML-DSA-87": (mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey),
    }

    PUBLIC_KEY_SIZES: Mapping[str, int] = {
        "ML-DSA-44": 1312,
        "ML-DSA-65": 1952,
        "ML-DSA-87": 2592,
    }

    PRIVATE_SEED_SIZE = 32

    @property
    @override
    def is_private(self) -> bool:
        return "priv" in self

    @override
    def _validate(self) -> None:
        alg = self.get("alg")
        if alg is not None:
            if alg not in self.ALG_KEY_CLASSES:
                raise UnsupportedAlg(alg, tuple(self.ALG_KEY_CLASSES))
            if "pub" in self and len(BinaPy(self.pub).decode_from("b64u")) != self.PUBLIC_KEY_SIZES[alg]:
                msg = f"Invalid 'pub' size for alg '{alg}': expected {self.PUBLIC_KEY_SIZES[alg]} bytes."
                raise InvalidJwk(msg)
            if "priv" in self and len(BinaPy(self.priv).decode_from("b64u")) != self.PRIVATE_SEED_SIZE:
                msg = f"Invalid 'priv' size for alg '{alg}': the ML-DSA seed must be {self.PRIVATE_SEED_SIZE} bytes."
                raise InvalidJwk(msg)
        super()._validate()

    @classmethod
    def get_alg_key_classes(cls, alg: str) -> tuple[type[Any], type[Any]]:
        """Get the `cryptography` key classes for a given AKP alg identifier.

        Args:
          alg: an alg identifier

        Returns:
            a tuple (private key class, public key class)

        Raises:
            UnsupportedAlg: if the alg is not supported

        """
        key_classes = cls.ALG_KEY_CLASSES.get(alg)
        if key_classes is None:
            raise UnsupportedAlg(alg, tuple(cls.ALG_KEY_CLASSES))
        return key_classes

    @cached_property
    def public_key(self) -> bytes:
        """Get the public key from this `Jwk`, from param `pub`, base64url-decoded."""
        return BinaPy(self.pub).decode_from("b64u")

    @cached_property
    def private_key(self) -> bytes:
        """Get the private key seed from this `Jwk`, from param `priv`, base64url-decoded."""
        return BinaPy(self.priv).decode_from("b64u")

    @classmethod
    @override
    def from_cryptography_key(cls, cryptography_key: Any, **kwargs: Any) -> AKPJwk:
        for alg, (priv_class, pub_class) in cls.ALG_KEY_CLASSES.items():
            if isinstance(cryptography_key, priv_class):
                return cls.private(
                    alg=alg,
                    pub=cryptography_key.public_key().public_bytes_raw(),
                    priv=cryptography_key.private_bytes_raw(),
                    **kwargs,
                )
            if isinstance(cryptography_key, pub_class):
                return cls.public(
                    alg=alg,
                    pub=cryptography_key.public_bytes_raw(),
                    **kwargs,
                )
        supported_key_types = ", ".join(
            key_class.__name__
            for priv_class, pub_class in cls.ALG_KEY_CLASSES.values()
            for key_class in (priv_class, pub_class)
        )
        msg = (
            f"Unsupported key type for AKP: {type(cryptography_key).__name__}. "
            f"Supported key types are: {supported_key_types}"
        )
        raise TypeError(msg)

    @override
    def _to_cryptography_key(self) -> Any:
        alg = self.get("alg")
        if alg is None:  # pragma: no cover
            msg = "Missing required 'alg' parameter."
            raise InvalidJwk(msg)
        priv_class, pub_class = self.get_alg_key_classes(alg)
        if self.is_private:
            return priv_class.from_seed_bytes(self.private_key)
        return pub_class.from_public_bytes(self.public_key)

    @classmethod
    def public(cls, *, alg: str, pub: bytes, **params: Any) -> AKPJwk:
        """Initialize a public `AKPJwk` based on the provided parameters.

        Args:
          alg: the algorithm identifier (e.g. 'ML-DSA-44')
          pub: the public key, as raw `bytes`
          **params: additional members to include in the `Jwk`

        Returns:
            the resulting `AKPJwk`

        """
        cls.get_alg_key_classes(alg)
        return cls(dict(kty=cls.KEY_TYPE, alg=alg, pub=BinaPy(pub).to("b64u").ascii(), **params))

    @classmethod
    def private(cls, *, alg: str, pub: bytes, priv: bytes, **params: Any) -> AKPJwk:
        """Initialize a private `AKPJwk` based on the provided parameters.

        Args:
          alg: the algorithm identifier (e.g. 'ML-DSA-44')
          pub: the public key, as raw `bytes`
          priv: the private key seed, as raw `bytes`
          **params: additional members to include in the `Jwk`

        Returns:
            the resulting `AKPJwk`

        """
        cls.get_alg_key_classes(alg)
        return cls(
            dict(
                kty=cls.KEY_TYPE,
                alg=alg,
                pub=BinaPy(pub).to("b64u").ascii(),
                priv=BinaPy(priv).to("b64u").ascii(),
                **params,
            ),
        )

    @classmethod
    @override
    def generate(cls, *, alg: str | None = None, **params: Any) -> AKPJwk:
        if alg is None:
            msg = "You must supply an Algorithm identifier (alg) in order to generate an AKPJwk."
            raise ValueError(msg)
        priv_class, _ = cls.get_alg_key_classes(alg)
        key = priv_class.generate()
        return cls.private(
            alg=alg,
            pub=key.public_key().public_bytes_raw(),
            priv=key.private_bytes_raw(),
            **params,
        )
