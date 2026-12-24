"""This module implements [Json Web Key RFC7517](https://tools.ietf.org/html/rfc7517)."""

from __future__ import annotations

from .akp import AKPJwk
from .alg import (
    ExpectedAlgRequired,
    MismatchingAlg,
    UnsupportedAlg,
    select_alg_class,
    select_alg_classes,
)
from .base import Jwk
from .ec import ECJwk, UnsupportedEllipticCurve
from .exceptions import (
    InvalidJwk,
    InvalidParameter,
    MissingParameter,
    ParameterError,
    UnsupportedKeyType,
    UnsupportedThumbprintHashAlg,
)
from .helpers import to_jwk
from .jwks import JwkSet, NoKeyFoundWithThisKid
from .oct import SymmetricJwk
from .okp import OKPJwk, UnsupportedOKPCurve
from .remote import JwksFetchError, RemoteJwkSet
from .rsa import RSAJwk

__all__ = [
    "AKPJwk",
    "ECJwk",
    "ExpectedAlgRequired",
    "InvalidJwk",
    "InvalidParameter",
    "Jwk",
    "JwkSet",
    "JwksFetchError",
    "MismatchingAlg",
    "MissingParameter",
    "NoKeyFoundWithThisKid",
    "OKPJwk",
    "ParameterError",
    "RSAJwk",
    "RemoteJwkSet",
    "SymmetricJwk",
    "UnsupportedAlg",
    "UnsupportedEllipticCurve",
    "UnsupportedKeyType",
    "UnsupportedOKPCurve",
    "UnsupportedThumbprintHashAlg",
    "select_alg_class",
    "select_alg_classes",
    "to_jwk",
]
