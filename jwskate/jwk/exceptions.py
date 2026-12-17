"""This module contains custom exceptions for JWK handling."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from jwskate.exceptions import JwskateError

if TYPE_CHECKING:
    from .base import Jwk


class UnsupportedKeyType(JwskateError):
    """Raised when an unsupported Key Type is requested."""


class InvalidJwk(JwskateError):
    """Raised when an invalid JWK is encountered."""


class ParameterError(JwskateError):
    """Raised when a missing, invalid or unexpected parameter is found in a Jwk."""

    def __init__(self, message: str, jwk: Jwk, param: str, value: Any = None) -> None:
        super().__init__(message)
        self.jwk = jwk
        self.param = param
        self.value = value


class MissingParameter(ParameterError, AttributeError):
    """Raised when trying to access a missing parameter in a Jwk."""

    def __init__(self, jwk: Jwk, param: str) -> None:
        super().__init__(f"Parameter '{param}' is missing from this Jwk.", jwk, param)


class InvalidParameter(ParameterError):
    """Raised when a parameter with an unexpected type is found in a Jwk."""


class UnsupportedThumbprintHashAlg(JwskateError):
    """Raised when an unsupported hash algorithm is requested for a key thumbprint."""
