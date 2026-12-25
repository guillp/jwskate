"""This module implements the JWE Compact format."""

from __future__ import annotations

import warnings
from functools import cached_property
from typing import TYPE_CHECKING, Any, SupportsBytes, cast

from binapy import BinaPy

from jwskate.exceptions import JwskateError
from jwskate.jwa import (
    BasePbes2,
    Pbes2_HS256_A128KW,
    Pbes2_HS384_A192KW,
    Pbes2_HS512_A256KW,
)
from jwskate.jwk import Jwk, JwkSet, SymmetricJwk, to_jwk
from jwskate.jwk.alg import MismatchingAlg, select_alg_class, select_alg_classes
from jwskate.token import BaseCompactToken

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

    from jwskate.jwt import SignedJwt

    from .json import JweJsonFlat, JweJsonGeneral


class InvalidJwe(JwskateError):
    """Raised when an invalid JWE token is parsed."""

    def __init__(self, message: str, token: Any) -> None:
        super().__init__(f"Invalid JWE: {message}")
        self.token = token


class JweCompact(BaseCompactToken):
    """Represents a JSON Web Encryption object, in compact representation, as defined in RFC7516.

    Args:
        value: the compact representation for this Jwe
        max_size: maximum allowed size for the JWE token, in bytes.
            Pass a negative or 0 value to disable this check.

    """

    PART_COUNT = 5
    """Number of parts in a compact JWE token, separated by dots."""

    MAX_P2C = 10_000_000
    """Maximum accepted PBES2 iteration count, as protection against denial-of-service
    with tokens using an unreasonable 'p2c' header."""

    MIN_RECOMMENDED_P2C = 1000
    """Minimum recommended PBES2 iteration count."""

    def __init__(self, value: bytes | str, max_size: int = 16 * 1024) -> None:
        super().__init__(value, max_size=max_size)

        parts = BinaPy(self.value).split(b".")
        if len(parts) != self.PART_COUNT:
            msg = """a JWE must contain:
    - a header,
    - an encrypted key (CEK),
    - an IV,
    - a ciphertext
    - an authentication tag
separated by dots.
There must be 4 dots in total."""
            raise InvalidJwe(msg, self)

        header, cek, iv, ciphertext, auth_tag = parts
        try:
            headers = header.decode_from("b64u").parse_from("json")
        except ValueError as exc:
            msg = "header part (before the first dot) must be a Base64URL-encoded JSON object."
            raise InvalidJwe(msg, self) from exc
        enc = headers.get("enc")
        if enc is None or not isinstance(enc, str):
            msg = "this JWE does not have a valid 'enc' header."
            raise InvalidJwe(msg, self)
        self.headers = headers
        self.additional_authenticated_data = header

        try:
            self.wrapped_cek = cek.decode_from("b64u")
        except ValueError as exc:
            msg = "CEK part (between first and second dots) must be a Base64URL-encoded binary data."
            raise InvalidJwe(msg, self) from exc

        try:
            self.initialization_vector = iv.decode_from("b64u")
        except ValueError as exc:
            msg = "IV part (between second and third dots) must be a Base64URL-encoded binary data."
            raise InvalidJwe(msg, self) from exc

        try:
            self.ciphertext = ciphertext.decode_from("b64u")
        except ValueError as exc:
            msg = "Ciphertext (between third and fourth dots) must be a Base64URL-encoded binary data."
            raise InvalidJwe(msg, self) from exc

        try:
            self.authentication_tag = BinaPy(auth_tag).decode_from("b64u")
        except ValueError as exc:
            msg = "Authentication Tag (after fourth and last dot) must be a Base64URL-encoded binary data."
            raise InvalidJwe(msg, self) from exc

    @classmethod
    def from_parts(
        cls,
        *,
        headers: Mapping[str, Any],
        cek: bytes,
        iv: bytes,
        ciphertext: bytes,
        tag: bytes,
        max_size: int = 16 * 1024,
    ) -> JweCompact:
        """Initialize a `JweCompact` from its different parts (header, cek, iv, ciphertext, tag).

        Args:
          headers: the headers (as a mapping of name: value)
          cek: the raw CEK
          iv: the raw IV
          ciphertext: the raw ciphertext
          tag: the authentication tag
          max_size: maximum allowed size for the JWE token, in bytes.
            Pass a negative or 0 value to disable this check.

        Returns:
            the initialized `JweCompact` instance

        """
        return cls(
            b".".join(
                (
                    BinaPy.serialize_to("json", headers).to("b64u"),
                    BinaPy(cek).to("b64u"),
                    BinaPy(iv).to("b64u"),
                    BinaPy(ciphertext).to("b64u"),
                    BinaPy(tag).to("b64u"),
                ),
            ),
            max_size=max_size,
        )

    @cached_property
    def enc(self) -> str:
        """Return the `enc` from the JWE header.

        The `enc` header contains the identifier of the CEK encryption algorithm.

        Returns:
            the enc value

        """
        return cast("str", self.get_header("enc"))
        # header has been checked at init time

    @classmethod
    def encrypt(
        cls,
        plaintext: bytes | SupportsBytes,
        key: Jwk | Mapping[str, Any] | Any,
        *,
        enc: str,
        alg: str | None = None,
        extra_headers: Mapping[str, Any] | None = None,
        cek: bytes | None = None,
        iv: bytes | None = None,
        epk: Jwk | None = None,
    ) -> JweCompact:
        """Encrypt an arbitrary plaintext into a `JweCompact`.

        Args:
          plaintext: the raw plaintext to encrypt
          key: the public or symmetric key to use for encryption
          enc: the encryption algorithm to use
          alg: the Key Management algorithm to use (defaults to the `alg` parameter of the `Jwk`, if present)
          extra_headers: additional headers to include in the generated token
          cek: the CEK to force use, for algorithms relying on a random CEK.
              Leave `None` to have a safe value generated automatically.
          iv: the IV to force use. Leave `None` to have a safe value generated automatically.
          epk: the EPK to force use. Leave `None` to have a safe value generated automatically.

        Returns:
            the generated JweCompact instance

        """
        extra_headers = extra_headers or {}
        key = to_jwk(key)
        alg = select_alg_class(key.KEY_MANAGEMENT_ALGORITHMS, jwk_alg=key.alg, alg=alg).name

        cek_jwk, wrapped_cek, cek_headers = key.sender_key(enc=enc, alg=alg, cek=cek, epk=epk, **extra_headers)

        headers = dict(extra_headers, **cek_headers, alg=alg, enc=enc)
        if key.kid is not None:
            headers["kid"] = key.kid

        aad = BinaPy.serialize_to("json", headers).to("b64u")

        ciphertext, iv, tag = cek_jwk.encrypt(plaintext, aad=aad, iv=iv, enc=enc)

        return cls.from_parts(headers=headers, cek=wrapped_cek, iv=iv, ciphertext=ciphertext, tag=tag)

    PBES2_ALGORITHMS: Mapping[str, type[BasePbes2]] = {
        alg.name: alg for alg in [Pbes2_HS256_A128KW, Pbes2_HS384_A192KW, Pbes2_HS512_A256KW]
    }

    def unwrap_cek(
        self,
        key: Jwk | JwkSet | Mapping[str, Any] | bytes | str | Any,
        alg: str | None = None,
        algs: Iterable[str] | None = None,
    ) -> SymmetricJwk:
        """Unwrap the CEK from this `Jwe` using the provided key.

        Args:
          key: the decryption key
          alg: allowed key management algorithm, if there is only 1
          algs: allowed key management algorithms, if there are several

        Returns:
            the unwrapped CEK

        Raises:
            MismatchingAlg: if the key has an `alg` parameter that is different from the `alg` used in this token.

        """
        jwk = key.get_jwk_by_kid(self.kid) if isinstance(key, JwkSet) else to_jwk(key)

        select_alg_classes(
            jwk.KEY_MANAGEMENT_ALGORITHMS,
            jwk_alg=self.alg,
            alg=alg,
            algs=algs,
            strict=True,
        )

        # A key with an 'alg' parameter must not be used with a different alg.
        # The alg selection in recipient_key() only warns on mismatch, so enforce it here.
        if jwk.alg is not None and jwk.alg != self.alg:
            raise MismatchingAlg(jwk.alg, self.alg)

        return jwk.recipient_key(self.wrapped_cek, **self.headers)

    def decrypt(
        self,
        key: Jwk | JwkSet | Mapping[str, Any] | Any,
        *,
        alg: str | None = None,
        algs: Iterable[str] | None = None,
    ) -> BinaPy:
        """Decrypt the payload from this JWE using a decryption key.

        Args:
          key: the decryption key
          alg: allowed key management algorithm, if there is only 1
          algs: allowed key management algorithms, if there are several

        Returns:
          the decrypted payload

        """
        cek_jwk = self.unwrap_cek(key, alg=alg, algs=algs)

        return cek_jwk.decrypt(
            ciphertext=self.ciphertext,
            iv=self.initialization_vector,
            tag=self.authentication_tag,
            aad=self.additional_authenticated_data,
            enc=self.enc,
        )

    def decrypt_jwt(
        self,
        key: Jwk | Mapping[str, Any] | Any,
        *,
        alg: str | None = None,
        algs: Iterable[str] | None = None,
        max_size: int = 16 * 1024,
    ) -> SignedJwt:
        """Convenience method to decrypt an inner JWT.

        Takes the same args as decrypt(), but returns a `SignedJwt`.

        Raises:
            InvalidJwt: if the content is not a syntactically valid signed JWT.

        """
        from jwskate.jwt import SignedJwt  # noqa: PLC0415

        raw = self.decrypt(key, alg=alg, algs=algs)
        return SignedJwt(raw, max_size=max_size)

    def flat_json(self, unprotected_header: Mapping[str, Any] | None = None) -> JweJsonFlat:
        """Create a JWE in JSON flat format based on this compact JWE.

        Args:
            unprotected_header: optional per-recipient unprotected header to include

        Returns:
            the resulting token

        """
        from .json import JweJsonFlat  # noqa: PLC0415

        protected, encrypted_key, iv, ciphertext, tag = self.value.split(b".")
        content: dict[str, Any] = {
            "protected": protected.decode("ascii"),
            "iv": iv.decode("ascii"),
            "ciphertext": ciphertext.decode("ascii"),
            "tag": tag.decode("ascii"),
        }
        if encrypted_key:
            content["encrypted_key"] = encrypted_key.decode("ascii")
        if unprotected_header is not None:
            content["header"] = dict(unprotected_header)
        return JweJsonFlat(content)

    def general_json(self, unprotected_header: Mapping[str, Any] | None = None) -> JweJsonGeneral:
        """Create a JWE in JSON general format based on this compact JWE.

        Args:
            unprotected_header: optional per-recipient unprotected header to include

        Returns:
            the resulting token

        """
        return self.flat_json(unprotected_header).generalize()

    @classmethod
    def encrypt_with_password(
        cls,
        plaintext: SupportsBytes | bytes,
        password: SupportsBytes | bytes | str,
        *,
        alg: str,
        enc: str,
        salt: bytes | None = None,
        count: int = 2000,
        cek: bytes | None = None,
        iv: bytes | None = None,
    ) -> JweCompact:
        """Encrypt a payload with a password and return the resulting JweCompact.

        This performs symmetric encryption using PBES2.

        Args:
          plaintext: the data to encrypt
          password: the password to use
          alg: the Key Management alg to use
          enc: the Payload Encryption alg to use
          salt: the salt to use. Leave `None` (default) to have `jwskate` generate a safe random value
          count: the number of PBES2 iterations (recommended minimum 1000)
          cek: the CEK to force use. Leave `None` (default) to have `jwskate` generate a safe random value
          iv: the IV to force use. Leave `None` (default) to have `jwskate` generate a safe random value

        Returns:
            the resulting JweCompact

        Raises:
            UnsupportedAlg: if the key management alg is not supported
            ValueError: if the `count` parameter is not a positive integer, is too large,
                or if the `salt` parameter is too short

        """
        keyalg = select_alg_class(cls.PBES2_ALGORITHMS, alg=alg)

        if cek is None:
            cek_jwk = SymmetricJwk.generate(alg=enc)
            cek = cek_jwk.key
        else:
            cek_jwk = SymmetricJwk.from_bytes(cek)

        wrapper = keyalg(password)
        if salt is None:
            salt = wrapper.generate_salt()
        elif len(salt) < BasePbes2.MIN_SALT_SIZE:
            msg = f"PBES2 salts must be at least {BasePbes2.MIN_SALT_SIZE} bytes long."
            raise ValueError(msg)

        if count < 1:
            msg = "PBES2 iteration count must be a positive integer, with a minimum recommended value of 1000."
            raise ValueError(msg)
        if count < cls.MIN_RECOMMENDED_P2C:
            warnings.warn("PBES2 iteration count should be > 1000.", stacklevel=2)
        if count > cls.MAX_P2C:
            msg = (
                f"PBES2 iteration count must be at most {cls.MAX_P2C}, as protection against "
                "denial-of-service. Tokens using a larger count are also rejected at decryption time."
            )
            raise ValueError(msg)

        wrapped_cek = wrapper.wrap_key(cek, salt=salt, count=count)

        headers = {"alg": alg, "enc": enc, "p2s": BinaPy(salt).to("b64u").ascii(), "p2c": count}
        aad = BinaPy.serialize_to("json", headers).to("b64u")
        ciphertext, iv, tag = cek_jwk.encrypt(plaintext=plaintext, aad=aad, enc=enc, iv=iv)

        return cls.from_parts(headers=headers, cek=wrapped_cek, iv=iv, ciphertext=ciphertext, tag=tag)

    def unwrap_cek_with_password(self, password: bytes | str, alg: str | None = None) -> SymmetricJwk:
        """Unwrap a CEK using a password. Works only for password-encrypted JWE Tokens.

        Args:
          password: the decryption password
          alg: the PBES2 alg to use

        Returns:
            the CEK, as a SymmetricJwk instance

        Raises:
            UnsupportedAlg: if the token key management algorithm is not supported
            InvalidJwe: if the token misses the PBES2-related headers, or if their values are invalid

        """
        keyalg = select_alg_class(
            self.PBES2_ALGORITHMS,
            jwk_alg=self.alg,
            alg=alg,
            strict=True,
        )

        p2s = self.headers.get("p2s")
        if p2s is None:
            msg = "a required 'p2s' header is missing."
            raise InvalidJwe(msg, self)
        salt = BinaPy(p2s).decode_from("b64u")
        if len(salt) < BasePbes2.MIN_SALT_SIZE:
            msg = f"the 'p2s' header is too short. PBES2 salts must be at least {BasePbes2.MIN_SALT_SIZE} bytes long."
            raise InvalidJwe(msg, self)
        p2c = self.headers.get("p2c")
        if p2c is None:
            msg = "a required 'p2c' header is missing."
            raise InvalidJwe(msg, self)
        if not isinstance(p2c, int) or p2c < 1:
            msg = "value for the 'p2c' header must be a positive integer."
            raise InvalidJwe(msg, self)
        if p2c > self.MAX_P2C:
            msg = (
                f"the 'p2c' header value ({p2c}) is too large. "
                f"At most {self.MAX_P2C} iterations are accepted, as protection against denial-of-service."
            )
            raise InvalidJwe(msg, self)

        wrapper = keyalg(password)
        cek = wrapper.unwrap_key(self.wrapped_cek, salt=salt, count=p2c)
        return SymmetricJwk.from_bytes(cek)

    def decrypt_with_password(self, password: bytes | str) -> bytes:
        """Decrypt this JWE with a password.

        This only works for tokens encrypted with a PBES2 based alg and a password.

        Args:
          password: the password to use

        Returns:
            the unencrypted payload

        """
        cek_jwk = self.unwrap_cek_with_password(password)
        return cek_jwk.decrypt(
            ciphertext=self.ciphertext,
            iv=self.initialization_vector,
            tag=self.authentication_tag,
            aad=self.additional_authenticated_data,
            enc=self.enc,
        )
