"""This module provides a mixin with serialization methods for Jwk keys.

It includes import/export methods for PEM, DER, X509 and PKCS12 formats.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Self, cast

from binapy import BinaPy
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.serialization import pkcs12
from typing_extensions import deprecated


class JwkSerializationMixin:
    """Mixin providing serialization methods for Jwk keys.

    This mixin expects the host class to provide:
    - a `from_cryptography_key()` classmethod
    - a `cryptography_key` attribute
    - an `is_private` property
    """

    if TYPE_CHECKING:
        cryptography_key: Any

        @property
        def is_private(self) -> bool:
            """Return whether this key is private."""
            ...

        @classmethod
        def from_cryptography_key(cls, cryptography_key: Any, **kwargs: Any) -> Self:
            """Build a JWK from a cryptography key."""
            ...

    @classmethod
    def from_pem(
        cls,
        pem: bytes | str,
        password: bytes | str | None = None,
        **kwargs: Any,
    ) -> Self:
        """Load a `Jwk` from a PEM encoded private or public key.

        Args:
          pem: the PEM encoded data to load
          password: the password to decrypt the PEM, if required. Should be bytes.
              If it is a string, it will be encoded with UTF-8.
          **kwargs: additional members to include in the `Jwk` (e.g. `kid`, `use`)

        Returns:
            a `Jwk` instance from the loaded key

        """
        pem = pem.encode() if isinstance(pem, str) else pem
        password = password.encode("UTF-8") if isinstance(password, str) else password

        cryptography_key: Any
        try:
            cryptography_key = serialization.load_pem_private_key(pem, password)
        except ValueError as private_exc:
            try:
                cryptography_key = serialization.load_pem_public_key(pem)

            except ValueError:
                msg = "The provided data is not a private or a public PEM encoded key."
                raise ValueError(msg) from private_exc
            if password is not None:
                msg = (
                    "A public key was loaded from PEM, while a password was provided for decryption. "
                    "Only private keys are encrypted using a password."
                )
                raise ValueError(msg) from None

        return cls.from_cryptography_key(cryptography_key, **kwargs)

    def to_pem(self, password: bytes | str | None = None) -> str:
        """Serialize this key to PEM format.

        For private keys, you can provide a password for encryption. This password should be `bytes`. A `str` is also
        accepted, and will be encoded to `bytes` using UTF-8 before it is used as encryption key.

        Args:
          password: password to use to encrypt the PEM.

        Returns:
            the PEM serialized key

        """
        password = password.encode("UTF-8") if isinstance(password, str) else password

        if self.is_private:
            encryption: serialization.KeySerializationEncryption
            encryption = serialization.BestAvailableEncryption(password) if password else serialization.NoEncryption()
            return cast(
                "bytes",
                self.cryptography_key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    encryption,
                ),
            ).decode()

        if password:
            msg = "Public keys cannot be encrypted when serialized."
            raise ValueError(msg)
        return cast(
            "bytes",
            self.cryptography_key.public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            ),
        ).decode()

    @classmethod
    def from_der(
        cls,
        der: bytes,
        password: bytes | str | None = None,
        **kwargs: Any,
    ) -> Self:
        """Load a `Jwk` from a DER encoded key."""
        password = password.encode("UTF-8") if isinstance(password, str) else password

        cryptography_key: Any
        try:
            cryptography_key = serialization.load_der_private_key(der, password)
        except ValueError as private_exc:
            try:
                cryptography_key = serialization.load_der_public_key(der)
            except ValueError:
                msg = "The provided data is not a private or a public DER encoded key."
                raise ValueError(msg) from private_exc
            if password is not None:
                msg = (
                    "A public key was loaded from DER, while a password was provided for decryption. "
                    "Only private keys are encrypted using a password."
                )
                raise ValueError(msg) from None

        return cls.from_cryptography_key(cryptography_key, **kwargs)

    def to_der(self, password: bytes | str | None = None) -> BinaPy:
        """Serialize this key to DER encoding.

        For private keys, you can provide a password for encryption. This password should be bytes. A `str` is also
        accepted, and will be encoded to `bytes` using UTF-8 before it is used as encryption key.

        Args:
          password: password to use to encrypt the PEM. Should be bytes.
            If it is a string, it will be encoded to bytes with UTF-8.

        Returns:
            the DER serialized key

        """
        password = password.encode("UTF-8") if isinstance(password, str) else password

        if self.is_private:
            encryption: serialization.KeySerializationEncryption
            encryption = serialization.BestAvailableEncryption(password) if password else serialization.NoEncryption()
            return BinaPy(
                self.cryptography_key.private_bytes(
                    serialization.Encoding.DER,
                    serialization.PrivateFormat.PKCS8,
                    encryption,
                ),
            )

        if password:
            msg = "Public keys cannot be encrypted when serialized."
            raise ValueError(msg)
        return BinaPy(
            self.cryptography_key.public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            ),
        )

    @classmethod
    def from_x509_cert(
        cls,
        cert: x509.Certificate,
        *,
        include_x5t: bool = False,
        include_x5t_s256: bool = False,
    ) -> Self:
        """Load a Public Key from a `cryptography` X509 `Certificate` instance.

        You may include the certificate thumbprint in the resulting `Jwk`:
        - set `include_x5t` to `True` to include a `x5t` parameter (hashed with SHA1)
        - set `include_x5t_s256` to `True` to include a `x5t#S256` parameter (hashed with SHA256)

        Args:
            cert: a `cryptography` `Certificate` instance
            include_x5t: if `True`, include a `x5t` parameter
            include_x5t_s256: if `True`, include a `x5t#256` parameter

        Returns:
            a `Jwk` instance initialized with the Certificate public key

        """
        extra = {}
        if include_x5t:
            extra["x5t"] = BinaPy(cert.fingerprint(hashes.SHA1())).to("b64u").ascii()  # noqa: S303
        if include_x5t_s256:
            extra["x5t#S256"] = BinaPy(cert.fingerprint(hashes.SHA256())).to("b64u").ascii()
        return cls.from_cryptography_key(cert.public_key(), **extra)

    @classmethod
    def from_x509_pem(cls, x509_pem: str | bytes, *, include_x5t: bool = False, include_x5t_s256: bool = False) -> Self:
        """Read the public key from a X509 certificate, PEM formatted."""
        if isinstance(x509_pem, str):
            x509_pem = x509_pem.encode()

        cert = x509.load_pem_x509_certificate(x509_pem)
        return cls.from_x509_cert(cert, include_x5t=include_x5t, include_x5t_s256=include_x5t_s256)

    @classmethod
    def from_x509_der(cls, x509_der: bytes, *, include_x5t: bool = False, include_x5t_s256: bool = False) -> Self:
        """Read the public key from a X509 certificate, DER formatted."""
        cert = x509.load_der_x509_certificate(x509_der)
        return cls.from_x509_cert(cert, include_x5t=include_x5t, include_x5t_s256=include_x5t_s256)

    @classmethod
    @deprecated("Use from_x509_pem() instead")
    def from_x509(cls, x509_pem: str | bytes) -> Self:
        """Deprecated.

        Use Jwk.from_x509_pem() instead.

        """
        return cls.from_x509_pem(x509_pem)

    @classmethod
    def from_pkcs12(cls, p12: bytes, password: bytes | str | None) -> Self:
        """Read a private key from a PKCS12 data, password-protected.

        PKCS12 typically contain a private key and one or more associated certificates.
        This will only read a single private key and return the matching `Jwk`.
        PKCS12 files are binary, and usually have a `.p12` or `.pfx` extension.

        PKCS12 files are typically protected with a password, which you must provide
        as parameter to this method. If you provide a password as a `str`, it will be
        encoded with UTF-8 before being used for decryption, just like OpenSSL>1.1.0
        expects. If your PKCS12 file and password were generated with OpenSSL<=1.1.0,
        you must provide the password as `bytes`, encoded with either 'ASCII' or 'ISO8859-1'

        See:
            https://www.openssl.org/docs/man3.0/man7/passphrase-encoding.html#:~:text=PKCS#12

        Args:
            p12: the raw PKCS12 binary data
            password: the decryption password, if any.

        Returns:
            A `Jwk` instance with the private key read from the PKCS12 data

        """
        if isinstance(password, str):
            password = password.encode("UTF-8")
        key, _, _ = pkcs12.load_key_and_certificates(p12, password)
        return cls.from_cryptography_key(key)
