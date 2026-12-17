"""This module implements the JWE JSON flat and general formats."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from functools import cached_property
from typing import TYPE_CHECKING, Any, SupportsBytes

from binapy import BinaPy
from cryptography.hazmat.primitives.keywrap import InvalidUnwrap

from jwskate.jwa import MismatchingAuthTag
from jwskate.jwk import Jwk, JwkSet, NoKeyFoundWithThisKid, SymmetricJwk, to_jwk
from jwskate.jwk.alg import MismatchingAlg, select_alg_class, select_alg_classes
from jwskate.token import BaseJsonDict

from .compact import InvalidJwe, JweCompact

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable

    from jwskate.jwt import SignedJwt


@dataclass(frozen=True)
class _Recipient:
    key: Any
    alg: str | None = None
    header: Mapping[str, Any] | None = None


@dataclass(frozen=True)
class _EncryptionContext:
    protected: dict[str, Any]
    shared_unprotected: dict[str, Any]
    enc: str
    cek: bytes
    flat: bool
    multiple: bool


def _invalid(message: str, token: Any = None) -> InvalidJwe:
    return InvalidJwe(message, token)


def _merge_headers(
    *headers: Mapping[str, Any] | None,
    token: Any = None,
) -> dict[str, Any]:
    merged: dict[str, Any] = {}
    for header in headers:
        if header is None:
            continue
        if not isinstance(header, Mapping):
            msg = "JWE headers must be JSON objects."
            if token is not None:
                raise _invalid(msg, token)
            raise TypeError(msg)
        duplicate = merged.keys() & header.keys()
        if duplicate:
            names = ", ".join(sorted(duplicate))
            msg = f"Duplicate JWE header parameter(s): {names}."
            if token is not None:
                raise _invalid(msg, token)
            raise ValueError(msg)
        merged.update(header)
    return merged


def _assign_header(headers: dict[str, Any], name: str, value: Any) -> None:
    if name in headers and headers[name] != value:
        msg = f"Conflicting values for JWE header parameter '{name}'."
        raise ValueError(msg)
    headers[name] = value


def _decode_member(token: Mapping[str, Any], name: str, *, required: bool = True) -> BinaPy:
    value = token.get(name)
    if value is None:
        if required:
            msg = f"This JWE JSON does not contain a '{name}' member."
            raise _invalid(msg, token)
        return BinaPy(b"")
    try:
        return BinaPy(value).decode_from("b64u")
    except (TypeError, ValueError) as exc:
        msg = f"The '{name}' member must be Base64URL-encoded binary data."
        raise _invalid(msg, token) from exc


def _protected_headers(token: Mapping[str, Any]) -> dict[str, Any]:
    protected = token.get("protected")
    if protected is None:
        return {}
    try:
        headers = BinaPy(protected).decode_from("b64u").parse_from("json")
    except (TypeError, ValueError) as exc:
        msg = "The 'protected' member must be a Base64URL-encoded JSON object."
        raise _invalid(msg, token) from exc
    if not isinstance(headers, dict):
        msg = "The 'protected' member must contain a JSON object."
        raise _invalid(msg, token)
    return headers


def _header_object(token: Mapping[str, Any], name: str) -> dict[str, Any]:
    header = token.get(name)
    if header is None:
        return {}
    if not isinstance(header, Mapping):
        msg = f"The '{name}' member must contain a JSON object."
        raise _invalid(msg, token)
    return dict(header)


def _aad_from_content(content: Mapping[str, Any], token: Any = None) -> bytes:
    protected = content.get("protected", "")
    aad = content.get("aad")
    if not isinstance(protected, str) or (aad is not None and not isinstance(aad, str)):
        msg = "The 'protected' and 'aad' members must be Base64URL-encoded strings."
        raise _invalid(msg, token)
    try:
        value: bytes = protected.encode("ascii")
        if aad is not None:
            value += b"." + aad.encode("ascii")
    except UnicodeEncodeError as exc:
        msg = "The 'protected' and 'aad' members must be Base64URL-encoded strings."
        raise _invalid(msg, token) from exc
    return value


_RECIPIENT_WITH_ALG_SIZE = 2
_RECIPIENT_WITH_HEADER_SIZE = 3
_PreparedRecipient = tuple[_Recipient, Jwk, str, dict[str, Any]]


def _parse_recipient(parameters: Any) -> _Recipient:
    if isinstance(parameters, tuple):
        if len(parameters) == _RECIPIENT_WITH_ALG_SIZE:
            key, alg = parameters
            return _Recipient(key=key, alg=alg)
        if len(parameters) == _RECIPIENT_WITH_HEADER_SIZE:
            key, alg, header = parameters
            return _Recipient(key=key, alg=alg, header=header)
        msg = "Recipient parameters must be a key, a (key, alg) tuple, or a (key, alg, header) tuple."
        raise TypeError(msg)
    return _Recipient(key=parameters)


def _prepare_recipients(
    recipients: list[_Recipient],
    protected: dict[str, Any],
    *,
    flat: bool,
) -> list[_PreparedRecipient]:
    prepared: list[_PreparedRecipient] = []
    for recipient in recipients:
        key = to_jwk(recipient.key)
        alg = select_alg_class(key.KEY_MANAGEMENT_ALGORITHMS, jwk_alg=key.alg, alg=recipient.alg).name
        prepared.append((recipient, key, alg, dict(recipient.header or {})))

    algs = {alg for _, _, alg, _ in prepared}
    if flat or len(algs) == 1:
        _assign_header(protected, "alg", next(iter(algs)))

    for _, key, alg, recipient_header in prepared:
        if flat:
            if key.kid is not None:
                _assign_header(protected, "kid", key.kid)
        else:
            if key.kid is not None:
                _assign_header(recipient_header, "kid", key.kid)
            if len(algs) > 1:
                _assign_header(recipient_header, "alg", alg)
    return prepared


def _wrap_recipient(
    prepared: _PreparedRecipient,
    context: _EncryptionContext,
    content_cek: SymmetricJwk | None,
) -> tuple[SymmetricJwk, dict[str, Any]]:
    _, key, alg, recipient_header = prepared
    key_headers = _merge_headers(context.protected, context.shared_unprotected, recipient_header)
    derivation_headers = {name: value for name, value in key_headers.items() if name not in {"alg", "enc"}}
    recipient_cek, wrapped_cek, cek_headers = key.sender_key(
        enc=context.enc,
        alg=alg,
        cek=context.cek,
        **derivation_headers,
    )

    if context.multiple and not wrapped_cek:
        msg = "Direct key derivation algorithms cannot be used with multiple JWE JSON recipients."
        raise ValueError(msg)
    if content_cek is not None and recipient_cek.key != content_cek.key:
        msg = "All JWE JSON recipients must use the same Content Encryption Key."
        raise ValueError(msg)

    generated_header = context.protected if context.flat else recipient_header
    for name, value in cek_headers.items():
        _assign_header(generated_header, name, value)
    _merge_headers(context.protected, context.shared_unprotected, recipient_header)

    content: dict[str, Any] = {}
    if wrapped_cek:
        content["encrypted_key"] = wrapped_cek.to("b64u").ascii()
    if recipient_header:
        content["header"] = recipient_header
    return recipient_cek, content


def _encrypt_content(
    plaintext: bytes | SupportsBytes,
    cek: SymmetricJwk,
    context: _EncryptionContext,
    aad: bytes | SupportsBytes | None,
    iv: bytes | None,
) -> dict[str, Any]:
    content: dict[str, Any] = {
        "protected": BinaPy.serialize_to("json", context.protected).to("b64u").ascii(),
    }
    if context.shared_unprotected:
        content["unprotected"] = context.shared_unprotected
    if aad is not None:
        content["aad"] = BinaPy(aad).to("b64u").ascii()

    additional_authenticated_data = _aad_from_content(content)
    ciphertext, initialization_vector, authentication_tag = cek.encrypt(
        plaintext,
        aad=additional_authenticated_data,
        iv=iv,
        enc=context.enc,
    )
    content.update(
        iv=initialization_vector.to("b64u").ascii(),
        ciphertext=ciphertext.to("b64u").ascii(),
        tag=authentication_tag.to("b64u").ascii(),
    )
    return content


def _encrypt_json(
    plaintext: bytes | SupportsBytes,
    recipients: list[_Recipient],
    *,
    enc: str,
    extra_protected_headers: Mapping[str, Any] | None,
    unprotected_header: Mapping[str, Any] | None,
    aad: bytes | SupportsBytes | None,
    cek: bytes | None,
    iv: bytes | None,
    flat: bool,
) -> dict[str, Any]:
    if not recipients:
        msg = "At least one recipient is required."
        raise ValueError(msg)

    protected = dict(extra_protected_headers or {})
    _assign_header(protected, "enc", enc)
    prepared = _prepare_recipients(recipients, protected, flat=flat)
    context = _EncryptionContext(
        protected=protected,
        shared_unprotected=dict(unprotected_header or {}),
        enc=enc,
        cek=cek if cek is not None else SymmetricJwk.generate(alg=enc).key,
        flat=flat,
        multiple=len(prepared) > 1,
    )

    recipient_contents: list[dict[str, Any]] = []
    content_cek: SymmetricJwk | None = None
    for recipient in prepared:
        recipient_cek, recipient_content = _wrap_recipient(recipient, context, content_cek)
        if content_cek is None:
            content_cek = recipient_cek
        recipient_contents.append(recipient_content)

    if content_cek is None:
        raise AssertionError
    content = _encrypt_content(plaintext, content_cek, context, aad, iv)
    if flat:
        content.update(recipient_contents[0])
    else:
        content["recipients"] = recipient_contents
    return content


class _JweJson(BaseJsonDict):
    @cached_property
    def protected(self) -> dict[str, Any]:
        """The decoded protected header."""
        return _protected_headers(self)

    @cached_property
    def unprotected(self) -> dict[str, Any]:
        """The shared unprotected header."""
        return _header_object(self, "unprotected")

    @cached_property
    def initialization_vector(self) -> BinaPy:
        """The decoded initialization vector."""
        return _decode_member(self, "iv")

    @cached_property
    def ciphertext(self) -> BinaPy:
        """The decoded ciphertext."""
        return _decode_member(self, "ciphertext")

    @cached_property
    def authentication_tag(self) -> BinaPy:
        """The decoded authentication tag."""
        return _decode_member(self, "tag")

    @cached_property
    def external_aad(self) -> BinaPy:
        """The decoded external Additional Authenticated Data, or empty bytes."""
        return _decode_member(self, "aad", required=False)

    @cached_property
    def additional_authenticated_data(self) -> bytes:
        """The AAD constructed from the protected and external aad members."""
        return _aad_from_content(self, self)

    def _default_recipient_headers(self) -> dict[str, Any]:
        raise NotImplementedError

    @property
    def enc(self) -> str:
        """The content encryption algorithm identifier."""
        enc = self._default_recipient_headers().get("enc")
        if not isinstance(enc, str):
            msg = "This JWE does not have a valid 'enc' header."
            raise _invalid(msg, self)
        return enc

    @property
    def alg(self) -> str:
        """The key management algorithm identifier of the default recipient."""
        alg = self._default_recipient_headers().get("alg")
        if not isinstance(alg, str):
            msg = "This JWE does not have a valid 'alg' header."
            raise _invalid(msg, self)
        return alg

    def _decrypt_recipient(
        self,
        recipient: Mapping[str, Any],
        key: Jwk | JwkSet | Mapping[str, Any] | Any,
        *,
        alg: str | None,
        algs: Iterable[str] | None,
    ) -> BinaPy:
        headers = _merge_headers(self.protected, self.unprotected, _header_object(recipient, "header"), token=self)
        enc = headers.get("enc")
        recipient_alg = headers.get("alg")
        if not isinstance(enc, str) or not isinstance(recipient_alg, str):
            msg = "Each recipient must have valid 'alg' and 'enc' headers."
            raise _invalid(msg, self)

        if isinstance(key, JwkSet):
            kid = headers.get("kid")
            if not isinstance(kid, str):
                msg = "A 'kid' header is required when decrypting with a JwkSet."
                raise _invalid(msg, self)
            jwk = key.get_jwk_by_kid(kid)
        else:
            jwk = to_jwk(key)

        select_alg_classes(
            jwk.KEY_MANAGEMENT_ALGORITHMS,
            jwk_alg=recipient_alg,
            alg=alg,
            algs=algs,
            strict=True,
        )
        if jwk.alg is not None and jwk.alg != recipient_alg:
            raise MismatchingAlg(jwk.alg, recipient_alg)

        wrapped_cek = _decode_member(recipient, "encrypted_key", required=False)
        cek = jwk.recipient_key(wrapped_cek, **headers)
        return cek.decrypt(
            ciphertext=self.ciphertext,
            iv=self.initialization_vector,
            tag=self.authentication_tag,
            aad=self.additional_authenticated_data,
            enc=enc,
        )

    def _shared_content(self, *, excluded: set[str]) -> dict[str, Any]:
        return {name: value for name, value in self.items() if name not in excluded}

    def _compact(self, recipient: Mapping[str, Any]) -> JweCompact:
        if self.get("unprotected") is not None or self.get("aad") is not None or recipient.get("header") is not None:
            msg = "Compact JWE cannot represent shared unprotected headers, external AAD, or recipient headers."
            raise _invalid(msg, self)
        protected = self.get("protected")
        if protected is None:
            msg_0 = "Compact JWE requires a protected header."
            raise _invalid(msg_0, self)
        headers = _merge_headers(self.protected, token=self)
        if not isinstance(headers.get("alg"), str) or not isinstance(headers.get("enc"), str):
            msg_0 = "Compact JWE requires 'alg' and 'enc' in the protected header."
            raise _invalid(msg_0, self)
        wrapped_cek = _decode_member(recipient, "encrypted_key", required=False)
        value = b".".join(
            (
                protected.encode("ascii"),
                wrapped_cek.to("b64u"),
                self["iv"].encode("ascii"),
                self["ciphertext"].encode("ascii"),
                self["tag"].encode("ascii"),
            ),
        )
        return JweCompact(value)


class JweJsonFlat(_JweJson):
    """Represent a JWE with a single recipient in JSON flat serialization."""

    @classmethod
    def encrypt(
        cls,
        plaintext: bytes | SupportsBytes,
        key: Jwk | Mapping[str, Any] | Any,
        *,
        enc: str,
        alg: str | None = None,
        extra_protected_headers: Mapping[str, Any] | None = None,
        unprotected_header: Mapping[str, Any] | None = None,
        header: Mapping[str, Any] | None = None,
        aad: bytes | SupportsBytes | None = None,
        cek: bytes | None = None,
        iv: bytes | None = None,
    ) -> JweJsonFlat:
        """Encrypt a plaintext for one recipient using JSON flat serialization."""
        content = _encrypt_json(
            plaintext,
            [_Recipient(key=key, alg=alg, header=header)],
            enc=enc,
            extra_protected_headers=extra_protected_headers,
            unprotected_header=unprotected_header,
            aad=aad,
            cek=cek,
            iv=iv,
            flat=True,
        )
        return cls(content)

    @cached_property
    def header(self) -> dict[str, Any]:
        """The per-recipient unprotected header."""
        return _header_object(self, "header")

    @cached_property
    def encrypted_key(self) -> BinaPy:
        """The wrapped Content Encryption Key, or empty bytes for direct derivation."""
        return _decode_member(self, "encrypted_key", required=False)

    def _default_recipient_headers(self) -> dict[str, Any]:
        return _merge_headers(self.protected, self.unprotected, self.header, token=self)

    def decrypt(
        self,
        key: Jwk | JwkSet | Mapping[str, Any] | Any,
        *,
        alg: str | None = None,
        algs: Iterable[str] | None = None,
    ) -> BinaPy:
        """Decrypt the payload with the recipient key."""
        return self._decrypt_recipient(self, key, alg=alg, algs=algs)

    def decrypt_jwt(
        self,
        key: Jwk | JwkSet | Mapping[str, Any] | Any,
        *,
        alg: str | None = None,
        algs: Iterable[str] | None = None,
        max_size: int = 16 * 1024,
    ) -> SignedJwt:
        """Decrypt the payload and parse it as a signed JWT."""
        from jwskate.jwt import SignedJwt  # noqa: PLC0415

        return SignedJwt(self.decrypt(key, alg=alg, algs=algs), max_size=max_size)

    def generalize(self) -> JweJsonGeneral:
        """Convert this token to JSON general serialization."""
        content = self._shared_content(excluded={"header", "encrypted_key"})
        recipient: dict[str, Any] = {}
        if self.get("encrypted_key") is not None:
            recipient["encrypted_key"] = self["encrypted_key"]
        if self.get("header") is not None:
            recipient["header"] = self["header"]
        content["recipients"] = [recipient]
        return JweJsonGeneral(content)

    def compact(self) -> JweCompact:
        """Convert this token to compact serialization when representable."""
        return self._compact(self)


class JweJsonGeneral(_JweJson):
    """Represent a JWE with one or more recipients in JSON general serialization."""

    @classmethod
    def encrypt(
        cls,
        plaintext: bytes | SupportsBytes,
        *recipient_parameters: Any,
        enc: str,
        extra_protected_headers: Mapping[str, Any] | None = None,
        unprotected_header: Mapping[str, Any] | None = None,
        aad: bytes | SupportsBytes | None = None,
        cek: bytes | None = None,
        iv: bytes | None = None,
    ) -> JweJsonGeneral:
        """Encrypt a plaintext for multiple recipients using JSON general serialization.

        Each recipient can be a key, a `(key, alg)` tuple, or a `(key, alg, header)` tuple.
        """
        recipients = [_parse_recipient(parameters) for parameters in recipient_parameters]
        content = _encrypt_json(
            plaintext,
            recipients,
            enc=enc,
            extra_protected_headers=extra_protected_headers,
            unprotected_header=unprotected_header,
            aad=aad,
            cek=cek,
            iv=iv,
            flat=False,
        )
        return cls(content)

    @cached_property
    def recipients(self) -> list[Mapping[str, Any]]:
        """The recipient objects from this token."""
        recipients = self.get("recipients")
        if not isinstance(recipients, list) or not recipients:
            msg = "This JWE JSON does not contain a non-empty 'recipients' array."
            raise _invalid(msg, self)
        if not all(isinstance(recipient, Mapping) for recipient in recipients):
            msg = "Each JWE recipient must be a JSON object."
            raise _invalid(msg, self)
        return recipients

    def _default_recipient_headers(self) -> dict[str, Any]:
        recipient = self.recipients[0]
        return _merge_headers(self.protected, self.unprotected, _header_object(recipient, "header"), token=self)

    def _try_decrypt_recipient(
        self,
        recipient: Mapping[str, Any],
        key: Jwk | JwkSet | Mapping[str, Any] | Any,
        *,
        alg: str | None,
        algs: Iterable[str] | None,
    ) -> tuple[
        BinaPy | None, ValueError | InvalidUnwrap | NoKeyFoundWithThisKid | MismatchingAlg | MismatchingAuthTag | None
    ]:
        try:
            return self._decrypt_recipient(recipient, key, alg=alg, algs=algs), None
        except (ValueError, InvalidUnwrap, NoKeyFoundWithThisKid, MismatchingAlg, MismatchingAuthTag) as exc:
            return None, exc

    def decrypt(
        self,
        key: Jwk | JwkSet | Mapping[str, Any] | Any,
        *,
        alg: str | None = None,
        algs: Iterable[str] | None = None,
    ) -> BinaPy:
        """Try each recipient and decrypt with the first matching key."""
        last_error: ValueError | InvalidUnwrap | NoKeyFoundWithThisKid | MismatchingAlg | MismatchingAuthTag | None = (
            None
        )
        for recipient in self.recipients:
            plaintext, error = self._try_decrypt_recipient(recipient, key, alg=alg, algs=algs)
            if plaintext is not None:
                return plaintext
            last_error = error
        msg = "No recipient matched the provided decryption key."
        raise _invalid(msg, self) from last_error

    def decrypt_jwt(
        self,
        key: Jwk | JwkSet | Mapping[str, Any] | Any,
        *,
        alg: str | None = None,
        algs: Iterable[str] | None = None,
        max_size: int = 16 * 1024,
    ) -> SignedJwt:
        """Decrypt the payload and parse it as a signed JWT."""
        from jwskate.jwt import SignedJwt  # noqa: PLC0415

        return SignedJwt(self.decrypt(key, alg=alg, algs=algs), max_size=max_size)

    def flatten(
        self,
        recipient_chooser: Callable[[list[Mapping[str, Any]]], Mapping[str, Any]] = lambda recipients: recipients[0],
    ) -> JweJsonFlat:
        """Convert one recipient of this token to JSON flat serialization."""
        recipient = recipient_chooser(self.recipients)
        content = self._shared_content(excluded={"recipients"})
        if recipient.get("encrypted_key") is not None:
            content["encrypted_key"] = recipient["encrypted_key"]
        if recipient.get("header") is not None:
            content["header"] = recipient["header"]
        return JweJsonFlat(content)

    def compact(
        self,
        recipient_chooser: Callable[[list[Mapping[str, Any]]], Mapping[str, Any]] = lambda recipients: recipients[0],
    ) -> JweCompact:
        """Convert one recipient of this token to compact serialization when representable."""
        return self.flatten(recipient_chooser).compact()
