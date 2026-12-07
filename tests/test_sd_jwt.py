"""Tests for the SD-JWT (Selective Disclosure JWT, RFC9901) support."""

from __future__ import annotations

from datetime import datetime, timezone

import freezegun
import pytest
from binapy import BinaPy

from jwskate import (
    ExpiredJwt,
    InvalidClaim,
    InvalidDisclosure,
    InvalidSdJwt,
    InvalidSignature,
    Jwk,
    Jwt,
    MaximumTokenSizeExceeded,
    SdJwt,
    SdJwtSigner,
    SdJwtVerifier,
    SignedJwt,
)

# Test vectors from RFC9901 sections 4.2.1, 4.2.2 and 4.2.3:
# the Disclosure for ["_26bc4LT-ac6q2KI6cBW5es", "family_name", "Möbius"]
RFC9901_OBJECT_DISCLOSURE = "WyJfMjZiYzRMVC1hYzZxMktJNmNCVzVlcyIsICJmYW1pbHlfbmFtZSIsICJNw7ZiaXVzIl0"
RFC9901_OBJECT_DIGEST = "X9yH0Ajrdm1Oij4tWso9UzzKJvPoDxwmuEcO3XAdRC0"
# the Disclosure for ["lklxF5jMYlGTPUovMNIvCA", "FR"]
RFC9901_ARRAY_DISCLOSURE = "WyJsa2x4RjVqTVlsR1RQVW92TU5JdkNBIiwgIkZSIl0"
RFC9901_ARRAY_DIGEST = "w0I8EKcdCtUPkGCNUrfwVp2xEgNjtoIDlOxc9-PlOhs"


def decode_disclosure(disclosure: str) -> list:  # noqa: ANN401
    """Decode a Disclosure string to its JSON array content."""
    return BinaPy(disclosure).decode_from("b64u").parse_from("json")


def test_rfc9901_object_property_disclosure() -> None:
    """Verify the RFC9901 section 4.2.3 example digest for an object property Disclosure."""
    issuer_jwk = Jwk.generate(alg="ES256")
    jwt = Jwt.sign(
        {"_sd": [RFC9901_OBJECT_DIGEST], "_sd_alg": "sha-256"},
        issuer_jwk,
        typ="sd-jwt",
    )
    sdjwt = SdJwt(f"{jwt}~{RFC9901_OBJECT_DISCLOSURE}~")

    assert sdjwt.disclosures == [RFC9901_OBJECT_DISCLOSURE]
    assert sdjwt.jwt.claims["_sd"] == [RFC9901_OBJECT_DIGEST]

    verified = sdjwt.verify(issuer_jwk.public_jwk())
    assert verified is sdjwt
    assert verified.claims == {"family_name": "Möbius"}


def test_rfc9901_array_element_disclosure() -> None:
    """Verify the RFC9901 section 4.2.4.2 example digest for an array element Disclosure."""
    issuer_jwk = Jwk.generate(alg="ES256")
    jwt = Jwt.sign(
        {"nationalities": ["DE", {"...": RFC9901_ARRAY_DIGEST}, "US"], "_sd_alg": "sha-256"},
        issuer_jwk,
        typ="sd-jwt",
    )

    # with the Disclosure, the array element is revealed
    sdjwt = SdJwt(f"{jwt}~{RFC9901_ARRAY_DISCLOSURE}~")
    assert sdjwt.verify(issuer_jwk.public_jwk()).claims == {"nationalities": ["DE", "FR", "US"]}

    # without the Disclosure, the array element is omitted from the processed claims
    sdjwt_no_disclosure = SdJwt(f"{jwt}~")
    assert sdjwt_no_disclosure.verify(issuer_jwk.public_jwk()).claims == {"nationalities": ["DE", "US"]}


def test_sign_and_verify_roundtrip() -> None:
    issuer_jwk = Jwk.generate(alg="ES256").with_kid_thumbprint()
    claims = {
        "iss": "https://issuer.example.com",
        "sub": "user_42",
        "given_name": "John",
        "family_name": "Doe",
        "email": "john.doe@example.com",
    }

    sdjwt = SdJwt.sign(claims, issuer_jwk, selective_claims=["given_name", "family_name", "email"])

    # the serialized form is the JWT followed by tilde-separated Disclosures and a trailing tilde
    serialized = str(sdjwt)
    assert serialized.endswith("~")
    parts = serialized.split("~")
    assert len(parts) == 2 + 3 + 1

    # the underlying JWT is a regular signed JWT, typed as sd-jwt
    assert isinstance(sdjwt.jwt, SignedJwt)
    assert sdjwt.jwt.typ == "sd-jwt"
    assert sdjwt.jwt.alg == "ES256"
    assert sdjwt.jwt.kid == issuer_jwk.kid

    # selective claims are replaced by digests in the signed payload, and _sd_alg is set
    raw_claims = sdjwt.jwt.claims
    assert raw_claims["iss"] == "https://issuer.example.com"
    assert raw_claims["sub"] == "user_42"
    assert raw_claims["_sd_alg"] == "sha-256"
    assert "given_name" not in raw_claims
    assert "family_name" not in raw_claims
    assert "email" not in raw_claims
    assert len(raw_claims["_sd"]) == 3

    # each Disclosure matches one digest
    for disclosure in sdjwt.disclosures:
        salt, claim_name, claim_value = decode_disclosure(disclosure)
        assert isinstance(salt, str) and len(salt) >= 16
        assert claim_name in {"given_name", "family_name", "email"}
        assert claim_value == claims[claim_name]

    # verifying with the public key resolves all disclosed claims
    verified = sdjwt.verify(issuer_jwk.public_jwk())
    assert verified is sdjwt
    assert verified.claims == claims

    # verifying with the wrong key fails
    with pytest.raises(InvalidSignature):
        sdjwt.verify(Jwk.generate(alg="ES256").public_jwk())


def test_present_subset_of_disclosures() -> None:
    issuer_jwk = Jwk.generate(alg="ES256")
    claims = {"sub": "user_42", "given_name": "John", "family_name": "Doe", "birthdate": "1940-01-01"}
    sdjwt = SdJwt.sign(claims, issuer_jwk, selective_claims=["given_name", "family_name", "birthdate"])

    by_claim_name = {decode_disclosure(d)[1]: d for d in sdjwt.disclosures}

    # the Holder can present only a subset of the Disclosures
    presentation = sdjwt.present([by_claim_name["given_name"]])
    assert presentation.disclosures == [by_claim_name["given_name"]]
    verified = presentation.verify(issuer_jwk.public_jwk())
    assert verified.claims == {"sub": "user_42", "given_name": "John"}

    # presenting no Disclosure at all is valid
    empty_presentation = sdjwt.present([])
    assert str(empty_presentation).endswith("~")
    assert empty_presentation.verify(issuer_jwk.public_jwk()).claims == {"sub": "user_42"}

    # presenting a Disclosure that was not part of the issued SD-JWT is rejected
    with pytest.raises(InvalidDisclosure):
        sdjwt.present([RFC9901_OBJECT_DISCLOSURE])


def test_selective_claim_must_exist() -> None:
    issuer_jwk = Jwk.generate(alg="ES256")
    with pytest.raises(ValueError, match="not found"):
        SdJwt.sign({"sub": "user_42"}, issuer_jwk, selective_claims=["given_name"])


def test_sd_jwt_equality() -> None:
    issuer_jwk = Jwk.generate(alg="ES256")
    sdjwt = SdJwt.sign({"sub": "user_42", "given_name": "John"}, issuer_jwk, selective_claims=["given_name"])
    assert sdjwt == SdJwt(str(sdjwt))
    assert sdjwt == str(sdjwt)
    assert sdjwt == str(sdjwt).encode()
    assert bytes(sdjwt) == str(sdjwt).encode()
    assert sdjwt != 1
    assert sdjwt != str(sdjwt) + "extra~"


def test_invalid_serialization() -> None:
    issuer_jwk = Jwk.generate(alg="ES256")
    jwt = Jwt.sign({"sub": "user_42"}, issuer_jwk, typ="sd-jwt")

    with pytest.raises(InvalidSdJwt):
        SdJwt("garbage")

    # a plain JWT without the trailing tilde is not an SD-JWT
    with pytest.raises(InvalidSdJwt):
        SdJwt(str(jwt))

    # a non-empty last part would be a Key Binding JWT, which is not supported
    with pytest.raises(InvalidSdJwt):
        SdJwt(f"{jwt}~{RFC9901_OBJECT_DISCLOSURE}~{jwt}")

    # invalid base64url in a Disclosure
    with pytest.raises(InvalidSdJwt):
        SdJwt(f"{jwt}~!!!not-base64!!!~")

    # Disclosure that is not a JSON array
    with pytest.raises(InvalidSdJwt):
        SdJwt(f"{jwt}~{BinaPy.serialize_to('json', {'foo': 'bar'}).to('b64u').ascii()}~")


def test_invalid_disclosures_on_verify() -> None:
    issuer_jwk = Jwk.generate(alg="ES256")
    jwt = Jwt.sign(
        {"_sd": [RFC9901_OBJECT_DIGEST], "_sd_alg": "sha-256"},
        issuer_jwk,
        typ="sd-jwt",
    )
    public_jwk = issuer_jwk.public_jwk()

    # a Disclosure whose digest is not in the SD-JWT is rejected
    with pytest.raises(InvalidDisclosure):
        SdJwt(f"{jwt}~{RFC9901_ARRAY_DISCLOSURE}~").verify(public_jwk)

    # a tampered Disclosure is rejected
    tampered = RFC9901_OBJECT_DISCLOSURE[:-2] + ("AA" if not RFC9901_OBJECT_DISCLOSURE.endswith("AA") else "BB")
    with pytest.raises(InvalidDisclosure):
        SdJwt(f"{jwt}~{tampered}~").verify(public_jwk)

    # the same Disclosure sent twice is rejected
    with pytest.raises(InvalidDisclosure):
        SdJwt(f"{jwt}~{RFC9901_OBJECT_DISCLOSURE}~{RFC9901_OBJECT_DISCLOSURE}~").verify(public_jwk)

    # a Disclosure with an invalid structure (missing claim name) is rejected
    bad_structure = BinaPy.serialize_to("json", ["somesalt", "only_two_elements"]).to("b64u").ascii()
    with pytest.raises(InvalidDisclosure):
        SdJwt(f"{jwt}~{bad_structure}~").verify(public_jwk)

    # an unsupported _sd_alg is rejected
    jwt_md5 = Jwt.sign({"_sd": [RFC9901_OBJECT_DIGEST], "_sd_alg": "md5"}, issuer_jwk, typ="sd-jwt")
    with pytest.raises(InvalidSdJwt):
        SdJwt(f"{jwt_md5}~{RFC9901_OBJECT_DISCLOSURE}~").verify(public_jwk)


def test_duplicate_digest_in_payload() -> None:
    """The same digest MUST NOT appear more than once in the SD-JWT (RFC9901 section 4.1)."""
    from jwskate import Jwt

    issuer_jwk = Jwk.generate(alg="ES256")
    jwt = Jwt.sign(
        {"_sd": [RFC9901_OBJECT_DIGEST, RFC9901_OBJECT_DIGEST], "_sd_alg": "sha-256"},
        issuer_jwk,
        typ="sd-jwt",
    )
    with pytest.raises(InvalidSdJwt):
        SdJwt(f"{jwt}~{RFC9901_OBJECT_DISCLOSURE}~").verify(issuer_jwk.public_jwk())


def test_large_sd_jwt() -> None:
    issuer_jwk = Jwk.generate(alg="ES256")
    big_claims = {f"claim{i}": f"value{i}" for i in range(16_000)}
    jwt = Jwt.sign(big_claims, issuer_jwk, typ="sd-jwt")
    with pytest.raises(MaximumTokenSizeExceeded, match="is abnormally big"):
        SdJwt(f"{jwt}~")
    assert isinstance(SdJwt(f"{jwt}~", max_size=0), SdJwt)


@freezegun.freeze_time()
def test_sd_jwt_signer_and_verifier(issuer: str) -> None:
    audience = "some_audience"
    signer = SdJwtSigner.with_random_key(issuer=issuer, alg="ES256")
    now = datetime.now(timezone.utc)

    sdjwt = signer.sign(
        subject="some_id",
        audience=audience,
        extra_claims={"foo": "bar", "secret": "s3cr3t"},
        selective_claims=["secret"],
    )
    assert isinstance(sdjwt, SdJwt)
    assert sdjwt.jwt.subject == "some_id"
    assert sdjwt.jwt.audiences == [audience]
    assert sdjwt.jwt.iat == int(now.timestamp())
    assert sdjwt.jwt.expires_at is not None
    assert sdjwt.jwt.expires_at > now
    assert sdjwt.jwt.typ == "sd-jwt"

    # issued SD-JWT contains all claims once verified with all Disclosures
    assert sdjwt.verify(signer.jwk.public_jwk()).claims["secret"] == "s3cr3t"
    assert sdjwt.claims["foo"] == "bar"

    verifier = signer.verifier(audience=audience)

    @verifier.custom_verifier
    def foobar_verifier(j: SdJwt) -> None:
        if j.claims.get("foo") != "bar":
            raise ValueError("This SD-JWT is not FooBar compliant!")  # noqa: EM101, TRY003

    verifier.verify(sdjwt)

    # a presentation without the "secret" Disclosure still verifies, but doesn't reveal it
    presentation = sdjwt.present([d for d in sdjwt.disclosures if decode_disclosure(d)[1] != "secret"])
    verifier.verify(presentation)
    assert "secret" not in presentation.claims

    with pytest.raises(InvalidClaim, match="Invalid value for claim 'aud'"):
        verifier.verify(
            signer.sign(
                subject="some_id",
                audience="wrong_audience",
                extra_claims={"foo": "bar"},
            )
        )

    with pytest.raises(InvalidClaim, match="Invalid value for claim 'iss'"):
        verifier.verify(
            SdJwt.sign(
                {
                    "iss": "https://wrong.issuer.local",
                    "aud": audience,
                    "iat": int(now.timestamp()),
                    "exp": int(now.timestamp()) + 60,
                    "sub": "some_id",
                },
                signer.jwk,
            )
        )

    with pytest.raises(ExpiredJwt):
        verifier.verify(
            signer.sign(
                subject="some_id",
                audience=audience,
                extra_claims={"foo": "bar"},
                lifetime=-60,
            )
        )

    with pytest.raises(InvalidSignature):
        verifier.verify(str(sdjwt)[:-20] + "AAAAAAAAAAAAAAAAAAAA")

    @verifier.custom_verifier
    def failing_verifier(j: SdJwt) -> None:
        raise ValueError("This token will never be valid")  # noqa: EM101, TRY003

    with pytest.raises(ValueError):
        verifier.verify(sdjwt)


def test_sd_jwt_verifier_accepts_string(issuer: str) -> None:
    signer = SdJwtSigner.with_random_key(issuer=issuer, alg="ES256")
    sdjwt = signer.sign(subject="some_id", audience="myapp", selective_claims=[])
    verifier = SdJwtVerifier(
        signer.jwk.public_jwk().as_jwks(),
        issuer=issuer,
        audience="myapp",
        alg="ES256",
    )
    verifier.verify(str(sdjwt))
    verifier.verify(sdjwt)
