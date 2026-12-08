"""Tests for jwskate.jwk.akp submodule (RFC 9964 AKP key type)."""

from __future__ import annotations

import pytest
from binapy import BinaPy
from cryptography.hazmat.primitives.asymmetric import mldsa

from jwskate import AKPJwk, InvalidJwk, Jwk, JwsCompact, UnsupportedAlg

RFC9964_ZERO_SEED_THUMBPRINT = "T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o"


def rfc9964_zero_seed_jwk() -> AKPJwk:
    """The all-zeros ML-DSA-44 private key from RFC 9964 Appendix A.1."""
    key = mldsa.MLDSA44PrivateKey.from_seed_bytes(bytes(32))
    return AKPJwk.private(
        alg="ML-DSA-44",
        pub=key.public_key().public_bytes_raw(),
        priv=key.private_bytes_raw(),
    )


@pytest.mark.parametrize("alg", ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"])
def test_jwk_akp_generate(alg: str) -> None:
    jwk = Jwk.generate(alg=alg, kid="mypqckey")
    assert isinstance(jwk, AKPJwk)
    assert jwk.kty == "AKP"
    assert jwk.alg == alg
    assert jwk.kid == "mypqckey"
    assert jwk.is_private
    assert "pub" in jwk
    assert "priv" in jwk
    assert jwk.supported_signing_algorithms() == ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
    assert jwk.supported_key_management_algorithms() == []
    assert jwk.supported_encryption_algorithms() == []


@pytest.mark.parametrize("alg", ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"])
def test_jwk_akp_sign_verify(alg: str) -> None:
    private_jwk = Jwk.generate(alg=alg)
    data = b"post-quantum signatures"
    signature = private_jwk.sign(data)

    public_jwk = private_jwk.public_jwk()
    assert public_jwk.is_public
    assert "priv" not in public_jwk
    assert public_jwk.verify(data, signature)
    assert not public_jwk.verify(b"other data", signature)


def test_jwk_akp_jws_compact() -> None:
    private_jwk = Jwk.generate(alg="ML-DSA-44")
    jws = JwsCompact.sign(payload=b"It's dangerous business, Frodo, going out your door.", key=private_jwk)
    assert jws.verify_signature(private_jwk.public_jwk())
    assert not jws.verify_signature(Jwk.generate(alg="ML-DSA-44").public_jwk())


def test_jwk_akp_rfc9964_thumbprint() -> None:
    """AKP thumbprints (RFC 7638 with required members alg, kty, pub) must match RFC 9964 Appendix A.1."""
    jwk = rfc9964_zero_seed_jwk()
    assert jwk.thumbprint() == RFC9964_ZERO_SEED_THUMBPRINT
    assert jwk.public_jwk().thumbprint() == RFC9964_ZERO_SEED_THUMBPRINT
    assert jwk.thumbprint_uri().endswith(RFC9964_ZERO_SEED_THUMBPRINT)
    assert jwk.kid == RFC9964_ZERO_SEED_THUMBPRINT


def test_jwk_akp_from_cryptography_key() -> None:
    key = mldsa.MLDSA65PrivateKey.generate()
    jwk = Jwk(key)
    assert isinstance(jwk, AKPJwk)
    assert jwk.alg == "ML-DSA-65"
    assert jwk.is_private
    assert jwk == Jwk(
        {
            "kty": "AKP",
            "alg": "ML-DSA-65",
            "pub": BinaPy(key.public_key().public_bytes_raw()).to("b64u").ascii(),
            "priv": BinaPy(key.private_bytes_raw()).to("b64u").ascii(),
        }
    )

    public_jwk = Jwk(key.public_key())
    assert public_jwk.is_public
    assert "priv" not in public_jwk


def test_jwk_akp_from_dict_and_json() -> None:
    jwk = rfc9964_zero_seed_jwk()
    assert Jwk(dict(jwk)) == jwk
    assert Jwk(jwk.to_json()) == jwk
    assert set(jwk.minimize().keys()) == {"kty", "alg", "pub", "priv"}
    assert set(jwk.public_jwk().minimize().keys()) == {"kty", "alg", "pub"}


def test_jwk_akp_usage_parameters() -> None:
    jwk = Jwk.generate(alg="ML-DSA-87").with_usage_parameters()
    assert jwk["use"] == "sig"
    assert jwk["key_ops"] == ("sign",)
    assert jwk.public_jwk().with_usage_parameters()["key_ops"] == ("verify",)


def test_jwk_akp_invalid() -> None:
    with pytest.raises(UnsupportedAlg):
        Jwk({"kty": "AKP", "alg": "RS256", "pub": BinaPy(b"x" * 1312).to("b64u").ascii()})

    with pytest.raises(InvalidJwk):  # pub size doesn't match ML-DSA-44
        Jwk({"kty": "AKP", "alg": "ML-DSA-44", "pub": "AAAA"})

    with pytest.raises(InvalidJwk):  # priv must be a 32 bytes seed
        Jwk(
            {
                "kty": "AKP",
                "alg": "ML-DSA-44",
                "pub": BinaPy(b"x" * 1312).to("b64u").ascii(),
                "priv": "AAAA",
            }
        )

    with pytest.raises(InvalidJwk):  # missing required pub
        Jwk({"kty": "AKP", "alg": "ML-DSA-44"})

    with pytest.raises(InvalidJwk):  # missing required alg
        Jwk({"kty": "AKP", "pub": BinaPy(b"x" * 1312).to("b64u").ascii()})

    with pytest.raises(ValueError):
        Jwk.generate(alg="ML-DSA-44", kty="RSA")

    with pytest.raises(ValueError):
        AKPJwk.generate()
