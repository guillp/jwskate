from __future__ import annotations

import json

import pytest

from jwskate import Jwk, Jwt, SignedJwt


@pytest.fixture(scope="module", params=["HS256", "RS256", "ES256", "Ed25519"])
def signing_key(request: pytest.FixtureRequest) -> Jwk:
    alg: str = request.param
    return Jwk.generate(alg=alg, kid="interop")


@pytest.fixture
def claims() -> dict[str, object]:
    return {
        "iss": "issuer",
        "aud": "audience",
        "sub": "subject",
        "exp": Jwt.timestamp(300),
    }


def test_jwt_roundtrip_with_jwcrypto(signing_key: Jwk, claims: dict[str, object]) -> None:
    import jwcrypto.jwk  # type: ignore[import-untyped]
    import jwcrypto.jwt  # type: ignore[import-untyped]

    alg = signing_key.alg
    verification_key = signing_key if signing_key.is_symmetric else signing_key.public_jwk()
    private_key = jwcrypto.jwk.JWK(**signing_key.to_dict())
    public_key = jwcrypto.jwk.JWK(**verification_key.to_dict())

    their_token = jwcrypto.jwt.JWT(header={"alg": alg, "kid": signing_key.kid}, claims=claims)
    their_token.make_signed_token(private_key)
    SignedJwt(their_token.serialize()).validate(
        verification_key,
        alg=alg,
        issuer="issuer",
        audience="audience",
    )

    our_token = Jwt.sign(claims, signing_key)
    parsed = jwcrypto.jwt.JWT(jwt=str(our_token), key=public_key, algs=[alg])
    assert json.loads(parsed.claims) == claims
