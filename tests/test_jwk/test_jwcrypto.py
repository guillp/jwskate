from __future__ import annotations

import pytest

from jwskate import Jwk


@pytest.mark.parametrize("alg", ["HS256", "RS256", "ES256", "Ed25519"])
def test_jwk_roundtrip_and_thumbprint_with_jwcrypto(alg: str) -> None:
    import jwcrypto.jwk  # type: ignore[import-untyped]

    key = Jwk.generate(alg=alg, kid="interop")
    imported = jwcrypto.jwk.JWK(**key.to_dict())
    exported = imported.export(private_key=True, as_dict=True)
    assert Jwk(exported) == key

    verification_key = key if key.is_symmetric else key.public_jwk()
    other = jwcrypto.jwk.JWK(**verification_key.to_dict())
    assert verification_key.thumbprint() == other.thumbprint()
