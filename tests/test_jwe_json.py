from __future__ import annotations

from typing import Any

import pytest
from binapy import BinaPy

from jwskate import (
    InvalidJwe,
    JweJsonFlat,
    JweJsonGeneral,
    Jwk,
    JwkSet,
    Jwt,
    MismatchingAuthTag,
    SymmetricJwk,
)


def test_jwe_json_flat_roundtrip_and_conversions() -> None:
    payload = b"JSON flat serialization"
    key = Jwk.generate(alg="RSA-OAEP", kid="rsa-key")

    jwe = JweJsonFlat.encrypt(payload, key.public_jwk(), enc="A256GCM")

    assert jwe.alg == "RSA-OAEP"
    assert jwe.enc == "A256GCM"
    assert jwe.protected["kid"] == "rsa-key"
    assert jwe.encrypted_key
    assert jwe.initialization_vector
    assert jwe.ciphertext
    assert jwe.authentication_tag
    assert jwe.decrypt(key) == payload

    compact = jwe.compact()
    assert compact.decrypt(key) == payload
    assert compact.flat_json() == jwe
    assert compact.general_json() == jwe.generalize()
    assert jwe.generalize().flatten().decrypt(key) == payload


def test_jwe_json_flat_aad_and_unprotected_headers() -> None:
    payload = b"authenticated data"
    key = SymmetricJwk.generate(alg="A128KW", kid="shared-key")
    jwe = JweJsonFlat.encrypt(
        payload,
        key,
        enc="A128GCM",
        extra_protected_headers={"protected": "value"},
        unprotected_header={"shared": "value"},
        header={"recipient": "value"},
        aad=b"external-aad",
    )

    assert jwe.decrypt(key) == payload
    assert jwe.external_aad == b"external-aad"
    assert jwe.additional_authenticated_data == jwe["protected"].encode() + b"." + jwe["aad"].encode()
    assert jwe.unprotected == {"shared": "value"}
    assert jwe.header == {"recipient": "value"}

    altered = jwe.to_dict()
    altered["aad"] = BinaPy(b"altered").to("b64u").ascii()
    with pytest.raises(MismatchingAuthTag):
        JweJsonFlat(altered).decrypt(key)

    with pytest.raises(InvalidJwe, match="Compact JWE cannot represent"):
        jwe.compact()

    with pytest.raises(ValueError, match="Duplicate JWE header"):
        JweJsonFlat.encrypt(
            payload,
            key,
            enc="A128GCM",
            extra_protected_headers={"duplicate": "protected"},
            unprotected_header={"duplicate": "shared"},
        )

    duplicate = jwe.to_dict()
    duplicate["unprotected"] = {"protected": "duplicate"}
    with pytest.raises(InvalidJwe, match="Duplicate JWE header"):
        JweJsonFlat(duplicate).decrypt(key)


def test_jwe_json_general_multiple_recipients() -> None:
    payload = b"multiple recipients"
    key1 = SymmetricJwk.generate(alg="A128KW", kid="one")
    key2 = SymmetricJwk.generate(alg="A256KW", kid="two")

    jwe = JweJsonGeneral.encrypt(payload, (key1, "A128KW"), (key2, "A256KW"), enc="A128GCM")

    assert len(jwe.recipients) == 2
    assert jwe.decrypt(key1, alg="A128KW") == payload
    assert jwe.decrypt(key2, alg="A256KW") == payload
    assert jwe.decrypt(key2, algs=["A128KW", "A256KW"]) == payload
    assert jwe.decrypt(JwkSet(keys=[key1, key2])) == payload
    assert jwe.flatten(lambda recipients: recipients[1]).decrypt(key2, alg="A256KW") == payload
    assert (
        jwe.flatten(lambda recipients: recipients[0])["ciphertext"]
        == jwe.flatten(lambda recipients: recipients[1])["ciphertext"]
    )

    wrong_key = SymmetricJwk.generate(alg="A128KW", kid="wrong")
    with pytest.raises(InvalidJwe, match="No recipient matched"):
        jwe.decrypt(wrong_key)


def test_jwe_json_general_rejects_multiple_direct_recipients() -> None:
    key1 = SymmetricJwk.from_bytes(b"1" * 16, alg="dir", kid="one")
    key2 = SymmetricJwk.from_bytes(b"2" * 16, alg="dir", kid="two")

    with pytest.raises(ValueError, match="Direct key derivation"):
        JweJsonGeneral.encrypt(b"payload", (key1, "dir"), (key2, "dir"), enc="A128GCM")


@pytest.mark.parametrize("alg", ["ECDH-ES", "ECDH-ES+A128KW", "A128GCMKW"])
def test_jwe_json_key_management_headers(alg: str) -> None:
    payload = b"key management headers"
    key = (
        Jwk.generate(alg=alg, crv="P-256", kid=alg)
        if alg.startswith("ECDH")
        else SymmetricJwk.generate(alg=alg, kid=alg)
    )
    encryption_key = key.public_jwk() if alg.startswith("ECDH") else key

    flat = JweJsonFlat.encrypt(payload, encryption_key, enc="A128GCM")
    assert flat.decrypt(key) == payload

    general = JweJsonGeneral.encrypt(payload, (encryption_key, alg), enc="A128GCM")
    assert general.decrypt(key) == payload


def test_jwe_json_decrypt_jwt() -> None:
    signing_key = Jwk.generate(alg="ES256")
    encryption_key = SymmetricJwk.generate(alg="A128KW")
    token = Jwt.sign({"sub": "subject"}, signing_key)

    jwe = JweJsonFlat.encrypt(bytes(token), encryption_key, enc="A128GCM")
    decrypted = jwe.decrypt_jwt(encryption_key)

    assert decrypted.claims == {"sub": "subject"}
    assert decrypted.verify(signing_key.public_jwk()) == decrypted


def test_jwe_json_invalid_members() -> None:
    with pytest.raises(InvalidJwe, match="'iv' member"):
        JweJsonFlat({}).initialization_vector
    with pytest.raises(InvalidJwe, match="'ciphertext' member"):
        JweJsonFlat({}).ciphertext
    with pytest.raises(InvalidJwe, match="'tag' member"):
        JweJsonFlat({}).authentication_tag
    with pytest.raises(InvalidJwe, match="'protected' member"):
        JweJsonFlat({"protected": "!!"}).protected
    with pytest.raises(InvalidJwe, match="'recipients' array"):
        JweJsonGeneral({}).recipients
    with pytest.raises(InvalidJwe, match="protected header"):
        JweJsonFlat({"iv": "", "ciphertext": "", "tag": ""}).compact()


def _jwcrypto_symmetric_key(key: SymmetricJwk) -> Any:
    import jwcrypto.jwk  # type: ignore[import-untyped]

    return jwcrypto.jwk.JWK(kty="oct", k=BinaPy(key.key).to("b64u").ascii(), kid=key.kid)


def test_jwe_json_flat_jwcrypto_interoperability() -> None:
    import jwcrypto.jwe  # type: ignore[import-untyped]
    import jwcrypto.jwk

    payload = b"flat interoperability"
    key = Jwk.generate(alg="RSA-OAEP", kid="rsa")
    public_key = jwcrypto.jwk.JWK(**key.public_jwk().to_dict())
    private_key = jwcrypto.jwk.JWK(**key.to_dict())

    theirs = jwcrypto.jwe.JWE(payload, protected={"alg": "RSA-OAEP", "enc": "A256GCM"}, aad=b"external")
    theirs.add_recipient(public_key)
    ours = JweJsonFlat.from_json(theirs.serialize())
    assert ours.decrypt(key) == payload

    ours = JweJsonFlat.encrypt(payload, key.public_jwk(), enc="A256GCM", aad=b"external")
    theirs = jwcrypto.jwe.JWE()
    theirs.deserialize(ours.to_json(), key=private_key)
    assert theirs.plaintext == payload


def test_jwe_json_general_jwcrypto_interoperability() -> None:
    import jwcrypto.jwe

    payload = b"general interoperability"
    key1 = SymmetricJwk.generate(alg="A128KW", kid="one")
    key2 = SymmetricJwk.generate(alg="A256KW", kid="two")

    theirs = jwcrypto.jwe.JWE(payload, protected={"enc": "A128GCM"}, flattened=False)
    theirs.add_recipient(_jwcrypto_symmetric_key(key1), header={"alg": "A128KW", "kid": "one"})
    theirs.add_recipient(_jwcrypto_symmetric_key(key2), header={"alg": "A256KW", "kid": "two"})
    ours = JweJsonGeneral.from_json(theirs.serialize())
    assert ours.decrypt(key1, alg="A128KW") == payload
    assert ours.decrypt(key2, alg="A256KW") == payload

    ours = JweJsonGeneral.encrypt(payload, (key1, "A128KW"), (key2, "A256KW"), enc="A128GCM")
    theirs = jwcrypto.jwe.JWE()
    theirs.deserialize(ours.to_json(), key=_jwcrypto_symmetric_key(key2))
    assert theirs.plaintext == payload
