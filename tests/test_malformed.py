from __future__ import annotations

import pytest

from jwskate import InvalidJwe, InvalidJws, InvalidJwt, JweCompact, JwsCompact, SignedJwt


@pytest.mark.parametrize(
    "value",
    [
        "",
        "one.two",
        "one.two.three.four",
        "!!!.e30.c2ln",
        "e30.!!!.c2ln",
        "e30.e30.!!!",
        "bm90IGpzb24.e30.c2ln",
    ],
)
def test_malformed_jws_compact_inputs(value: str) -> None:
    with pytest.raises(InvalidJws):
        JwsCompact(value)


@pytest.mark.parametrize(
    "value",
    [
        "",
        "one.two.three.four",
        "one.two.three.four.five.six",
        "!!!.aa.bb.cc.dd",
        "e30.aa.bb.cc.dd",
    ],
)
def test_malformed_jwe_compact_inputs(value: str) -> None:
    with pytest.raises(InvalidJwe):
        JweCompact(value)


@pytest.mark.parametrize(
    ("value", "message"),
    [
        ("!!.aa.bb.cc", "CEK part"),
        ("aa.!!.bb.cc", "IV part"),
        ("aa.bb.!!.cc", "Ciphertext"),
        ("aa.bb.cc.!!", "Authentication Tag"),
    ],
)
def test_malformed_jwe_compact_segments(value: str, message: str) -> None:
    header = "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0"
    with pytest.raises(InvalidJwe, match=message):
        JweCompact(f"{header}.{value}")


@pytest.mark.parametrize(
    "value",
    [
        "",
        "one.two",
        "one.two.three.four",
        "!!!.e30.c2ln",
        "e30.!!!.c2ln",
        "e30.e30.!!!",
        "bm90IGpzb24.e30.c2ln",
        "e30.bm90IGpzb24.c2ln",
    ],
)
def test_malformed_signed_jwt_inputs(value: str) -> None:
    with pytest.raises(InvalidJwt):
        SignedJwt(value)
