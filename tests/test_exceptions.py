from __future__ import annotations

import inspect

import pytest

import jwskate
from jwskate.exceptions import JwskateError


def test_all_public_exceptions_share_jwskate_error() -> None:
    exception_classes = [
        value
        for name in dir(jwskate)
        if inspect.isclass(value := getattr(jwskate, name)) and issubclass(value, Exception)
    ]

    assert exception_classes
    assert all(issubclass(exception_class, JwskateError) for exception_class in exception_classes)


@pytest.mark.parametrize(
    ("exception_class", "builtin_class"),
    [
        (jwskate.InvalidJws, ValueError),
        (jwskate.InvalidSignature, ValueError),
        (jwskate.NoKeyFoundWithThisKid, KeyError),
        (jwskate.UnsupportedEllipticCurve, KeyError),
        (jwskate.UnsupportedOKPCurve, KeyError),
    ],
)
def test_exceptions_keep_builtin_catch_compatibility(
    exception_class: type[Exception],
    builtin_class: type[Exception],
) -> None:
    assert issubclass(exception_class, builtin_class)
