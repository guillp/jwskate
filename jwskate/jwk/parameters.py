"""This module contains the JwkParameter dataclass describing known JWK parameters."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class JwkParameter:
    """Describe known JWK parameters."""

    description: str
    is_private: bool
    is_required: bool
    kind: str
