"""This module implements a caching remote Json Web Key Set."""

from __future__ import annotations

import json
import time
from http import HTTPStatus
from http.client import HTTPConnection, HTTPException, HTTPSConnection
from threading import RLock
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from jwskate.exceptions import JwskateError

from .base import Jwk
from .jwks import JwkSet, NoKeyFoundWithThisKid

if TYPE_CHECKING:
    from collections.abc import Callable

_LOOPBACK_HOSTNAMES = {"localhost", "127.0.0.1", "::1"}


class JwksFetchError(JwskateError):
    """Raised when a remote JWKS cannot be fetched or parsed."""

    def __init__(self, message: str, *, retryable: bool = False) -> None:
        super().__init__(message)
        self.retryable = retryable


def _check_response_status(status: int) -> None:
    if not HTTPStatus.OK <= status < HTTPStatus.MULTIPLE_CHOICES:
        msg = f"The JWKS endpoint returned HTTP status {status}."
        retryable = status == HTTPStatus.TOO_MANY_REQUESTS or status >= HTTPStatus.INTERNAL_SERVER_ERROR
        raise JwksFetchError(msg, retryable=retryable)


def _http_fetch(url: str, timeout: float, max_size: int) -> bytes:
    parts = urlsplit(url)
    hostname = parts.hostname
    if hostname is None:
        msg = "A remote JWKS URL must include a hostname."
        raise ValueError(msg)
    connection_class = HTTPSConnection if parts.scheme == "https" else HTTPConnection
    connection = connection_class(hostname, parts.port, timeout=timeout)
    path = parts.path or "/"
    if parts.query:
        path += f"?{parts.query}"
    try:
        connection.request("GET", path, headers={"Accept": "application/json", "User-Agent": "jwskate"})
        response = connection.getresponse()
        _check_response_status(response.status)
        data = response.read(max_size + 1)
    except JwksFetchError:
        raise
    except (HTTPException, OSError) as exc:
        msg = "The JWKS endpoint could not be reached."
        raise JwksFetchError(msg, retryable=True) from exc
    finally:
        connection.close()
    if len(data) > max_size:
        msg = f"The JWKS response exceeds the {max_size}-byte size limit."
        raise JwksFetchError(msg)
    return data


def _parse_jwks(data: bytes) -> JwkSet:
    try:
        parsed: Any = json.loads(data)
    except (ValueError, TypeError) as exc:
        msg = "The fetched JWKS document is invalid."
        raise JwksFetchError(msg) from exc
    if not isinstance(parsed, dict) or not isinstance(parsed.get("keys"), list):
        msg = "A JWKS document must contain a 'keys' array."
        raise JwksFetchError(msg)
    try:
        return JwkSet(parsed)
    except (ValueError, TypeError, JwskateError) as exc:
        msg = "The fetched JWKS document is invalid."
        raise JwksFetchError(msg) from exc


class RemoteJwkSet(JwkSet):
    """A JwkSet backed by a remote JWKS document with caching and retries.

    Fetching is lazy. Key lookups and verification operations refresh stale data, and an unknown
    key ID triggers one immediate refresh to handle key rotation. HTTP is allowed only for
    loopback URLs unless `allow_insecure_http` is explicitly enabled.

    Args:
        url: the HTTP(S) URL of the JWKS document
        cache_ttl: number of seconds a fetched document remains fresh; 0 disables caching
        timeout: HTTP connection and read timeout in seconds
        max_size: maximum accepted response size in bytes
        max_attempts: maximum fetch attempts, including the initial attempt
        retry_backoff: initial delay in seconds between retryable failures; doubles each attempt
        allow_insecure_http: allow plain HTTP for non-loopback URLs
        fetcher: optional callable receiving `(url, timeout, max_size)` and returning response bytes
        clock: monotonic clock used for cache expiration
        sleep: sleep function used between retries

    """

    def __init__(
        self,
        url: str,
        *,
        cache_ttl: float = 3600,
        timeout: float = 10,
        max_size: int = 1024 * 1024,
        max_attempts: int = 3,
        retry_backoff: float = 0.1,
        allow_insecure_http: bool = False,
        fetcher: Callable[[str, float, int], bytes] | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        parts = urlsplit(url)
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            msg = "A remote JWKS URL must use HTTP(S) and include a hostname."
            raise ValueError(msg)
        if parts.scheme == "http" and parts.hostname not in _LOOPBACK_HOSTNAMES and not allow_insecure_http:
            msg = "Plain HTTP is only allowed for loopback URLs unless allow_insecure_http is enabled."
            raise ValueError(msg)
        if cache_ttl < 0 or timeout <= 0 or max_size <= 0 or max_attempts < 1 or retry_backoff < 0:
            msg = "Invalid remote JWKS cache, timeout, size, or retry configuration."
            raise ValueError(msg)

        super().__init__()
        self.url = url
        self.cache_ttl = cache_ttl
        self.timeout = timeout
        self.max_size = max_size
        self.max_attempts = max_attempts
        self.retry_backoff = retry_backoff
        self._fetcher = fetcher or _http_fetch
        self._clock = clock
        self._sleep = sleep
        self._fetched_at: float | None = None
        self._lock = RLock()

    @property
    def fetched_at(self) -> float | None:
        """The monotonic timestamp of the last successful refresh, if any."""
        return self._fetched_at

    def _fetch_attempt(self) -> tuple[bytes | None, JwksFetchError | None]:
        try:
            return self._fetcher(self.url, self.timeout, self.max_size), None
        except JwksFetchError as exc:
            return None, exc
        except (HTTPException, OSError):
            msg = "The JWKS endpoint could not be reached."
            return None, JwksFetchError(msg, retryable=True)

    def _fetch_with_retries(self) -> bytes:
        for attempt in range(self.max_attempts):
            data, error = self._fetch_attempt()
            if data is not None:
                return data
            if error is None:
                raise AssertionError
            if not error.retryable or attempt == self.max_attempts - 1:
                raise error
            self._sleep(self.retry_backoff * 2**attempt)
        raise AssertionError

    def refresh(self) -> None:
        """Fetch and atomically replace the cached keys."""
        with self._lock:
            data = self._fetch_with_retries()
            if len(data) > self.max_size:
                msg = f"The JWKS response exceeds the {self.max_size}-byte size limit."
                raise JwksFetchError(msg)
            jwks = _parse_jwks(data)
            self.data = jwks.data
            self._fetched_at = self._clock()

    def _refresh_if_needed(self) -> None:
        with self._lock:
            if self._fetched_at is not None and self._clock() - self._fetched_at < self.cache_ttl:
                return
            self.refresh()

    @property
    def jwks(self) -> list[Jwk]:
        """Return the cached keys, refreshing the document first if it is stale."""
        self._refresh_if_needed()
        keys: list[Jwk] = self.data.get("keys", [])
        return keys

    def _get_cached_jwk_by_kid(self, kid: str) -> Jwk:
        jwk = next(filter(lambda item: item.get("kid") == kid, self.data.get("keys", [])), None)
        if isinstance(jwk, Jwk):
            return jwk
        raise NoKeyFoundWithThisKid(kid)

    def get_jwk_by_kid(self, kid: str) -> Jwk:
        """Return a key by ID, refreshing once if the cached document has no match."""
        self._refresh_if_needed()
        try:
            return self._get_cached_jwk_by_kid(kid)
        except NoKeyFoundWithThisKid:
            self.refresh()
            return self._get_cached_jwk_by_kid(kid)
