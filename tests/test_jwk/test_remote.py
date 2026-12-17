from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from typing import Any

import pytest

from jwskate import (
    Jwk,
    JwksFetchError,
    Jwt,
    JwtVerifier,
    NoKeyFoundWithThisKid,
    RemoteJwkSet,
)


def _jwks(*keys: Jwk) -> bytes:
    return json.dumps({"keys": [key.public_jwk().to_dict() for key in keys]}).encode()


class FakeFetcher:
    def __init__(self, *responses: bytes | Exception) -> None:
        self.responses = list(responses)
        self.calls = 0

    def __call__(self, url: str, timeout: float, max_size: int) -> bytes:
        _ = (url, timeout, max_size)
        self.calls += 1
        response = self.responses[min(self.calls - 1, len(self.responses) - 1)]
        if isinstance(response, Exception):
            raise response
        return response


def test_remote_jwkset_cache_ttl() -> None:
    key = Jwk.generate(alg="ES256", kid="one")
    fetcher = FakeFetcher(_jwks(key))
    now = [0.0]
    remote = RemoteJwkSet(
        "https://issuer.example/jwks",
        cache_ttl=60,
        fetcher=fetcher,
        clock=lambda: now[0],
    )

    assert fetcher.calls == 0
    assert remote.get_jwk_by_kid("one").kid == "one"
    assert fetcher.calls == 1
    now[0] = 59
    assert remote.jwks[0].kid == "one"
    assert fetcher.calls == 1
    now[0] = 60
    assert remote.jwks[0].kid == "one"
    assert fetcher.calls == 2
    assert remote.fetched_at == 60


def test_remote_jwkset_refreshes_on_missing_kid() -> None:
    key1 = Jwk.generate(alg="ES256", kid="one")
    key2 = Jwk.generate(alg="ES256", kid="two")
    fetcher = FakeFetcher(_jwks(key1), _jwks(key1, key2))
    remote = RemoteJwkSet("https://issuer.example/jwks", fetcher=fetcher)

    assert remote.get_jwk_by_kid("one").kid == "one"
    assert fetcher.calls == 1
    assert remote.get_jwk_by_kid("two").kid == "two"
    assert fetcher.calls == 2
    assert remote.get_jwk_by_kid("two").kid == "two"
    assert fetcher.calls == 2


def test_remote_jwkset_unknown_kid_refreshes_once() -> None:
    key = Jwk.generate(alg="ES256", kid="one")
    fetcher = FakeFetcher(_jwks(key))
    remote = RemoteJwkSet("https://issuer.example/jwks", fetcher=fetcher)

    with pytest.raises(NoKeyFoundWithThisKid):
        remote.get_jwk_by_kid("missing")
    assert fetcher.calls == 2


def test_remote_jwkset_disabled_cache_fetches_once_per_operation() -> None:
    key = Jwk.generate(alg="ES256", kid="one")
    fetcher = FakeFetcher(_jwks(key))
    remote = RemoteJwkSet("https://issuer.example/jwks", cache_ttl=0, fetcher=fetcher)

    assert remote.get_jwk_by_kid("one").kid == "one"
    assert fetcher.calls == 1
    assert remote.jwks[0].kid == "one"
    assert fetcher.calls == 2


def test_remote_jwkset_retries_with_exponential_backoff() -> None:
    key = Jwk.generate(alg="ES256", kid="one")
    fetcher = FakeFetcher(
        JwksFetchError("temporary", retryable=True),
        JwksFetchError("temporary", retryable=True),
        _jwks(key),
    )
    delays: list[float] = []
    remote = RemoteJwkSet(
        "https://issuer.example/jwks",
        retry_backoff=0.25,
        fetcher=fetcher,
        sleep=delays.append,
    )

    assert remote.get_jwk_by_kid("one").kid == "one"
    assert fetcher.calls == 3
    assert delays == [0.25, 0.5]


def test_remote_jwkset_does_not_retry_permanent_errors() -> None:
    fetcher = FakeFetcher(JwksFetchError("permanent"))
    delays: list[float] = []
    remote = RemoteJwkSet("https://issuer.example/jwks", fetcher=fetcher, sleep=delays.append)

    with pytest.raises(JwksFetchError, match="permanent"):
        remote.refresh()
    assert fetcher.calls == 1
    assert delays == []


@pytest.mark.parametrize(
    "document",
    [
        b"not-json",
        b"{}",
        b'{"keys": {}}',
        b'{"keys": [{"kty": "unknown"}]}',
    ],
)
def test_remote_jwkset_rejects_invalid_documents(document: bytes) -> None:
    remote = RemoteJwkSet("https://issuer.example/jwks", fetcher=FakeFetcher(document))

    with pytest.raises(JwksFetchError):
        remote.refresh()


def test_remote_jwkset_enforces_response_size_limit() -> None:
    key = Jwk.generate(alg="ES256", kid="one")
    remote = RemoteJwkSet("https://issuer.example/jwks", max_size=10, fetcher=FakeFetcher(_jwks(key)))

    with pytest.raises(JwksFetchError, match="size limit"):
        remote.refresh()


def test_remote_jwkset_validates_urls() -> None:
    fetcher = FakeFetcher(b'{"keys": []}')
    with pytest.raises(ValueError, match="HTTP"):
        RemoteJwkSet("file:///tmp/jwks.json", fetcher=fetcher)
    with pytest.raises(ValueError, match="hostname"):
        RemoteJwkSet("https:///jwks", fetcher=fetcher)
    with pytest.raises(ValueError, match="Plain HTTP"):
        RemoteJwkSet("http://issuer.example/jwks", fetcher=fetcher)

    assert isinstance(RemoteJwkSet("http://127.0.0.1/jwks", fetcher=fetcher), RemoteJwkSet)
    assert isinstance(
        RemoteJwkSet("http://issuer.example/jwks", allow_insecure_http=True, fetcher=fetcher),
        RemoteJwkSet,
    )


def test_remote_jwkset_http_fetch_and_retry() -> None:
    key = Jwk.generate(alg="ES256", kid="one")

    class Handler(BaseHTTPRequestHandler):
        calls = 0

        def do_GET(self) -> None:
            type(self).calls += 1
            if type(self).calls == 1:
                self.send_response(500)
                self.end_headers()
                return
            body = _jwks(key)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: Any) -> None:
            _ = args

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{server.server_port}/jwks"
        remote = RemoteJwkSet(url, max_attempts=2, retry_backoff=0, sleep=lambda _: None)
        assert remote.get_jwk_by_kid("one").kid == "one"
        assert Handler.calls == 2
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_remote_jwkset_with_jwt_verifier() -> None:
    key = Jwk.generate(alg="ES256", kid="one")
    fetcher = FakeFetcher(_jwks(key))
    remote = RemoteJwkSet("https://issuer.example/jwks", fetcher=fetcher)
    verifier = JwtVerifier(remote, issuer="issuer", audience="audience", alg="ES256")
    token = Jwt.sign(
        {"iss": "issuer", "aud": "audience", "exp": Jwt.timestamp(60)},
        key,
    )

    verifier.verify(token)
    assert fetcher.calls == 1
