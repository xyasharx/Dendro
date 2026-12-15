"""Unit tests for strict-HTTPS transport primitives in ``dendro.core.http_utils``."""

from __future__ import annotations

import io
import ssl
import threading
import urllib.response
from concurrent.futures import ThreadPoolExecutor
from email.message import Message
from urllib.error import HTTPError, URLError
from urllib.request import BaseHandler, HTTPSHandler, Request

import pytest

from dendro.core.http_utils import (
    BoundedRedirectBody,
    HttpsOnlyRedirectHandler,
    build_strict_https_opener,
    read_bounded_stream,
)


class _TrackingStream(io.BytesIO):
    """Bytes stream that records how many times ``close()`` was called."""

    def __init__(self, data: bytes) -> None:
        super().__init__(data)
        self.close_count = 0

    def close(self) -> None:
        self.close_count += 1
        super().close()


class _FakeHttpsHandler(BaseHandler):
    """Deterministic ``https_open`` handler for end-to-end opener tests."""

    handler_order = 400

    def __init__(self, responses: dict[str, tuple[int, dict[str, str], bytes]]) -> None:
        self._responses = responses
        self.seen_requests: list[Request] = []
        self.streams: list[_TrackingStream] = []

    def https_open(self, req: Request) -> urllib.response.addinfourl:
        self.seen_requests.append(req)
        code, raw_headers, body = self._responses[req.full_url]
        headers = Message()
        for key, value in raw_headers.items():
            headers[key] = value
        stream = _TrackingStream(body)
        self.streams.append(stream)
        response = urllib.response.addinfourl(stream, headers, req.full_url, code=code)
        response.msg = "Found" if code == 302 else "OK"  # type: ignore[attr-defined]
        return response


def test_build_strict_https_opener_excludes_non_https_handlers_and_sets_tls12(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:8080")
    monkeypatch.setenv("https_proxy", "http://127.0.0.1:8443")
    monkeypatch.setenv("ftp_proxy", "http://127.0.0.1:8021")

    opener = build_strict_https_opener(HttpsOnlyRedirectHandler())

    assert set(opener.handle_open.keys()) == {"default", "https", "unknown"}
    https_handlers = [h for h in opener.handlers if isinstance(h, HTTPSHandler)]
    assert len(https_handlers) == 1
    context = https_handlers[0]._context
    assert context.minimum_version == ssl.TLSVersion.TLSv1_2
    assert context.check_hostname is True
    assert context.verify_mode == ssl.CERT_REQUIRED

    for bad_url in (
        "http://example.invalid/",
        "file:///etc/passwd",
        "ftp://example.invalid/file",
        "data:text/plain,hello",
    ):
        with pytest.raises(URLError, match="non-HTTPS"):
            opener.open(bad_url)


def test_build_strict_https_opener_delegates_to_custom_opener_builder() -> None:
    captured: list[object] = []
    sentinel = object()

    def fake_builder(*handlers: object) -> object:
        captured.extend(handlers)
        return sentinel

    redirect_handler = HttpsOnlyRedirectHandler()
    result = build_strict_https_opener(redirect_handler, opener_builder=fake_builder)  # type: ignore[arg-type]

    assert result is sentinel
    assert captured[0] is redirect_handler
    assert isinstance(captured[1], HTTPSHandler)


def test_redirect_handler_tracks_hop_count_per_request_chain_and_is_reusable() -> None:
    handler = HttpsOnlyRedirectHandler(max_redirects=2)

    def run_chain(index: int) -> None:
        req: Request | None = Request(f"https://example.invalid/start-{index}")
        for hop in (1, 2):
            assert req is not None
            req = handler.redirect_request(
                req, None, 302, "Found", {}, f"https://example.invalid/{index}/{hop}"
            )
        assert req is not None
        with pytest.raises(URLError, match="Too many HTTP redirects"):
            handler.redirect_request(
                req, None, 302, "Found", {}, f"https://example.invalid/{index}/3"
            )

    # Sequential and concurrent reuse of a single handler must never exhaust a
    # process-wide counter (e.g. appimage_updater's cached opener).
    for idx in range(5):
        run_chain(idx)
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(run_chain, range(5, 13)))


def test_redirect_handler_allows_more_than_stdlib_ten_redirects_and_uses_callback() -> (
    None
):
    class _LoopError(RuntimeError):
        pass

    handler = HttpsOnlyRedirectHandler(
        max_redirects=12,
        on_too_many_redirects=lambda: _LoopError("custom limit"),
    )
    responses = {
        f"https://example.invalid/{i}": (
            302,
            {"Location": f"https://example.invalid/{i + 1}"},
            b"",
        )
        for i in range(13)
    }
    responses["https://example.invalid/12"] = (200, {}, b"ok")
    opener = build_strict_https_opener(handler)
    opener.add_handler(_FakeHttpsHandler(responses))

    with opener.open("https://example.invalid/0") as resp:
        assert resp.read() == b"ok"

    # Self-loop must trigger the custom callback instead of stdlib's max_repeats.
    loop_opener = build_strict_https_opener(
        HttpsOnlyRedirectHandler(
            max_redirects=2,
            on_too_many_redirects=lambda: _LoopError("custom limit"),
        )
    )
    loop_opener.add_handler(
        _FakeHttpsHandler(
            {
                "https://example.invalid/loop": (
                    302,
                    {"Location": "https://example.invalid/loop"},
                    b"",
                )
            }
        )
    )
    with pytest.raises(_LoopError, match="custom limit"):
        loop_opener.open("https://example.invalid/loop")


def test_redirect_handler_strips_sensitive_headers_case_insensitively() -> None:
    handler = HttpsOnlyRedirectHandler(strip_sensitive_headers=True)
    req = Request(
        "https://api.example.invalid/release",
        headers={
            "Authorization": "Bearer secret",
            "Proxy-Authorization": "Basic cHJveHk=",
            "Cookie": "session=abc",
            "Accept": "application/json",
        },
    )
    req.headers["AUTHORIZATION"] = "Bearer raw"
    req.headers["cookie"] = "raw=1"
    req.unredirected_hdrs["Proxy-authorization"] = "Basic dW5yZWQ="

    redirected = handler.redirect_request(
        req, None, 302, "Found", {}, "https://cdn.example.invalid/asset"
    )
    assert redirected is not None
    all_keys = {
        k.casefold() for k in (*redirected.headers, *redirected.unredirected_hdrs)
    }
    assert "authorization" not in all_keys
    assert "proxy-authorization" not in all_keys
    assert "cookie" not in all_keys
    assert "accept" in all_keys


def test_redirect_handler_rejects_control_chars_bad_ports_and_closes_body_on_error() -> (
    None
):
    handler = HttpsOnlyRedirectHandler()
    for bad_url in (
        "https://example.invalid/\r\nX-Injected: 1",
        "https://example.invalid/\x00null",
        "https://example.invalid:99999/path",
        "https://example .invalid/path",
        "http://example.invalid/downgrade",
        "https://user:pass@example.invalid/secret",
    ):
        with pytest.raises(URLError):
            handler.redirect_request(None, None, 302, "Found", {}, bad_url)  # type: ignore[arg-type]

    # When redirect validation rejects a 302, the underlying redirect stream is
    # closed exactly once instead of leaking the socket.
    stream = _TrackingStream(b"redirecting...")
    headers = Message()
    headers["Location"] = "http://insecure.example.invalid/"
    with pytest.raises(URLError, match="non-HTTPS"):
        handler.http_error_302(
            Request("https://example.invalid/"), stream, 302, "Found", headers
        )
    assert stream.close_count == 1


def test_redirect_handler_preserves_http_error_stream_for_307_post() -> None:
    handler = HttpsOnlyRedirectHandler()
    stream = _TrackingStream(b"body")
    headers = Message()
    headers["Location"] = "https://example.invalid/next"
    req = Request("https://example.invalid/", data=b"payload", method="POST")

    with pytest.raises(HTTPError) as excinfo:
        handler.http_error_302(req, stream, 307, "Temporary Redirect", headers)
    assert stream.close_count == 0
    assert excinfo.value.read(4) == b"body"
    excinfo.value.close()
    assert stream.close_count == 1


def test_bounded_redirect_body_enforces_limits_on_sized_negative_and_drain_reads() -> (
    None
):
    class _Overflow(RuntimeError):
        pass

    class _Cancelled(RuntimeError):
        pass

    class _TimedOut(RuntimeError):
        pass

    # Exact-size chunked reads succeed without false overflow.
    exact = BoundedRedirectBody(
        _TrackingStream(b"0123456789"),
        max_bytes=10,
        on_overflow=lambda: _Overflow("too big"),
    )
    assert exact.read(0) == b""
    assert exact.read(6) == b"012345"
    assert exact.read(4) == b"6789"
    assert exact.read(4) == b""

    # Sized read exceeding max_bytes is rejected and closes the stream once.
    raw = _TrackingStream(b"0123456789X")
    over = BoundedRedirectBody(
        raw, max_bytes=10, on_overflow=lambda: _Overflow("too big")
    )
    with pytest.raises(_Overflow):
        over.read(100)
    assert raw.close_count == 1
    with pytest.raises(_Overflow):
        over.read(1)
    assert raw.close_count == 1

    # Negative amount (read-all) also enforces max_bytes.
    raw_neg = _TrackingStream(b"abcdefghijk")
    over_neg = BoundedRedirectBody(
        raw_neg, max_bytes=10, on_overflow=lambda: _Overflow("too big")
    )
    with pytest.raises(_Overflow):
        over_neg.read(-1)
    assert raw_neg.close_count == 1

    # Cancellation and deadline apply to sized reads too.
    cancel = threading.Event()
    cancel.set()
    with pytest.raises(_Cancelled):
        BoundedRedirectBody(
            _TrackingStream(b"abc"),
            cancellation=cancel,
            on_cancelled=lambda: _Cancelled(),
        ).read(2)

    with pytest.raises(_TimedOut):
        BoundedRedirectBody(
            _TrackingStream(b"abc"),
            deadline=5.0,
            clock=lambda: 6.0,
            on_timeout=lambda: _TimedOut(),
        ).read(2)


def test_read_bounded_stream_and_constructors_validate_bounds() -> None:
    with pytest.raises(ValueError, match="max_bytes"):
        BoundedRedirectBody(_TrackingStream(b""), max_bytes=-1)
    with pytest.raises(ValueError, match="max_redirects"):
        HttpsOnlyRedirectHandler(max_redirects=-1)
    with pytest.raises(ValueError, match="max_redirect_body_bytes"):
        HttpsOnlyRedirectHandler(max_redirect_body_bytes=-1)
    with pytest.raises(ValueError, match="max_bytes"):
        read_bounded_stream(io.BytesIO(b"a"), max_bytes=-1)
    with pytest.raises(ValueError, match="chunk_size"):
        read_bounded_stream(io.BytesIO(b"a"), max_bytes=10, chunk_size=0)

    assert read_bounded_stream(io.BytesIO(b""), max_bytes=0) == b""
    assert read_bounded_stream(io.BytesIO(b"abc"), max_bytes=3, chunk_size=2) == b"abc"
    with pytest.raises(ValueError, match="exceeded size limit"):
        read_bounded_stream(io.BytesIO(b"abcd"), max_bytes=3, chunk_size=2)
