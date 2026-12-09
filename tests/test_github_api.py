"""Unit tests for GitHub API headers, rate-limit handling, ETag cache, and PAT storage."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import stat
import time
import urllib.error
from email.message import Message
from pathlib import Path
from typing import Any

import pytest

from dendro.core.appimage_elf import parse_update_info
from dendro.core.appimage_inventory import AppImageEntry
from dendro.core.appimage_updater import _open_https, check_appimage_update
from dendro.core.github_api import (
    GITHUB_ACCEPT_HEADER,
    GITHUB_API_VERSION,
    build_github_headers,
    clear_github_token,
    fetch_github_rate_limit,
    get_cached_github_etag,
    is_github_api_url,
    load_github_token,
    parse_rate_limit_headers,
    reset_github_api_state,
    save_github_token,
    store_cached_github_etag,
    validate_github_token_format,
)


@pytest.fixture(autouse=True)
def _clean_github_state(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    monkeypatch.delenv("DBUS_SESSION_BUS_ADDRESS", raising=False)
    reset_github_api_state()


def _make_github_entry(tmp_path: Path) -> AppImageEntry:
    app_path = tmp_path / "Sample-1.0.0-x86_64.AppImage"
    app_path.write_bytes(b"\x7fELF" + b"\x00" * 64)
    spec = parse_update_info(
        "gh-releases-zsync|example|sample|latest|Sample-*x86_64.AppImage.zsync"
    )
    return AppImageEntry(
        name="Sample",
        file_path=str(app_path),
        directory=str(tmp_path),
        version="1.0.0",
        arch="x86_64",
        appimage_type="Type 2",
        payload_fs="SquashFS",
        size_bytes=68,
        executable=True,
        signed_elf=False,
        manager_source="Standalone",
        desktop_entry_path="",
        update_spec=spec,
        raw_update_info=spec.raw_info if spec else "",
    )


def test_validate_github_token_format_and_storage_permissions(tmp_path: Path) -> None:
    cleaned = validate_github_token_format("  ghp_1234567890abcdef  ")
    assert cleaned == "ghp_1234567890abcdef"
    assert (
        validate_github_token_format("Bearer github_pat_11ABCDEF0123456789")
        == "github_pat_11ABCDEF0123456789"
    )
    for bad in ("", "   ", "short", "ghp_has space", "ghp_\nnewline", "ghp_nonascii_é"):
        with pytest.raises(ValueError):
            validate_github_token_format(bad)

    token_file = tmp_path / "cfg" / "dendro" / "github_pat"
    saved = save_github_token("ghp_abcdef1234567890", token_file=token_file)
    assert saved.backend == "file"
    assert token_file.is_file()
    assert stat.S_IMODE(token_file.stat().st_mode) == 0o600
    assert stat.S_IMODE(token_file.parent.stat().st_mode) == 0o700

    loaded = load_github_token(token_file=token_file)
    assert loaded.token == "ghp_abcdef1234567890"
    assert loaded.backend == "file"

    clear_github_token(token_file=token_file)
    assert not token_file.exists()
    assert load_github_token(token_file=token_file).token == ""


def test_secret_service_fallback_when_dbus_errors(tmp_path: Path) -> None:
    token_file = tmp_path / "cfg" / "dendro" / "github_pat"

    class _FailingDBus:
        def __init__(self, **_kwargs: Any) -> None:
            pass

        def __enter__(self) -> Any:
            raise OSError("No org.freedesktop.secrets daemon available")

        def __exit__(self, *_args: object) -> None:
            return None

    saved = save_github_token(
        "ghp_fallback_1234567890",
        dbus_connector=_FailingDBus,
        token_file=token_file,
    )
    assert saved.backend == "file"
    loaded = load_github_token(dbus_connector=_FailingDBus, token_file=token_file)
    assert loaded.token == "ghp_fallback_1234567890"
    assert loaded.backend == "file"
    clear_github_token(dbus_connector=_FailingDBus, token_file=token_file)
    assert not token_file.exists()


def test_jeepney_secret_service_imports_when_installed() -> None:
    import dendro.core.github_api as github_api

    if importlib.util.find_spec("jeepney") is not None:
        assert github_api._HAS_JEEPNEY is True
        rule = github_api.MatchRule(
            path="/org/freedesktop/secrets/prompt/p1",
            interface="org.freedesktop.Secret.Prompt",
            member="Completed",
            type=github_api.MessageType.signal,
        )
        assert "Completed" in rule.serialise()
        assert github_api.message_bus is not None
    else:
        assert github_api._HAS_JEEPNEY is False


def test_secret_service_keepassxc_read_alias_prompt_and_unlock_flow(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import contextlib
    from collections import deque

    import dendro.core.github_api as github_api

    if not github_api._HAS_JEEPNEY:
        class _FakeMsgType:
            method_call = 1
            method_return = 2
            error = 3
            signal = 4

        class _FakeHeader:
            def __init__(
                self,
                message_type: int,
                path: str = "",
                interface: str = "",
                member: str = "",
            ) -> None:
                self.message_type = message_type
                self.fields = {
                    1: path,
                    2: interface,
                    3: member,
                }

        class _FakeMessage:
            def __init__(
                self,
                header: _FakeHeader,
                body: tuple[Any, ...] = (),
            ) -> None:
                self.header = header
                self.body = body

        class _FakeAddr:
            def __init__(
                self,
                object_path: str,
                bus_name: str | None = None,
                interface: str | None = None,
            ) -> None:
                self.object_path = object_path
                self.bus_name = bus_name
                self.interface = interface

        class _FakeMatchRule:
            def __init__(self, **kwargs: Any) -> None:
                self.kwargs = kwargs

            def serialise(self) -> str:
                return ",".join(f"{k}={v!r}" for k, v in self.kwargs.items())

        class _FakeBus:
            @staticmethod
            def AddMatch(rule: _FakeMatchRule) -> _FakeMessage:
                return _FakeMessage(
                    _FakeHeader(
                        _FakeMsgType.method_call,
                        "/org/freedesktop/DBus",
                        "org.freedesktop.DBus",
                        "AddMatch",
                    ),
                    (rule.serialise(),),
                )

            @staticmethod
            def RemoveMatch(rule: _FakeMatchRule) -> _FakeMessage:
                return _FakeMessage(
                    _FakeHeader(
                        _FakeMsgType.method_call,
                        "/org/freedesktop/DBus",
                        "org.freedesktop.DBus",
                        "RemoveMatch",
                    ),
                    (rule.serialise(),),
                )

        def _fake_new_call(
            addr: _FakeAddr,
            method: str,
            signature: str | None = None,
            body: tuple[Any, ...] = (),
        ) -> _FakeMessage:
            return _FakeMessage(
                _FakeHeader(
                    _FakeMsgType.method_call,
                    addr.object_path,
                    addr.interface or "",
                    method,
                ),
                body,
            )

        monkeypatch.setattr(github_api, "DBusAddress", _FakeAddr)
        monkeypatch.setattr(github_api, "MessageType", _FakeMsgType)
        monkeypatch.setattr(github_api, "MatchRule", _FakeMatchRule)
        monkeypatch.setattr(github_api, "message_bus", _FakeBus)
        monkeypatch.setattr(github_api, "new_method_call", _fake_new_call)
        fields_path = 1
        fields_iface = 2
        fields_member = 3
    else:
        from jeepney import HeaderFields

        fields_path = HeaderFields.path
        fields_iface = HeaderFields.interface
        fields_member = HeaderFields.member

    def _make_reply(body: tuple[Any, ...]) -> Any:
        if github_api._HAS_JEEPNEY:
            from jeepney import Endianness, Header

            hdr = Header(
                Endianness.little,
                github_api.MessageType.method_return,
                0,
                1,
                0,
                1,
                {},
            )
            return github_api.Message(hdr, body)
        hdr = type(
            "_H", (), {"message_type": github_api.MessageType.method_return}
        )()
        return type("_R", (), {"header": hdr, "body": body})()

    def _make_signal(path: str, body: tuple[Any, ...]) -> Any:
        if github_api._HAS_JEEPNEY:
            from jeepney import Endianness, Header, HeaderFields

            hdr = Header(
                Endianness.little,
                github_api.MessageType.signal,
                0,
                1,
                0,
                1,
                {
                    HeaderFields.path: path,
                    HeaderFields.interface: "org.freedesktop.Secret.Prompt",
                    HeaderFields.member: "Completed",
                },
            )
            return github_api.Message(hdr, body)
        return type("_S", (), {"body": body})()

    calls: list[tuple[str, str, str, tuple[Any, ...]]] = []
    stored_secret: dict[str, bytes] = {}
    prompt_results: dict[str, tuple[bool, Any]] = {}
    dismiss_unlock = {"value": False}
    item_path = "/org/freedesktop/secrets/collection/Passwords/item1"
    coll_path = "/org/freedesktop/secrets/collection/Passwords"

    class _FakeConn:
        def __init__(self, **_kw: Any) -> None:
            self._active_queues: list[deque[Any]] = []

        def __enter__(self) -> _FakeConn:
            return self

        def __exit__(self, *_args: object) -> None:
            return None

        @contextlib.contextmanager
        def filter(self, _rule: Any) -> Any:
            q: deque[Any] = deque(maxlen=1)
            self._active_queues.append(q)
            try:
                yield q
            finally:
                self._active_queues.remove(q)

        def recv_until_filtered(
            self, q: deque[Any], timeout: float | None = None
        ) -> Any:
            assert timeout is not None and timeout > 0
            return q.popleft()

        def send_and_get_reply(self, msg: Any, timeout: float | None = None) -> Any:
            fields = msg.header.fields
            path = str(fields.get(fields_path, ""))
            iface = str(fields.get(fields_iface, ""))
            member = str(fields.get(fields_member, ""))
            calls.append((path, iface, member, tuple(msg.body)))

            if iface == "org.freedesktop.DBus" and member in {
                "AddMatch",
                "RemoveMatch",
            }:
                return _make_reply(())
            if member == "OpenSession":
                return _make_reply((("s", ""), "/org/freedesktop/secrets/session/s1"))
            if member == "Close":
                return _make_reply(())
            if member == "ReadAlias":
                return _make_reply((coll_path,))
            if member == "Unlock":
                targets = list(msg.body[0])
                if dismiss_unlock["value"]:
                    p_path = "/org/freedesktop/secrets/prompt/unlock1"
                    prompt_results[p_path] = (True, ("ao", []))
                    return _make_reply(([], p_path))
                if targets == [item_path]:
                    p_path = "/org/freedesktop/secrets/prompt/unlock_item"
                    prompt_results[p_path] = (False, ("ao", [item_path]))
                    return _make_reply(([], p_path))
                return _make_reply((targets, "/"))
            if member == "CreateItem":
                assert path == coll_path
                _props, secret_struct, _replace = msg.body
                stored_secret[item_path] = bytes(secret_struct[2])
                p_path = "/org/freedesktop/secrets/prompt/create1"
                prompt_results[p_path] = (False, ("o", item_path))
                return _make_reply(("/", p_path))
            if member == "Prompt":
                dismissed, res = prompt_results[path]
                self._active_queues[-1].append(_make_signal(path, (dismissed, res)))
                return _make_reply(())
            if member == "SearchItems":
                found = [item_path] if item_path in stored_secret else []
                return _make_reply(([], found))
            if member == "GetSecrets":
                return _make_reply(
                    (
                        {
                            item_path: (
                                "/org/freedesktop/secrets/session/s1",
                                b"",
                                stored_secret[item_path],
                                "text/plain; charset=utf-8",
                            )
                        },
                    )
                )
            if member == "Delete":
                stored_secret.pop(path, None)
                return _make_reply(("/",))
            raise AssertionError(f"Unexpected D-Bus call: {iface}.{member} on {path}")

    token_file = tmp_path / "cfg" / "dendro" / "github_pat"
    saved = save_github_token(
        "ghp_keepassxc_1234567890",
        dbus_connector=_FakeConn,
        token_file=token_file,
    )
    assert saved.backend == "keyring"
    assert not token_file.exists()
    assert stored_secret[item_path] == b"ghp_keepassxc_1234567890"
    assert any(c[2] == "AddMatch" for c in calls)
    assert any(c[2] == "RemoveMatch" for c in calls)

    loaded = load_github_token(dbus_connector=_FakeConn, token_file=token_file)
    assert loaded.backend == "keyring"
    assert loaded.token == "ghp_keepassxc_1234567890"

    clear_github_token(dbus_connector=_FakeConn, token_file=token_file)
    assert item_path not in stored_secret

    # Dismissing Unlock must abort BEFORE CreateItem (no second prompt) and fall back to file
    calls.clear()
    dismiss_unlock["value"] = True
    fallback = save_github_token(
        "ghp_dismissed_1234567890",
        dbus_connector=_FakeConn,
        token_file=token_file,
    )
    assert fallback.backend == "file"
    assert not any(c[2] == "CreateItem" for c in calls)
    assert token_file.is_file()


def test_github_headers_and_host_scoped_authorization(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    headers = build_github_headers(
        "github_pat_secret_123456",
        etag='"abc123"',
    )
    assert headers["Accept"] == GITHUB_ACCEPT_HEADER
    assert headers["X-GitHub-Api-Version"] == GITHUB_API_VERSION
    assert headers["Authorization"] == "Bearer github_pat_secret_123456"
    assert headers["If-None-Match"] == '"abc123"'

    assert is_github_api_url("https://api.github.com/rate_limit") is True
    assert is_github_api_url("https://objects.githubusercontent.com/asset") is False
    assert is_github_api_url("http://api.github.com/rate_limit") is False

    seen_requests: list[tuple[str, dict[str, str]]] = []

    class _FakeOpener:
        def open(self, request: Any, timeout: float = 15.0) -> io.BytesIO:
            seen_requests.append((request.full_url, dict(request.header_items())))
            return io.BytesIO(b"{}")

    monkeypatch.setattr(
        "dendro.core.appimage_updater._build_https_opener", lambda: _FakeOpener()
    )

    _open_https(
        "https://api.github.com/repos/xyasharx/Dendro/releases/latest",
        extra_headers=headers,
    )
    _open_https(
        "https://objects.githubusercontent.com/github-production-release-asset/123",
        extra_headers=headers,
    )
    _open_https(
        "https://cdn.example.org/app.zsync",
        extra_headers=headers,
    )

    assert len(seen_requests) == 3
    api_hdrs = {k.lower(): v for k, v in seen_requests[0][1].items()}
    obj_hdrs = {k.lower(): v for k, v in seen_requests[1][1].items()}
    cdn_hdrs = {k.lower(): v for k, v in seen_requests[2][1].items()}
    assert api_hdrs["authorization"] == "Bearer github_pat_secret_123456"
    assert "authorization" not in obj_hdrs
    assert "authorization" not in cdn_hdrs


def test_parse_rate_limit_headers_primary_secondary_and_non_rate_403() -> None:
    future_reset = int(time.time()) + 125
    info = parse_rate_limit_headers(
        {
            "x-ratelimit-limit": "60",
            "x-ratelimit-remaining": "0",
            "x-ratelimit-used": "60",
            "x-ratelimit-reset": str(future_reset),
            "x-ratelimit-resource": "core",
        },
        status_code=403,
        authenticated=False,
    )
    assert info is not None
    assert info.rate_limited is True
    assert info.secondary_limit is False
    assert info.limit == 60
    assert info.remaining == 0
    assert info.seconds_until_reset() >= 120
    assert "m" in info.format_reset_countdown()

    secondary = parse_rate_limit_headers(
        {"Retry-After": "45"},
        status_code=429,
        authenticated=True,
        body_text="You have exceeded a secondary rate limit.",
    )
    assert secondary is not None
    assert secondary.rate_limited is True
    assert secondary.secondary_limit is True
    assert secondary.retry_after_seconds == 45
    assert secondary.seconds_until_reset() >= 40

    # A 403 with remaining > 0 and no rate-limit message is a permission error, not rate limit.
    non_limit_403 = parse_rate_limit_headers(
        {
            "x-ratelimit-limit": "5000",
            "x-ratelimit-remaining": "4990",
            "x-ratelimit-reset": str(future_reset),
        },
        status_code=403,
        authenticated=True,
        body_text="Resource not accessible by integration",
    )
    assert non_limit_403 is not None
    assert non_limit_403.rate_limited is False


def test_etag_cache_stores_and_resets_cleanly() -> None:
    url = "https://api.github.com/repos/example/sample/releases/latest"
    store_cached_github_etag(
        url, authenticated=True, etag='"e1"', payload={"tag_name": "v1"}
    )
    cached = get_cached_github_etag(url, authenticated=True)
    assert cached == ('"e1"', {"tag_name": "v1"})
    assert get_cached_github_etag(url, authenticated=False) is None

    reset_github_api_state()
    assert get_cached_github_etag(url, authenticated=True) is None


def test_fetch_github_rate_limit_handles_ok_401_and_403() -> None:
    future_reset = int(time.time()) + 300

    class _FakeResp(io.BytesIO):
        def __init__(self, data: bytes, headers: dict[str, str]) -> None:
            super().__init__(data)
            self.headers = headers

        def __enter__(self) -> _FakeResp:
            return self

        def __exit__(self, *_args: object) -> None:
            self.close()

    seen_headers: list[dict[str, str]] = []

    def _opener_ok(
        url: str, *, extra_headers: dict[str, str] | None = None, **_kw: Any
    ) -> _FakeResp:
        seen_headers.append(dict(extra_headers or {}))
        payload = json.dumps(
            {
                "resources": {
                    "core": {
                        "limit": 5000,
                        "remaining": 4998,
                        "used": 2,
                        "reset": future_reset,
                    }
                }
            }
        ).encode()
        return _FakeResp(
            payload,
            {
                "x-ratelimit-limit": "5000",
                "x-ratelimit-remaining": "4998",
                "x-ratelimit-used": "2",
                "x-ratelimit-reset": str(future_reset),
            },
        )

    res = fetch_github_rate_limit("ghp_validtoken123456", open_url=_opener_ok)
    assert res.status == "valid"
    assert res.rate_limit is not None
    assert res.rate_limit.limit == 5000
    assert res.rate_limit.remaining == 4998
    assert seen_headers[0]["Authorization"] == "Bearer ghp_validtoken123456"
    assert seen_headers[0]["X-GitHub-Api-Version"] == GITHUB_API_VERSION

    res_anon = fetch_github_rate_limit("", open_url=_opener_ok)
    assert res_anon.status == "unauthenticated"
    assert res_anon.authenticated is False

    def _opener_401(url: str, **_kw: Any) -> Any:
        raise urllib.error.HTTPError(
            url,
            401,
            "Unauthorized",
            Message(),
            io.BytesIO(b'{"message":"Bad credentials"}'),
        )

    res_401 = fetch_github_rate_limit("ghp_badtoken123456", open_url=_opener_401)
    assert res_401.status == "invalid_token"
    assert "401" in res_401.detail

    def _opener_403(url: str, **_kw: Any) -> Any:
        hdrs = Message()
        hdrs["x-ratelimit-limit"] = "60"
        hdrs["x-ratelimit-remaining"] = "0"
        hdrs["x-ratelimit-used"] = "60"
        hdrs["x-ratelimit-reset"] = str(future_reset)
        raise urllib.error.HTTPError(
            url,
            403,
            "Forbidden",
            hdrs,
            io.BytesIO(b'{"message":"API rate limit exceeded"}'),
        )

    res_403 = fetch_github_rate_limit("", open_url=_opener_403)
    assert res_403.status == "rate_limited"
    assert res_403.rate_limit is not None
    assert res_403.rate_limit.rate_limited is True


def test_appimage_updater_uses_pat_etag_304_and_reports_rate_limit_and_401(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    entry = _make_github_entry(tmp_path)
    save_github_token("ghp_testpat_1234567890")
    future_reset = int(time.time()) + 600

    class _FakeResp(io.BytesIO):
        def __init__(self, data: bytes, headers: dict[str, str]) -> None:
            super().__init__(data)
            self.headers = headers

        def __enter__(self) -> _FakeResp:
            return self

        def __exit__(self, *_args: object) -> None:
            self.close()

    local_sha1 = hashlib.sha1(
        Path(entry.file_path).read_bytes(), usedforsecurity=False
    ).hexdigest()
    zsync_text = (
        "zsync: 0.6.2\n"
        "Filename: Sample-1.0.0-x86_64.AppImage\n"
        "Blocksize: 2048\n"
        "Length: 68\n"
        "Hash-Lengths: 2,4,16\n"
        "URL: Sample-1.0.0-x86_64.AppImage\n"
        f"SHA-1: {local_sha1}\n\n"
    ).encode()
    release_json = json.dumps(
        {
            "tag_name": "v1.0.0",
            "assets": [
                {
                    "name": "Sample-1.0.0-x86_64.AppImage.zsync",
                    "browser_download_url": "https://github.com/example/sample/releases/download/v1.0.0/Sample-1.0.0-x86_64.AppImage.zsync",
                }
            ],
        }
    ).encode()

    recorded_requests: list[tuple[str, dict[str, str]]] = []
    call_count = {"api": 0}

    def _opener_with_etag(
        url: str, *, extra_headers: dict[str, str] | None = None, **_kw: Any
    ) -> _FakeResp:
        hdrs = dict(extra_headers or {})
        recorded_requests.append((url, hdrs))
        if url.startswith("https://api.github.com/"):
            call_count["api"] += 1
            if call_count["api"] == 1:
                return _FakeResp(
                    release_json,
                    {
                        "ETag": '"rel-v1"',
                        "x-ratelimit-limit": "5000",
                        "x-ratelimit-remaining": "4999",
                        "x-ratelimit-reset": str(future_reset),
                    },
                )
            assert hdrs.get("If-None-Match") == '"rel-v1"'
            err_hdrs = Message()
            err_hdrs["x-ratelimit-limit"] = "5000"
            err_hdrs["x-ratelimit-remaining"] = "4999"
            err_hdrs["x-ratelimit-reset"] = str(future_reset)
            raise urllib.error.HTTPError(
                url, 304, "Not Modified", err_hdrs, io.BytesIO(b"")
            )
        return _FakeResp(zsync_text, {"Content-Length": str(len(zsync_text))})

    monkeypatch.setattr("dendro.core.appimage_updater._open_https", _opener_with_etag)

    first = check_appimage_update(entry)
    assert first.status == "up_to_date"
    assert first.rate_limit is not None
    assert first.rate_limit.remaining == 4999
    assert recorded_requests[0][1]["Authorization"] == "Bearer ghp_testpat_1234567890"
    assert "Authorization" not in recorded_requests[1][1]

    # Second check receives HTTP 304 Not Modified and reuses cached JSON cleanly.
    second = check_appimage_update(entry)
    assert second.status == "up_to_date"

    # Rate limit (403 with remaining=0) produces status="rate_limited" + rate_limit info.
    clear_github_token()

    def _opener_rate_limited(url: str, **_kw: Any) -> Any:
        err_hdrs = Message()
        err_hdrs["x-ratelimit-limit"] = "60"
        err_hdrs["x-ratelimit-remaining"] = "0"
        err_hdrs["x-ratelimit-used"] = "60"
        err_hdrs["x-ratelimit-reset"] = str(future_reset)
        raise urllib.error.HTTPError(
            url,
            403,
            "Forbidden",
            err_hdrs,
            io.BytesIO(b'{"message":"API rate limit exceeded"}'),
        )

    monkeypatch.setattr(
        "dendro.core.appimage_updater._open_https", _opener_rate_limited
    )
    limited = check_appimage_update(entry)
    assert limited.status == "rate_limited"
    assert limited.rate_limit is not None
    assert limited.rate_limit.rate_limited is True
    assert "limit reached" in limited.detail.lower()
    assert "5,000" in limited.detail

    # HTTP 401 surfaces auth_error=True cleanly.
    def _opener_401(url: str, **_kw: Any) -> Any:
        raise urllib.error.HTTPError(
            url,
            401,
            "Unauthorized",
            Message(),
            io.BytesIO(b'{"message":"Bad credentials"}'),
        )

    monkeypatch.setattr("dendro.core.appimage_updater._open_https", _opener_401)
    bad_auth = check_appimage_update(entry)
    assert bad_auth.status == "error"
    assert bad_auth.auth_error is True
    assert "rejected" in bad_auth.detail.lower()
