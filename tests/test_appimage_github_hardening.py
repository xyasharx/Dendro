"""Headless protocol-level hardening tests for Component 16 (GitHub API & AppImage).

Covers:
- Clean subprocess import of all 5 C16 modules without loading ``PyQt6.QtGui``.
- Real ``jeepney`` 0.9.0 interfaces (``MatchRule``, ``message_bus.{AddMatch,RemoveMatch}``,
  ``open_dbus_connection``, ``DBusConnection.{filter,recv_until_filtered,send_and_get_reply}``).
- Narrow Secret Service fallback exceptions (``TypeError``/``ValueError`` bugs propagate).
- Multi-step Secret Service prompt/dismiss/timeout/cleanup/``AddMatch``-failure/malformed-body/
  multi-delete flows.
- Atomic token file persistence and symlink/FIFO/size/relative-XDG protections.
- GitHub REST rate limits (HTTP-date ``Retry-After``, secondary 60 s default wait,
  huge ``reset_epoch``), token-scoped LRU ETag cache with deepcopy isolation,
  closed ``HTTPError`` streams, CRLF header injection, and non-``str``/``bool`` guards.
- ELF ``SHT_NOBITS``, truncated ELF64, 512B/4KiB aligned payloads, and ``O_NONBLOCK`` FIFO.
- URL/glob validation, ``read_app_manager_installations`` string ``"false"``,
  bare-``str`` ``normalize_scan_directories``, sibling-dir ``_detect_appman_marker``,
  override locking & stale-key cleanup.
- ``.zsync`` header parsing (repeatable ``URL:``, ``Hash-Lengths`` bounds, unterminated cap),
  checksum parsing (multi-line, bare hash, spaces, BSD format, comments),
  ``set_appimage_executable`` non-widening, Desktop Entry Spec 1.5 ``Exec`` round-trip
  (``\\``, ``"``, ``$``, `` ` ``, ``%``) and ``[Desktop Entry]``-scoped version updates,
  ``install_local_appimage`` ``os.link``/dangling symlink/``EOPNOTSUPP`` fallback,
  and cancellable bounded subprocess (``SIGTERM``/``SIGKILL`` + output cap).
- Workers: 401 short-circuit, ``cancel_event`` forwarding + legacy 1-arg monkeypatch compat,
  partial-failure summary retention, deleted-``QObject`` safe emit, and ``pct <= 100``.
"""

from __future__ import annotations

import contextlib
import email.message
import errno
import hashlib
import inspect
import io
import json
import os
import stat
import struct
import subprocess
import sys
import threading
import time
import urllib.error
from collections import deque
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from pathlib import Path
from typing import Any

import pytest

from dendro.core import (
    appimage_elf,
    appimage_inventory,
    appimage_updater,
    appimage_workers,
    github_api,
)
from dendro.core.appimage_elf import (
    APPIMAGE_TYPE2_MAGIC,
    AppImageUpdateSpec,
    inspect_appimage_elf,
    parse_update_info,
    parse_user_update_source,
    read_app_manager_installations,
    read_desktop_entry_file,
    resolve_xdg_config_home,
    resolve_xdg_data_home,
    validate_https_url,
)
from dendro.core.appimage_inventory import (
    AppImageEntry,
    ExternalAppImageTools,
    _detect_appman_marker,
    load_custom_appimage_overrides,
    normalize_scan_directories,
    save_custom_appimage_override,
    scan_appimage_inventory,
)
from dendro.core.appimage_updater import (
    AppImageError,
    AppImageUpdateCheckResult,
    _parse_checksum_asset_for_file,
    _read_zsync_header_text,
    _run_bounded_subprocess,
    _update_desktop_entry_version,
    apply_appimage_update,
    install_local_appimage,
    integrate_desktop_entry,
    parse_zsync_header,
    run_external_companion_update,
    set_appimage_executable,
)
from dendro.core.github_api import (
    GitHubRateLimitInfo,
    build_github_headers,
    clear_github_token,
    extract_github_error_message,
    fetch_github_rate_limit,
    get_cached_github_etag,
    is_github_api_url,
    load_github_token,
    parse_rate_limit_headers,
    reset_github_api_state,
    save_github_token,
    store_cached_github_etag,
    token_cache_fingerprint,
    validate_github_token_format,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _make_minimal_type2_elf(
    *,
    payload_magic: bytes = b"hsqs",
    pad_to_alignment: int = 0,
    nobits_sh_offset: int | None = None,
) -> bytes:
    """Build a minimal ELF64 Type-2 AppImage with optional alignment and SHT_NOBITS."""
    # ELF64 header (64 bytes) followed by 2 section headers (128 bytes): NULL + .bss/.text
    e_shoff = 64
    e_shentsize = 64
    e_shnum = 2 if nobits_sh_offset is not None else 0
    e_ident = bytearray(16)
    e_ident[0:4] = b"\x7fELF"
    e_ident[4] = 2  # ELFCLASS64
    e_ident[5] = 1  # ELFDATA2LSB
    e_ident[6] = 1  # EV_CURRENT
    e_ident[8:11] = APPIMAGE_TYPE2_MAGIC
    ehdr = bytes(e_ident) + struct.pack(
        "<HHIQQQIHHHHHH",
        2,  # ET_EXEC
        62,  # EM_X86_64
        1,  # EV_CURRENT
        0,  # e_entry
        0,  # e_phoff
        e_shoff if e_shnum else 0,  # e_shoff
        0,  # e_flags
        64,  # e_ehsize
        0,  # e_phentsize
        0,  # e_phnum
        e_shentsize if e_shnum else 0,
        e_shnum,
        0,  # e_shstrndx
    )
    body = bytearray(ehdr)
    if nobits_sh_offset is not None:
        null_shdr = b"\x00" * 64
        # SHT_NOBITS == 8; deliberately huge sh_size/sh_offset that must not inflate elf_end.
        bss_shdr = struct.pack(
            "<IIQQQQIIQQ",
            0,  # sh_name
            8,  # SHT_NOBITS
            3,  # SHF_WRITE | SHF_ALLOC
            0,  # sh_addr
            nobits_sh_offset,  # sh_offset
            1024 * 1024,  # sh_size
            0,
            0,
            16,
            0,
        )
        body.extend(null_shdr)
        body.extend(bss_shdr)
    if pad_to_alignment > 0:
        rem = len(body) % pad_to_alignment
        if rem:
            body.extend(b"\x00" * (pad_to_alignment - rem))
    body.extend(payload_magic + b"\x00" * 128)
    return bytes(body)


def _sample_entry(
    file_path: Path,
    *,
    name: str = "DemoApp",
    version: str = "1.0.0",
    update_spec: AppImageUpdateSpec | None = None,
    manager_source: str = "Standalone",
    desktop_entry_path: str = "",
) -> AppImageEntry:
    return AppImageEntry(
        name=name,
        file_path=str(file_path),
        directory=str(file_path.parent),
        version=version,
        arch="x86_64",
        size_bytes=file_path.stat().st_size if file_path.exists() else 0,
        executable=True,
        appimage_type="Type 2",
        payload_fs="SquashFS",
        signed_elf=False,
        update_spec=update_spec,
        raw_update_info=update_spec.raw_info if update_spec else "",
        manager_source=manager_source,
        desktop_entry_path=desktop_entry_path,
    )


class _TrackingHttpResponse:
    def __init__(
        self,
        body: bytes,
        *,
        headers: dict[str, str] | None = None,
        chunks: list[bytes] | None = None,
    ) -> None:
        self._buf = io.BytesIO(body)
        self._chunks = deque(chunks) if chunks is not None else None
        self.headers = email.message.Message()
        for k, v in (headers or {}).items():
            self.headers[k] = v
        self.closed = False

    def read(self, n: int = -1) -> bytes:
        if self._chunks is not None:
            return self._chunks.popleft() if self._chunks else b""
        return self._buf.read(n)

    def close(self) -> None:
        self.closed = True

    def __enter__(self) -> _TrackingHttpResponse:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


class _TrackingHttpError(urllib.error.HTTPError):
    def __init__(
        self,
        url: str,
        code: int,
        msg: str,
        headers: dict[str, str] | None = None,
        body: bytes = b"",
    ) -> None:
        hdrs = email.message.Message()
        for k, v in (headers or {}).items():
            hdrs[k] = v
        super().__init__(url, code, msg, hdrs, io.BytesIO(body))
        self.was_closed = False

    def close(self) -> None:
        self.was_closed = True
        super().close()


# ---------------------------------------------------------------------------
# 1. Subprocess QtGui-free import & real jeepney 0.9.0 interface checks
# ---------------------------------------------------------------------------


def test_c16_modules_import_without_qtgui() -> None:
    code = (
        f"import sys; sys.path.insert(0, {str(REPO_ROOT)!r}); "
        "import dendro.core.appimage_elf, dendro.core.github_api, "
        "dendro.core.appimage_inventory, dendro.core.appimage_updater, "
        "dendro.core.appimage_workers; "
        "assert 'PyQt6.QtGui' not in sys.modules, 'PyQt6.QtGui loaded!'; "
        "assert 'PyQt6.QtWidgets' not in sys.modules, 'PyQt6.QtWidgets loaded!'"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


def test_jeepney_real_interface_signatures() -> None:
    assert github_api._HAS_JEEPNEY is True
    import jeepney
    from jeepney.auth import AuthenticationError, FDNegotiationError
    from jeepney.bus_messages import MatchRule, message_bus
    from jeepney.io.blocking import DBusConnection, open_dbus_connection
    from jeepney.low_level import SizeLimitError

    assert github_api.AuthenticationError is AuthenticationError
    assert github_api.FDNegotiationError is FDNegotiationError
    assert github_api.SizeLimitError is SizeLimitError
    assert github_api.open_dbus_connection is open_dbus_connection

    rule = MatchRule(
        path="/org/freedesktop/secrets/prompt/p1",
        interface="org.freedesktop.Secret.Prompt",
        member="Completed",
        type=jeepney.MessageType.signal,
    )
    add_msg = message_bus.AddMatch(rule)
    rem_msg = message_bus.RemoveMatch(rule)
    assert add_msg.header.fields[jeepney.HeaderFields.member] == "AddMatch"
    assert rem_msg.header.fields[jeepney.HeaderFields.member] == "RemoveMatch"

    recv_sig = inspect.signature(DBusConnection.recv_until_filtered)
    assert "timeout" in recv_sig.parameters
    assert recv_sig.parameters["timeout"].kind is inspect.Parameter.KEYWORD_ONLY
    assert "timeout" in inspect.signature(DBusConnection.send_and_get_reply).parameters
    assert "rule" in inspect.signature(DBusConnection.filter).parameters
    assert issubclass(AuthenticationError, ValueError)
    assert issubclass(SizeLimitError, ValueError)


# ---------------------------------------------------------------------------
# 2. Secret Service protocol-level multi-step & narrow-exception tests
# ---------------------------------------------------------------------------


def _dbus_reply(body: tuple[Any, ...], *, is_error: bool = False) -> Any:
    import jeepney

    parent = jeepney.new_method_call(
        jeepney.DBusAddress(
            "/org/freedesktop/secrets", bus_name="org.freedesktop.secrets"
        ),
        "Noop",
    )
    parent.header.serial = 1
    if is_error:
        msg = jeepney.new_error(parent, "org.freedesktop.DBus.Error.Failed")
    else:
        msg = jeepney.new_method_return(parent)
    msg.body = body
    return msg


def _dbus_signal(path: str, body: tuple[Any, ...]) -> Any:
    import jeepney

    sig = jeepney.new_signal(
        jeepney.DBusAddress(path, interface="org.freedesktop.Secret.Prompt"),
        "Completed",
        "",
        (),
    )
    sig.body = body
    return sig


def test_secret_service_propagates_typeerror_and_valueerror_bugs(
    tmp_path: Path,
) -> None:
    token_file = tmp_path / "github_pat"

    class _BuggyTypeError:
        def __init__(self, **_kw: Any) -> None:
            raise TypeError("unexpected internal signature mismatch")

    class _BuggyValueError:
        def __init__(self, **_kw: Any) -> None:
            raise ValueError("bug in caller logic")

    with pytest.raises(TypeError, match="signature mismatch"):
        load_github_token(dbus_connector=_BuggyTypeError, token_file=token_file)
    with pytest.raises(ValueError, match="bug in caller"):
        save_github_token(
            "ghp_1234567890abcdef",
            dbus_connector=_BuggyValueError,
            token_file=token_file,
        )
    with pytest.raises(TypeError):
        clear_github_token(dbus_connector=_BuggyTypeError, token_file=token_file)


def test_secret_service_prompt_timeout_dismiss_and_cleanup(tmp_path: Path) -> None:
    import jeepney

    calls: list[str] = []
    closed_session = False

    class _TimeoutConn:
        def __init__(self, **_kw: Any) -> None:
            self._queue: deque[Any] = deque()

        def __enter__(self) -> _TimeoutConn:
            return self

        def __exit__(self, *_exc: object) -> None:
            pass

        def filter(self, rule: Any) -> Any:
            assert isinstance(rule, jeepney.MatchRule)
            return contextlib.nullcontext(self._queue)

        def send_and_get_reply(self, msg: Any, timeout: float | None = None) -> Any:
            nonlocal closed_session
            member = msg.header.fields[jeepney.HeaderFields.member]
            calls.append(member)
            if member == "OpenSession":
                return _dbus_reply((("s", ""), "/org/freedesktop/secrets/session/s1"))
            if member == "SearchItems":
                return _dbus_reply(([], ["/org/freedesktop/secrets/item/1"]))
            if member == "Unlock":
                return _dbus_reply(([], "/org/freedesktop/secrets/prompt/p_timeout"))
            if member in {"AddMatch", "RemoveMatch", "Prompt", "Dismiss"}:
                return _dbus_reply(())
            if member == "Close":
                closed_session = True
                return _dbus_reply(())
            raise AssertionError(f"Unexpected call {member}")

        def recv_until_filtered(
            self, _queue: Any, *, timeout: float | None = None
        ) -> Any:
            assert timeout is not None
            raise TimeoutError("prompt timed out")

    token_file = tmp_path / "github_pat"
    res = load_github_token(dbus_connector=_TimeoutConn, token_file=token_file)
    assert res.backend == "none"
    assert "AddMatch" in calls
    assert "Dismiss" in calls
    assert "RemoveMatch" in calls
    assert calls.index("Dismiss") < calls.index("RemoveMatch")
    assert closed_session is True


def test_secret_service_skips_removematch_when_addmatch_errors(tmp_path: Path) -> None:
    import jeepney

    calls: list[str] = []

    class _AddMatchErrorConn:
        def __init__(self, **_kw: Any) -> None:
            self._queue: deque[Any] = deque()

        def __enter__(self) -> _AddMatchErrorConn:
            return self

        def __exit__(self, *_exc: object) -> None:
            pass

        def filter(self, _rule: Any) -> Any:
            return contextlib.nullcontext(self._queue)

        def send_and_get_reply(self, msg: Any, timeout: float | None = None) -> Any:
            member = msg.header.fields[jeepney.HeaderFields.member]
            calls.append(member)
            if member == "OpenSession":
                return _dbus_reply((("s", ""), "/org/freedesktop/secrets/session/s1"))
            if member == "SearchItems":
                return _dbus_reply(([], ["/org/freedesktop/secrets/item/1"]))
            if member == "Unlock":
                return _dbus_reply(([], "/org/freedesktop/secrets/prompt/p1"))
            if member == "AddMatch":
                return _dbus_reply((), is_error=True)
            if member == "Prompt":
                self._queue.append(
                    _dbus_signal(
                        "/org/freedesktop/secrets/prompt/p1",
                        (True, ("ao", [])),
                    )
                )
                return _dbus_reply(())
            if member == "Close":
                return _dbus_reply(())
            raise AssertionError(f"Unexpected call {member}")

        def recv_until_filtered(
            self, queue: Any, *, timeout: float | None = None
        ) -> Any:
            return queue.popleft()

    res = load_github_token(
        dbus_connector=_AddMatchErrorConn, token_file=tmp_path / "github_pat"
    )
    assert res.backend == "none"
    assert "RemoveMatch" not in calls


def test_secret_service_malformed_body_and_multi_delete_continues(
    tmp_path: Path,
) -> None:
    import jeepney

    class _MalformedReplyConn:
        def __init__(self, **_kw: Any) -> None:
            pass

        def __enter__(self) -> _MalformedReplyConn:
            return self

        def __exit__(self, *_exc: object) -> None:
            pass

        def send_and_get_reply(self, _msg: Any, timeout: float | None = None) -> Any:
            # OpenSession must return 2 elements; 1 element should trigger fallback cleanly.
            return _dbus_reply(("only-one",))

    token_file = tmp_path / "github_pat"
    assert (
        load_github_token(
            dbus_connector=_MalformedReplyConn, token_file=token_file
        ).backend
        == "none"
    )

    deleted_paths: list[str] = []

    class _MultiDeleteConn:
        def __init__(self, **_kw: Any) -> None:
            self._queue: deque[Any] = deque()

        def __enter__(self) -> _MultiDeleteConn:
            return self

        def __exit__(self, *_exc: object) -> None:
            pass

        def filter(self, _rule: Any) -> Any:
            return contextlib.nullcontext(self._queue)

        def send_and_get_reply(self, msg: Any, timeout: float | None = None) -> Any:
            member = msg.header.fields[jeepney.HeaderFields.member]
            path = msg.header.fields[jeepney.HeaderFields.path]
            if member == "SearchItems":
                return _dbus_reply(
                    (
                        [
                            "/org/freedesktop/secrets/item/a",
                            "/org/freedesktop/secrets/item/b",
                        ],
                        [],
                    )
                )
            if member == "Delete":
                deleted_paths.append(path)
                if path.endswith("/a"):
                    return _dbus_reply(("/org/freedesktop/secrets/prompt/del_a",))
                return _dbus_reply(("/",))
            if member in {"AddMatch", "RemoveMatch"}:
                return _dbus_reply(())
            if member == "Prompt":
                # Dismiss first item delete prompt; second item must still be deleted.
                self._queue.append(_dbus_signal(path, (True, ("s", ""))))
                return _dbus_reply(())
            raise AssertionError(f"Unexpected call {member}")

        def recv_until_filtered(
            self, queue: Any, *, timeout: float | None = None
        ) -> Any:
            return queue.popleft()

    token_file.write_text("ghp_1234567890abcdef", encoding="utf-8")
    clear_github_token(dbus_connector=_MultiDeleteConn, token_file=token_file)
    assert deleted_paths == [
        "/org/freedesktop/secrets/item/a",
        "/org/freedesktop/secrets/item/b",
    ]
    assert not token_file.exists()


def test_secret_service_empty_unlock_and_auth_error_fallback(tmp_path: Path) -> None:
    import jeepney

    calls: list[str] = []

    class _EmptyUnlockConn:
        def __init__(self, **_kw: Any) -> None:
            self._queue: deque[Any] = deque()

        def __enter__(self) -> _EmptyUnlockConn:
            return self

        def __exit__(self, *_exc: object) -> None:
            pass

        def filter(self, _rule: Any) -> Any:
            return contextlib.nullcontext(self._queue)

        def send_and_get_reply(self, msg: Any, timeout: float | None = None) -> Any:
            member = msg.header.fields[jeepney.HeaderFields.member]
            calls.append(member)
            if member == "OpenSession":
                return _dbus_reply((("s", ""), "/org/freedesktop/secrets/session/s1"))
            if member == "ReadAlias":
                return _dbus_reply(("/org/freedesktop/secrets/collection/default",))
            if member == "Unlock":
                return _dbus_reply(([], "/org/freedesktop/secrets/prompt/u1"))
            if member in {"AddMatch", "RemoveMatch", "Close"}:
                return _dbus_reply(())
            if member == "Prompt":
                self._queue.append(
                    _dbus_signal(
                        msg.header.fields[jeepney.HeaderFields.path],
                        (False, ("ao", [])),
                    )
                )
                return _dbus_reply(())
            raise AssertionError(f"Unexpected call {member}")

        def recv_until_filtered(
            self, queue: Any, *, timeout: float | None = None
        ) -> Any:
            return queue.popleft()

    tf = tmp_path / "github_pat"
    saved = save_github_token(
        "ghp_1234567890abcdef", dbus_connector=_EmptyUnlockConn, token_file=tf
    )
    assert saved.backend == "file"
    assert "CreateItem" not in calls

    class _AuthErrConn:
        def __init__(self, **_kw: Any) -> None:
            raise github_api.AuthenticationError(b"REJECTED")

    assert (
        load_github_token(dbus_connector=_AuthErrConn, token_file=tf).token
        == "ghp_1234567890abcdef"
    )


# ---------------------------------------------------------------------------
# 3. Token file hardening & XDG relative path handling
# ---------------------------------------------------------------------------


def test_token_file_symlink_fifo_size_and_relative_xdg(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("DBUS_SESSION_BUS_ADDRESS", raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", "relative/cfg")
    monkeypatch.setenv("XDG_DATA_HOME", "relative/data")
    assert resolve_xdg_config_home() == Path.home() / ".config"
    assert resolve_xdg_data_home() == Path.home() / ".local" / "share"

    # Symlink read must be rejected via O_NOFOLLOW; save replaces symlink without writing target.
    real_target = tmp_path / "decoy.txt"
    real_target.write_text("DO_NOT_OVERWRITE", encoding="utf-8")
    link_path = tmp_path / "cfg" / "github_pat"
    link_path.parent.mkdir()
    link_path.symlink_to(real_target)
    assert load_github_token(token_file=link_path).backend == "none"

    saved = save_github_token("ghp_abcdef1234567890", token_file=link_path)
    assert saved.backend == "file"
    assert not link_path.is_symlink()
    assert real_target.read_text(encoding="utf-8") == "DO_NOT_OVERWRITE"
    assert stat.S_IMODE(link_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(link_path.parent.stat().st_mode) == 0o700

    # Oversized token file is ignored.
    big = tmp_path / "big_pat"
    big.write_text("a" * 5000, encoding="utf-8")
    assert load_github_token(token_file=big).backend == "none"

    # FIFO does not block due to O_NONBLOCK and is ignored because not S_ISREG.
    fifo = tmp_path / "pat_fifo"
    os.mkfifo(fifo)
    assert load_github_token(token_file=fifo).backend == "none"


# ---------------------------------------------------------------------------
# 4. GitHub REST API rate limits, ETag scoping, HTTPError close, CRLF
# ---------------------------------------------------------------------------


def test_github_rate_limit_http_date_secondary_and_huge_epoch() -> None:
    now_dt = datetime(2026, 12, 15, 12, 0, 0, tzinfo=UTC)
    now_ts = now_dt.timestamp()
    retry_dt = now_dt + timedelta(seconds=120)
    info = parse_rate_limit_headers(
        {
            "Retry-After": format_datetime(retry_dt, usegmt=True),
            "X-RateLimit-Limit": "5000",
            "X-RateLimit-Remaining": "4999",
            "X-RateLimit-Reset": str(int(now_ts) + 3600),
        },
        status_code=429,
        body_text="You have exceeded a secondary rate limit",
        authenticated=True,
        now=now_ts,
    )
    assert info is not None
    assert info.secondary_limit is True
    assert info.retry_after_seconds == 120
    assert info.seconds_until_reset(now=now_ts) == 120

    # Secondary limit with remaining > 0 and no Retry-After defaults to 60 s, not 3600 s.
    sec = GitHubRateLimitInfo(
        limit=5000,
        remaining=4500,
        used=500,
        reset_epoch=int(now_ts) + 3600,
        resource="core",
        authenticated=True,
        rate_limited=True,
        secondary_limit=True,
        retry_after_seconds=None,
        checked_at_epoch=int(now_ts),
    )
    assert sec.seconds_until_reset(now=now_ts + 10) == 50

    # Huge reset_epoch must not raise OverflowError/OSError in format_reset_local_time.
    huge = GitHubRateLimitInfo(
        limit=60,
        remaining=0,
        used=60,
        reset_epoch=10**18,
        resource="core",
        authenticated=False,
    )
    assert huge.format_reset_local_time() == ""


def test_github_etag_token_scoping_deepcopy_and_validation() -> None:
    reset_github_api_state()
    url = "https://api.github.com/repos/a/b/releases/latest"
    k1 = token_cache_fingerprint("ghp_token_one_123456")
    k2 = token_cache_fingerprint("ghp_token_two_123456")
    assert k1 != k2

    payload = {"tag_name": "v1.0", "nested": [1, 2]}
    store_cached_github_etag(
        url, authenticated=True, etag='W/"1"', payload=payload, token_key=k1
    )
    assert get_cached_github_etag(url, authenticated=True, token_key=k2) is None
    hit = get_cached_github_etag(url, authenticated=True, token_key=k1)
    assert hit is not None
    hit[1]["nested"].append(999)
    hit2 = get_cached_github_etag(url, authenticated=True, token_key=k1)
    assert hit2 is not None and hit2[1]["nested"] == [1, 2]

    # Header injection & URL validation
    with pytest.raises(ValueError):
        build_github_headers("ghp_valid\r\nX-Evil: 1")
    with pytest.raises(ValueError):
        build_github_headers("", accept="application/json\nX-Evil: 1")
    headers = build_github_headers("", etag='W/"bad\r\n"')
    assert "If-None-Match" not in headers
    with pytest.raises(ValueError):
        validate_github_token_format(12345)  # type: ignore[arg-type]

    assert is_github_api_url("https://api.github.com/rate_limit")
    assert is_github_api_url("https://api.github.com:443/rate_limit")
    assert not is_github_api_url("https://user@api.github.com/rate_limit")
    assert not is_github_api_url("https://api.github.com:8443/rate_limit")
    assert not is_github_api_url("https://api.github.com\\@evil.com/")
    assert not is_github_api_url("https://api.github.com/rate_limit\r\n")
    assert (
        extract_github_error_message(b'{"message":"bad\\u001b[31m msg"}') == "bad msg"
    )


def test_fetch_github_rate_limit_closes_httperror_and_preserves_zero() -> None:
    err = _TrackingHttpError(
        github_api.GITHUB_RATE_LIMIT_URL,
        401,
        "Unauthorized\r\nInjected",
        {},
        b'{"message":"Bad credentials"}',
    )

    def _raise_401(_url: str, **_kw: Any) -> Any:
        raise err

    res = fetch_github_rate_limit("ghp_1234567890abcdef", open_url=_raise_401)
    assert res.status == "invalid_token"
    assert err.was_closed is True

    # Boolean values must be rejected; explicit 0 limit must be preserved.
    body = json.dumps(
        {
            "resources": {
                "core": {"limit": 0, "remaining": 0, "used": True, "reset": 100}
            }
        }
    ).encode("utf-8")
    res_ok = fetch_github_rate_limit(
        "", open_url=lambda _u, **_kw: _TrackingHttpResponse(body)
    )
    assert res_ok.status == "rate_limited"
    assert res_ok.rate_limit is not None
    assert res_ok.rate_limit.limit == 0
    assert res_ok.rate_limit.remaining == 0

    # Non-str token rejected cleanly; cancel_event raises InterruptedError.
    assert fetch_github_rate_limit(123).status == "error"  # type: ignore[arg-type]
    ev = threading.Event()
    ev.set()
    with pytest.raises(InterruptedError):
        fetch_github_rate_limit("", cancel_event=ev)


# ---------------------------------------------------------------------------
# 5. ELF parsing, URL/glob validation, inventory, and AppManager JSON
# ---------------------------------------------------------------------------


def test_elf_nobits_aligned_payload_truncated_and_fifo(tmp_path: Path) -> None:
    p_align = tmp_path / "aligned.AppImage"
    p_align.write_bytes(_make_minimal_type2_elf(pad_to_alignment=4096))
    meta = inspect_appimage_elf(p_align)
    assert meta.is_appimage is True
    assert meta.payload_fs == "SquashFS"

    p_nobits = tmp_path / "nobits.AppImage"
    p_nobits.write_bytes(
        _make_minimal_type2_elf(pad_to_alignment=512, nobits_sh_offset=999_999)
    )
    meta_nb = inspect_appimage_elf(p_nobits)
    assert meta_nb.is_appimage is True
    assert meta_nb.payload_fs == "SquashFS"

    # Truncated 52-byte ELF64 must not be misread as ELF32.
    p_trunc = tmp_path / "trunc.AppImage"
    p_trunc.write_bytes(
        b"\x7fELF\x02\x01\x01" + b"\x00" + APPIMAGE_TYPE2_MAGIC + b"\x00" * 41
    )
    meta_tr = inspect_appimage_elf(p_trunc)
    assert meta_tr.is_appimage is False

    fifo = tmp_path / "fifo.AppImage"
    os.mkfifo(fifo)
    assert inspect_appimage_elf(fifo).is_elf is False


def test_url_glob_and_appmanager_json_and_inventory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert (
        validate_https_url("https://example.com/a.AppImage")
        == "https://example.com/a.AppImage"
    )
    assert validate_https_url("https://user:pass@example.com/a") is None
    assert validate_https_url("https://example.com:99999/a") is None
    assert validate_https_url("https://example.com/a\\b") is None
    assert validate_https_url("https://example.com/a\n") is None

    # Excessive glob wildcards rejected in parse_update_info.
    bad_spec = parse_update_info("gh-releases-zsync|owner|repo|latest|" + "*a" * 20)
    assert bad_spec is None or not bad_spec.supported_builtin
    dotgit = parse_user_update_source("https://github.com/owner/.git")
    assert dotgit is None or (
        not dotgit.supported_builtin and dotgit.transport != "github-releases"
    )
    pling = parse_update_info("pling-v1-zsync|12345|foo|bar")
    assert pling is not None and not pling.supported_builtin

    # read_app_manager_installations treats string "false" as False and skips NUL paths.
    reg = tmp_path / "installations.json"
    app_p = tmp_path / "Demo.AppImage"
    reg.write_text(
        json.dumps(
            [
                {
                    "name": "Demo",
                    "installed_path": str(app_p),
                    "prerelease_enabled": "false",
                    "updates_enabled": "false",
                    "is_extracted": "false",
                    "version": "2.0",
                },
                {"name": "Bad", "installed_path": "/tmp/bad\x00.AppImage"},
            ]
        ),
        encoding="utf-8",
    )
    recs = read_app_manager_installations(reg)
    assert len(recs) >= 1
    rec = recs[str(app_p)]
    assert rec.prerelease_enabled is False
    assert rec.updates_enabled is False
    assert rec.is_extracted is False

    # Bare str/PathLike rejected by normalize_scan_directories.
    with pytest.raises(TypeError):
        normalize_scan_directories("/tmp/apps")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        normalize_scan_directories(tmp_path)  # type: ignore[arg-type]

    # Sibling AM-backup directory must NOT match XDG_DATA_HOME/AM.
    data_home = tmp_path / "share"
    (data_home / "AM").mkdir(parents=True)
    sibling = data_home / "AM-backup"
    sibling.mkdir()
    monkeypatch.setenv("XDG_DATA_HOME", str(data_home))
    assert _detect_appman_marker(sibling / "Tool.AppImage") is False
    assert _detect_appman_marker(data_home / "AM" / "Tool.AppImage") is True

    # Override save pops stale non-canonical key when symlink alias is saved.
    store: dict[str, Any] = {}

    class _FakeSettings:
        def value(self, k: str, default: Any = None) -> Any:
            return store.get(k, default)

        def setValue(self, k: str, v: Any) -> None:
            store[k] = v

        def sync(self) -> None:
            pass

    monkeypatch.setattr(
        "dendro.core.settings.get_app_settings", lambda: _FakeSettings()
    )
    real_app = tmp_path / "Real.AppImage"
    real_app.write_bytes(_make_minimal_type2_elf())
    alias = tmp_path / "Alias.AppImage"
    alias.symlink_to(real_app)
    store[appimage_inventory.APPIMAGE_CUSTOM_OVERRIDES_PREFERENCE] = json.dumps(
        {
            str(alias): {
                "update_url": "https://github.com/o/r",
                "recorded_version": "1.0",
            }
        }
    )
    save_custom_appimage_override(str(alias), recorded_version="2.0")
    loaded = load_custom_appimage_overrides()
    assert str(alias) not in loaded
    assert loaded[str(real_app.resolve())].recorded_version == "2.0"

    # Cancelled scan returns immediately without touching filesystem entries.
    ev = threading.Event()
    ev.set()
    inv = scan_appimage_inventory((tmp_path,), cancel_event=ev)
    assert inv.entries == ()


# ---------------------------------------------------------------------------
# 6. Updater: zsync, checksums, chmod, desktop Exec, install, subprocess
# ---------------------------------------------------------------------------


def test_zsync_header_and_checksum_hardening(monkeypatch: pytest.MonkeyPatch) -> None:
    # Unterminated header filling max bytes raises AppImageError.
    monkeypatch.setattr(
        appimage_updater,
        "_open_https",
        lambda _u, **_kw: _TrackingHttpResponse(b"X" * (300 * 1024)),
    )
    with pytest.raises(AppImageError, match="terminator"):
        _read_zsync_header_text("https://example.com/app.zsync")

    # Repeatable URL: skips non-HTTPS and picks first valid HTTPS.
    meta = parse_zsync_header(
        "zsync: 0.6.2\nBlocksize: 2048\nHash-Lengths: 2,4,16\n"
        "URL: http://insecure.example/a.AppImage\n"
        "URL: https://cdn.example/a.AppImage\n",
        base_url="https://example.com/a.zsync",
    )
    assert meta.download_url == "https://cdn.example/a.AppImage"

    # Malformed Hash-Lengths rejected (wrong count / out-of-range rsum/strong).
    for bad_hl in ("2,4", "0,4,16", "2,5,16", "2,4,17", "2,4,3"):
        with pytest.raises(AppImageError):
            parse_zsync_header(
                f"zsync: 0.6.2\nBlocksize: 2048\nHash-Lengths: {bad_hl}\n",
                base_url="https://example.com/a.zsync",
            )

    # Checksum parsing: bare hash rejected in multi-line or when allow_bare_hash=False.
    h1 = "a" * 64
    h2 = "b" * 64
    assert (
        _parse_checksum_asset_for_file(h1, "My App.AppImage", allow_bare_hash=True)
        == h1
    )
    assert (
        _parse_checksum_asset_for_file(h1, "My App.AppImage", allow_bare_hash=False)
        == ""
    )
    assert _parse_checksum_asset_for_file(f"{h1}\n{h2}\n", "My App.AppImage") == ""
    assert (
        _parse_checksum_asset_for_file(
            f"# comment\n{h1}  My App.AppImage\n", "My App.AppImage"
        )
        == h1
    )
    assert (
        _parse_checksum_asset_for_file(
            f"SHA256 (./My App.AppImage) = {h2.upper()}\n", "My App.AppImage"
        )
        == h2
    )


def test_chmod_desktop_exec_roundtrip_and_version_update(tmp_path: Path) -> None:
    app = tmp_path / 'My "App" $1 `x` \\ 100%.AppImage'
    app.write_bytes(_make_minimal_type2_elf())
    os.chmod(app, 0o600)
    set_appimage_executable(str(app), executable=True)
    # 0o600 must NOT widen to 0o755; it becomes 0o700.
    assert stat.S_IMODE(app.stat().st_mode) == 0o700
    set_appimage_executable(str(app), executable=False)
    assert stat.S_IMODE(app.stat().st_mode) == 0o600

    # Group-readable 0o640 gets group-exec -> 0o750 (still no other bits).
    os.chmod(app, 0o640)
    set_appimage_executable(str(app), executable=True)
    assert stat.S_IMODE(app.stat().st_mode) == 0o750

    apps_dir = tmp_path / "applications"
    entry = _sample_entry(app, name="Special", version="1.0")
    desktop = integrate_desktop_entry(entry, applications_dir=apps_dir)
    parsed = read_desktop_entry_file(desktop)
    assert parsed is not None
    assert parsed.tryexec_line == str(app)
    assert appimage_elf._extract_exec_binary(parsed.exec_line) == str(app)

    # _update_desktop_entry_version modifies only [Desktop Entry], not [Desktop Action].
    desktop.write_text(
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=Special\n"
        "\n"
        "[Desktop Action NewWin]\n"
        "Name=New\n"
        "X-AppImage-Version=keep-me\n",
        encoding="utf-8",
    )
    _update_desktop_entry_version(desktop, "2.5")
    text = desktop.read_text(encoding="utf-8")
    entry_sec, action_sec = text.split("[Desktop Action NewWin]", 1)
    assert "X-AppImage-Version=2.5" in entry_sec
    assert "X-AppImage-Version=keep-me" in action_sec


def test_install_local_appimage_dangling_symlink_and_eopnotsupp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    src = tmp_path / "Tool.AppImage"
    src.write_bytes(_make_minimal_type2_elf())
    dest_dir = tmp_path / "Apps"
    dest_dir.mkdir()
    dangling = dest_dir / "Tool.AppImage"
    dangling.symlink_to(tmp_path / "nonexistent")
    with pytest.raises(AppImageError, match="already exists"):
        install_local_appimage(src, dest_dir)
    dangling.unlink()

    # EOPNOTSUPP fallback to os.replace succeeds when destination absent.
    def _fail_link(_s: Any, _d: Any) -> None:
        raise OSError(errno.EOPNOTSUPP, "hard links unsupported")

    monkeypatch.setattr(os, "link", _fail_link)
    installed = install_local_appimage(src, dest_dir)
    assert installed == dest_dir / "Tool.AppImage"
    assert installed.is_file()


def test_run_bounded_subprocess_cancel_sigkill_and_output_cap(tmp_path: Path) -> None:
    # Output cap (stdout > cap does not blow memory and completes cleanly).
    rc, out, _err = _run_bounded_subprocess(
        [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'A'*20000)"],
        timeout=10,
        max_output_bytes=1024,
    )
    assert rc == 0
    assert len(out) == 1024

    # Cancellation terminates a process ignoring SIGTERM via SIGKILL escalation.
    cancel = threading.Event()
    pid_file = tmp_path / "child.pid"
    script = (
        f"import os, signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); "
        f"open({str(pid_file)!r}, 'w').write(str(os.getpid())); time.sleep(60)"
    )

    def _trigger() -> None:
        for _ in range(100):
            if pid_file.exists():
                break
            time.sleep(0.02)
        cancel.set()

    t = threading.Thread(target=_trigger, daemon=True)
    t.start()
    with pytest.raises(InterruptedError):
        _run_bounded_subprocess(
            [sys.executable, "-c", script], timeout=15, cancel_event=cancel
        )
    t.join(timeout=5)
    if pid_file.exists():
        pid = int(pid_file.read_text(encoding="utf-8"))
        with pytest.raises(ProcessLookupError):
            os.kill(pid, 0)

    # Rejects leading-dash / traversal AppMan package names.
    bad_entry = _sample_entry(
        tmp_path / "-evil" / "x.AppImage", name="..bad", manager_source="AppMan"
    )
    with pytest.raises(AppImageError, match="unsupported characters"):
        run_external_companion_update(
            bad_entry, ExternalAppImageTools(appman_path="/usr/bin/appman")
        )


def test_apply_appimage_update_cancels_before_replace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orig = b"ORIGINAL_BYTES"
    target = tmp_path / "Demo.AppImage"
    target.write_bytes(orig)
    new_blob = _make_minimal_type2_elf()
    sha256 = hashlib.sha256(new_blob).hexdigest()
    cancel = threading.Event()

    def _on_progress(_done: int, _total: int) -> None:
        cancel.set()

    monkeypatch.setattr(
        appimage_updater,
        "_open_https",
        lambda _u, **_kw: _TrackingHttpResponse(
            new_blob, headers={"content-length": str(len(new_blob))}
        ),
    )
    with pytest.raises(InterruptedError):
        apply_appimage_update(
            _sample_entry(target),
            AppImageUpdateCheckResult(
                file_path=str(target),
                status="update_available",
                download_url="https://example.com/new.AppImage",
                expected_sha256=sha256,
            ),
            progress_cb=_on_progress,
            cancel_event=cancel,
        )
    assert target.read_bytes() == orig
    assert not list(tmp_path.glob(".dendro-appimage-*"))


# ---------------------------------------------------------------------------
# 7. Workers: 401 short-circuit, compat forwarding, partial failure, deleted QObject
# ---------------------------------------------------------------------------


def test_workers_auth_short_circuit_partial_failure_pct_and_deleted_qobject(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    gh_spec = AppImageUpdateSpec(
        transport="github-releases",
        raw_info="https://github.com/o/r",
        owner="o",
        repo="r",
        release_tag="latest",
        supported_builtin=True,
    )
    e1 = _sample_entry(tmp_path / "a.AppImage", name="A", update_spec=gh_spec)
    e2 = _sample_entry(tmp_path / "b.AppImage", name="B", update_spec=gh_spec)
    checked_calls = 0

    def _fake_check(entry: AppImageEntry, **_kw: Any) -> AppImageUpdateCheckResult:
        nonlocal checked_calls
        checked_calls += 1
        return AppImageUpdateCheckResult(
            file_path=entry.file_path,
            status="error",
            detail="HTTP 401 rejected",
            auth_error=True,
        )

    monkeypatch.setattr(appimage_workers, "check_appimage_update", _fake_check)
    worker = appimage_workers.AppImageUpdateCheckWorker(
        (e1, e2), ExternalAppImageTools()
    )
    finished: list[tuple[AppImageUpdateCheckResult, ...]] = []
    worker.signals.finished.connect(finished.append)
    worker.run()
    assert checked_calls == 1
    assert len(finished) == 1 and len(finished[0]) == 2
    assert all(r.auth_error for r in finished[0])

    # Partial failure retains summary of already-updated first entry & clamps pct <= 100.
    pcts: list[int] = []

    def _fake_apply(
        entry: AppImageEntry, _chk: AppImageUpdateCheckResult, **kw: Any
    ) -> str:
        cb = kw["progress_cb"]
        cb(150, 100)  # Exceeds declared Content-Length -> must clamp to 100.
        if entry.name == "A":
            return "Updated A."
        raise AppImageError("B failed checksum.")

    monkeypatch.setattr(appimage_workers, "apply_appimage_update", _fake_apply)

    def _chk_ok(path_str: str) -> AppImageUpdateCheckResult:
        return AppImageUpdateCheckResult(
            file_path=path_str,
            status="update_available",
            download_url="https://example.com/x",
        )

    apply_w = appimage_workers.AppImageApplyUpdateWorker(
        ((e1, _chk_ok(e1.file_path)), (e2, _chk_ok(e2.file_path))),
        ExternalAppImageTools(),
    )
    failed_msgs: list[str] = []
    apply_w.signals.progress.connect(lambda cur, _tot, _m: pcts.append(cur))
    apply_w.signals.failed.connect(failed_msgs.append)
    apply_w.run()
    assert pcts and all(0 <= p <= 100 for p in pcts)
    assert len(failed_msgs) == 1
    assert "Updated A." in failed_msgs[0]
    assert "B failed checksum." in failed_msgs[0]

    # GitHubRateLimitWorker supports legacy 1-arg monkeypatch (no cancel_event kwarg).
    monkeypatch.setattr(
        appimage_workers, "fetch_github_rate_limit", lambda token=None: ("ok", token)
    )
    rl_w = appimage_workers.GitHubRateLimitWorker("tok")
    got: list[Any] = []
    rl_w.signals.completed.connect(got.append)
    rl_w.run()
    assert got == [("ok", "tok")]

    # Deleted QObject signal emission stops cleanly without emitting failed.
    class _DeletedSignal:
        def emit(self, *_a: Any) -> None:
            raise RuntimeError(
                "wrapped C/C++ object of type AppImageUpdateCheckSignals has been deleted"
            )

    class _RecordSignal:
        def __init__(self) -> None:
            self.calls: list[Any] = []

        def emit(self, *a: Any) -> None:
            self.calls.append(a)

    class _DeadSignals:
        progress = _DeletedSignal()
        checked = _RecordSignal()
        rate_limited = _RecordSignal()
        quota_updated = _RecordSignal()
        finished = _RecordSignal()
        failed = _RecordSignal()

    dead_w = appimage_workers.AppImageUpdateCheckWorker((e1,), ExternalAppImageTools())
    dead_signals = _DeadSignals()
    dead_w.signals = dead_signals  # type: ignore[assignment]
    dead_w.run()
    assert dead_signals.failed.calls == []
