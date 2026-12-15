"""Qt-free regression tests for ``dendro.core.host_environment`` hardening."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dendro.core.host_environment import (
    PROC_MOUNTINFO_PATH,
    HostEnvironmentKind,
    SystemHostEnvironmentProbe,
    detect_host_environment,
    parse_os_release,
    sanitize_display_text,
)


@dataclass
class _MiniProbe:
    files: dict[str, str] = field(default_factory=dict)

    def path_exists(self, path: str) -> bool:
        return path in self.files

    def is_dir(self, path: str) -> bool:
        return False

    def is_mountpoint(self, path: str) -> bool:
        return False

    def is_path_read_only(self, path: str) -> bool:
        return False

    def read_bounded_text(self, path: str, max_bytes: int) -> str:
        return (
            self.files.get(path, "")
            .encode("utf-8")[:max_bytes]
            .decode("utf-8", errors="replace")
        )


def test_read_bounded_text_rejects_fifo_without_blocking_and_follows_symlinks(
    tmp_path: Path,
) -> None:
    probe = SystemHostEnvironmentProbe()
    assert probe.read_bounded_text("/proc/self/mountinfo", 0) == ""
    assert probe.read_bounded_text("/proc/self/mountinfo", -5) == ""

    # Linux /proc pseudo-files remain readable without a string-prefix bypass.
    assert probe.read_bounded_text("/proc/self/mountinfo", 64) != ""
    # Traversal via /proc/ to a character device is rejected by fstat S_ISREG.
    assert probe.read_bounded_text("/proc/../dev/zero", 64) == ""

    # /etc/os-release is routinely a relative symlink to ../usr/lib/os-release.
    target = tmp_path / "usr-os-release"
    target.write_text("ID=fedora\n", encoding="utf-8")
    link = tmp_path / "os-release"
    link.symlink_to(target.name)
    assert probe.read_bounded_text(str(link), 64) == "ID=fedora\n"

    # A FIFO with no writer must return promptly rather than blocking on open().
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    assert probe.read_bounded_text(str(fifo), 64) == ""


def test_sanitize_display_text_handles_non_positive_limit_bidi_and_surrogates() -> None:
    assert sanitize_display_text("hello", max_length=0) == ""
    assert sanitize_display_text("hello", max_length=-3) == ""
    assert sanitize_display_text("hello", max_length=1) == "…"
    assert sanitize_display_text("ab\u202ecd\u2066ef\u2069\ufeff") == "abcdef"
    assert sanitize_display_text("line1\u2028line2\u2029line3") == "line1 line2 line3"
    assert sanitize_display_text("ok\ud800text") == "oktext"
    # Preserve emoji ZWJ sequences while stripping bidi spoofing controls.
    assert "\u200d" in sanitize_display_text("a\u200db")


def test_parse_os_release_enforces_ascii_shell_identifiers() -> None:
    parsed = parse_os_release(
        "ID=fedora\n_VALID_2=ok\n1INVALID=no\nÉUNICODE=no\nlower=no\n"
    )
    assert parsed == {"ID": "fedora", "_VALID_2": "ok"}


def test_detect_host_environment_recognizes_bare_composefs_root_mount() -> None:
    mountinfo = (
        "27 1 0:39 / / ro,relatime shared:1 - overlay "
        "composefs ro,lowerdir=/sysroot/composefs\n"
    )
    env = detect_host_environment(_MiniProbe(files={PROC_MOUNTINFO_PATH: mountinfo}))
    assert env.kind is HostEnvironmentKind.READ_ONLY_USR
    assert env.is_bootc_composefs is True
