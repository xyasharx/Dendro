# dendro/core/rpm_inspection.py
"""Native librpm & ``rpm`` CLI helpers for local RPMs, file owners, and protected sets."""

from __future__ import annotations

import logging
import os
import re
import stat
import subprocess
import sys
import threading
from collections.abc import Sequence
from contextlib import suppress
from typing import Any, Final

from PyQt6.QtCore import QObject, pyqtSignal, pyqtSlot

from dendro.core.backend_parsers import (
    RPM_PACKAGE_NAME_PATTERN,
    _classify_local_rpm_manifest,
)
from dendro.core.package_anatomy import (
    parse_rpm_file_flags,
    parse_rpm_file_modes,
    split_rpm_file_paths,
)
from dendro.core.package_classifier import DEFAULT_SYSTEM_ROOT_PILLARS
from dendro.core.package_icons import extract_rpm_header_icon_names
from dendro.core.package_metadata import PackagePhysicalAnatomy
from dendro.core.package_types import (
    LocalRpmInspectionResult,
    PackageCapabilities,
    PackageInfo,
    PackageState,
    RpmSignatureReport,
    RpmSignatureState,
    _decode_rpm_str,
    _normalise_rpm_epoch,
)
from dendro.core.process_utils import (
    describe_subprocess_failure,
    flatpak_read_only_unavailable,
    get_clean_env,
    is_running_in_flatpak,
)
from dendro.core.worker_lifecycle import ShutdownSafeRunnable

RPM_GLOBAL_LOCK: Final[threading.RLock] = threading.RLock()
LOGGER = logging.getLogger(__name__)

# Match both RPM 4 (`key ID <hex>`) and RPM 6 (`key fingerprint: <40-or-64-hex>`
# for OpenPGP v4/v6 certificates, with or without an intervening colon).
_RPMKEYS_KEY_IDENTIFIER_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"\bkey\s+(?:ID|fingerprint)\s*:?\s*([0-9A-Fa-f]{6,64})\b",
    re.IGNORECASE,
)

# Match structured `rpmkeys -Kv` / `rpmsinfoMsg()` verifiable lines without
# splitting inside parenthetical diagnostics that themselves contain colons.
_RPMKEYS_VERDICT_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"^(?P<label>.+?):\s*(?P<status>BAD|CORRUPT|NOKEY|NOTTRUSTED|NOTFOUND|OK)\b"
    r"(?:\s*\((?P<detail>.*)\))?\s*$",
    re.IGNORECASE,
)
_RPMKEYS_FILE_PREFIX_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"^.+?:\s*(?=(?:Header|Payload|Legacy|digests?|signatures?)\b)",
    re.IGNORECASE,
)
_RPMKEYS_SUMMARY_NOT_OK_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"^.+?:\s*(?P<body>(?:digests\s+)?(?:SIGNATURES?\s+)?NOT\s+OK)\s*$",
    re.IGNORECASE,
)
_RPMKEYS_SUMMARY_SIGNATURES_OK_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"^.+?:\s*(?:digests\s+)?signatures?\s+OK\s*$",
    re.IGNORECASE,
)
_RPMKEYS_SUMMARY_DIGESTS_OK_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"^.+?:\s*digests\s+OK\s*$",
    re.IGNORECASE,
)
_RPMKEYS_SIGNATURE_LABEL_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"\b(?:OPENPGP|PGP|SIGNATURES?|RSA|DSA|ECDSA|EDDSA|MLDSA|SLHDSA)\b",
    re.IGNORECASE,
)

HAS_NATIVE_RPM: bool
try:
    import rpm  # type: ignore[import-untyped]

    HAS_NATIVE_RPM = True
except ModuleNotFoundError:
    rpm = None  # type: ignore[assignment]
    HAS_NATIVE_RPM = False


def _backend_hook(name: str, default: Any) -> Any:
    """Resolve optional monkeypatches applied to ``core.backend`` in tests."""
    facade = sys.modules.get("dendro.core.backend")
    return getattr(facade, name, default) if facade is not None else default


def _format_rpm_capability_list(
    hdr: Any,
    rpm_mod: Any,
    name_tag_attr: str,
    flag_tag_attr: str,
    ver_tag_attr: str,
    *,
    filter_bitmask: int | None = None,
    exclude_bitmask: int | None = None,
) -> tuple[str, ...]:
    """Read and format ``name [op ver]`` capabilities from one librpm header."""
    name_tag = getattr(rpm_mod, name_tag_attr, None)
    if name_tag is None:
        return ()
    try:
        names = hdr[name_tag] or []
    except (KeyError, IndexError, TypeError):
        return ()

    flag_tag = getattr(rpm_mod, flag_tag_attr, None)
    ver_tag = getattr(rpm_mod, ver_tag_attr, None)
    try:
        flags = (hdr[flag_tag] or []) if flag_tag is not None else []
    except (KeyError, IndexError, TypeError):
        flags = []
    try:
        versions = (hdr[ver_tag] or []) if ver_tag is not None else []
    except (KeyError, IndexError, TypeError):
        versions = []

    sense_less = int(getattr(rpm_mod, "RPMSENSE_LESS", 0) or 0)
    sense_greater = int(getattr(rpm_mod, "RPMSENSE_GREATER", 0) or 0)
    sense_equal = int(getattr(rpm_mod, "RPMSENSE_EQUAL", 0) or 0)

    formatted: list[str] = []
    for idx, raw_name in enumerate(names):
        cap_name = _decode_rpm_str(raw_name).strip()
        if not cap_name:
            continue
        flag = int(flags[idx]) if idx < len(flags) and flags[idx] is not None else 0
        if filter_bitmask is not None and not (flag & filter_bitmask):
            continue
        if exclude_bitmask is not None and (flag & exclude_bitmask):
            continue
        ver_str = _decode_rpm_str(versions[idx]).strip() if idx < len(versions) else ""
        op = ""
        if ver_str:
            if (flag & sense_less) and (flag & sense_equal):
                op = "<="
            elif (flag & sense_greater) and (flag & sense_equal):
                op = ">="
            elif flag & sense_less:
                op = "<"
            elif flag & sense_greater:
                op = ">"
            elif flag & sense_equal:
                op = "="
        formatted.append(f"{cap_name} {op} {ver_str}" if op else cap_name)
    return tuple(dict.fromkeys(formatted))


def extract_header_capabilities(hdr: Any, rpm_mod: Any) -> PackageCapabilities:
    """Extract all 9 RPM capability/dependency sections from one librpm header."""
    prereq_mask = int(getattr(rpm_mod, "RPMSENSE_PREREQ", 0) or 0) | int(
        getattr(rpm_mod, "RPMSENSE_SCRIPT_PRE", 0) or 0
    )
    if prereq_mask:
        requires = _format_rpm_capability_list(
            hdr,
            rpm_mod,
            "RPMTAG_REQUIRENAME",
            "RPMTAG_REQUIREFLAGS",
            "RPMTAG_REQUIREVERSION",
            exclude_bitmask=prereq_mask,
        )
        requires_pre = _format_rpm_capability_list(
            hdr,
            rpm_mod,
            "RPMTAG_REQUIRENAME",
            "RPMTAG_REQUIREFLAGS",
            "RPMTAG_REQUIREVERSION",
            filter_bitmask=prereq_mask,
        )
    else:
        requires = _format_rpm_capability_list(
            hdr,
            rpm_mod,
            "RPMTAG_REQUIRENAME",
            "RPMTAG_REQUIREFLAGS",
            "RPMTAG_REQUIREVERSION",
        )
        requires_pre = ()

    return PackageCapabilities(
        provides=_format_rpm_capability_list(
            hdr,
            rpm_mod,
            "RPMTAG_PROVIDENAME",
            "RPMTAG_PROVIDEFLAGS",
            "RPMTAG_PROVIDEVERSION",
        ),
        requires=requires,
        requires_pre=requires_pre,
        recommends=_format_rpm_capability_list(
            hdr,
            rpm_mod,
            "RPMTAG_RECOMMENDNAME",
            "RPMTAG_RECOMMENDFLAGS",
            "RPMTAG_RECOMMENDVERSION",
        ),
        suggests=_format_rpm_capability_list(
            hdr,
            rpm_mod,
            "RPMTAG_SUGGESTNAME",
            "RPMTAG_SUGGESTFLAGS",
            "RPMTAG_SUGGESTVERSION",
        ),
        enhances=_format_rpm_capability_list(
            hdr,
            rpm_mod,
            "RPMTAG_ENHANCENAME",
            "RPMTAG_ENHANCEFLAGS",
            "RPMTAG_ENHANCEVERSION",
        ),
        supplements=_format_rpm_capability_list(
            hdr,
            rpm_mod,
            "RPMTAG_SUPPLEMENTNAME",
            "RPMTAG_SUPPLEMENTFLAGS",
            "RPMTAG_SUPPLEMENTVERSION",
        ),
        conflicts=_format_rpm_capability_list(
            hdr,
            rpm_mod,
            "RPMTAG_CONFLICTNAME",
            "RPMTAG_CONFLICTFLAGS",
            "RPMTAG_CONFLICTVERSION",
        ),
        obsoletes=_format_rpm_capability_list(
            hdr,
            rpm_mod,
            "RPMTAG_OBSOLETENAME",
            "RPMTAG_OBSOLETEFLAGS",
            "RPMTAG_OBSOLETEVERSION",
        ),
    )


def parse_rpmkeys_output(
    stdout: str, stderr: str, returncode: int
) -> RpmSignatureReport:
    """Parse C-locale ``rpmkeys -Kv`` output across both RPM 4 and RPM 6."""
    combined_lines = [
        line.strip() for line in f"{stdout}\n{stderr}".splitlines() if line.strip()
    ]
    key_id_matches: list[str] = []
    saw_ok_signature = False
    saw_ok_digest = False
    saw_bad = False
    saw_nokey = False
    saw_nottrusted = False
    saw_notfound = False
    saw_signatures_not_ok = False

    for line in combined_lines:
        key_id_matches.extend(
            match.group(1).lower()
            for match in _RPMKEYS_KEY_IDENTIFIER_PATTERN.finditer(line)
        )
        verdict_match = _RPMKEYS_VERDICT_PATTERN.match(line)
        if verdict_match is not None:
            raw_label = _RPMKEYS_FILE_PREFIX_PATTERN.sub(
                "", verdict_match.group("label").strip()
            )
            status = verdict_match.group("status").upper()
            is_signature_line = bool(_RPMKEYS_SIGNATURE_LABEL_PATTERN.search(raw_label))
            if status in {"BAD", "CORRUPT"}:
                saw_bad = True
            elif status == "NOKEY":
                saw_nokey = True
            elif status == "NOTTRUSTED":
                saw_nottrusted = True
            elif status == "NOTFOUND":
                if is_signature_line:
                    saw_notfound = True
            elif status == "OK":
                if is_signature_line:
                    saw_ok_signature = True
                elif "DIGEST" in raw_label.upper():
                    saw_ok_digest = True
            continue

        not_ok_match = _RPMKEYS_SUMMARY_NOT_OK_PATTERN.match(line)
        if not_ok_match is not None:
            summary_body = not_ok_match.group("body")
            if _RPMKEYS_SIGNATURE_LABEL_PATTERN.search(summary_body):
                saw_signatures_not_ok = True
            elif "DIGEST" in summary_body.upper():
                saw_bad = True
        elif _RPMKEYS_SUMMARY_SIGNATURES_OK_PATTERN.match(line):
            saw_ok_signature = True
        elif _RPMKEYS_SUMMARY_DIGESTS_OK_PATTERN.match(line):
            saw_ok_digest = True

    key_ids = tuple(dict.fromkeys(key_id_matches))
    details = tuple(combined_lines)

    if saw_bad:
        return RpmSignatureReport(
            state=RpmSignatureState.INVALID_OR_TAMPERED,
            summary="Signature verification failed (corrupt or tampered package).",
            details=details,
            key_ids=key_ids,
        )
    if saw_nokey or (saw_nottrusted and not (saw_ok_signature and returncode == 0)):
        return RpmSignatureReport(
            state=RpmSignatureState.UNTRUSTED_OR_MISSING_KEY,
            summary=(
                "Signed by an untrusted or unimported OpenPGP key."
                if saw_nottrusted
                else "Signed, but the signing OpenPGP key is not trusted in the RPM keyring."
            ),
            details=details,
            key_ids=key_ids,
        )
    if saw_ok_signature and returncode == 0:
        summary = (
            "Verified OpenPGP signature against trusted RPM keyring "
            "(an additional co-signature was untrusted or rejected by crypto policy)."
            if saw_nottrusted
            else "Verified OpenPGP signature against trusted RPM keyring."
        )
        return RpmSignatureReport(
            state=RpmSignatureState.TRUSTED,
            summary=summary,
            details=details,
            key_ids=key_ids,
        )
    if saw_notfound and not saw_ok_signature:
        return RpmSignatureReport(
            state=RpmSignatureState.UNSIGNED,
            summary="This RPM package has no OpenPGP signature.",
            details=details,
            key_ids=key_ids,
        )
    if returncode == 0 and saw_ok_digest and not saw_ok_signature:
        return RpmSignatureReport(
            state=RpmSignatureState.UNSIGNED,
            summary="Package digests verified, but no OpenPGP signature was found or verified.",
            details=details,
            key_ids=key_ids,
        )
    if saw_signatures_not_ok or returncode != 0:
        return RpmSignatureReport(
            state=RpmSignatureState.INVALID_OR_TAMPERED,
            summary="Package signature verification failed.",
            details=details,
            key_ids=key_ids,
        )
    return RpmSignatureReport(
        state=RpmSignatureState.UNAVAILABLE,
        summary="Signature verification did not return a recognized verdict.",
        details=details,
        key_ids=key_ids,
    )


def verify_rpm_file_signature(file_path: str) -> RpmSignatureReport:
    """Verify OpenPGP and payload integrity for a local ``.rpm`` file safely."""
    in_flatpak = _backend_hook("is_running_in_flatpak", is_running_in_flatpak)
    if in_flatpak():
        return RpmSignatureReport(
            state=RpmSignatureState.UNAVAILABLE,
            summary=flatpak_read_only_unavailable("RPM signature verification"),
        )
    if (
        not isinstance(file_path, str)
        or not file_path
        or any(ch in file_path for ch in ("\x00", "\n", "\r"))
        or not os.path.isfile(file_path)
    ):
        return RpmSignatureReport(
            state=RpmSignatureState.UNAVAILABLE,
            summary=f"RPM file does not exist: {file_path}",
        )

    clean_env = get_clean_env()
    clean_env["LC_ALL"] = "C"
    clean_env["LANG"] = "C"

    try:
        proc = subprocess.run(
            ["rpmkeys", "-Kv", "--define", "_pkgverify_level all", "--", file_path],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=clean_env,
            check=False,
            timeout=8,
        )
    except FileNotFoundError:
        return _fallback_header_signature_presence(file_path)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return RpmSignatureReport(
            state=RpmSignatureState.UNAVAILABLE,
            summary=f"Could not execute rpmkeys: {describe_subprocess_failure(exc)}",
        )

    return parse_rpmkeys_output(proc.stdout, proc.stderr, proc.returncode)


def _fallback_header_signature_presence(file_path: str) -> RpmSignatureReport:
    """Fallback when ``rpmkeys`` is absent: inspect header signature tag presence.

    ``rpmReadPackageFile()`` merges the signature header into the package header
    it returns (``headerMergeLegacySigs()`` in ``lib/package.cc``), so the
    presence of a signature is readable from the header alone. RPM 6 drops the
    legacy ``RSAHEADER``/``DSAHEADER``/``SIGPGP`` tags for v6 packages and keeps
    every OpenPGP signature in ``RPMTAG_OPENPGP`` (rpm 6.0), which is why that
    tag is probed first and why the package requires the rpm 6 bindings.
    """
    create_ts = _backend_hook("create_rpm_transaction_set", create_rpm_transaction_set)
    rpm_mod = _backend_hook("rpm", rpm)
    ts = create_ts()
    if ts is None:
        return RpmSignatureReport(
            state=RpmSignatureState.UNAVAILABLE,
            summary="rpmkeys is unavailable on this system to verify signatures.",
        )
    has_sig_tags = False
    with RPM_GLOBAL_LOCK:
        try:
            with open(file_path, "rb") as fd:
                hdr = ts.hdrFromFdno(fd.fileno())
            if hdr is not None:
                for tag_name in (
                    "RPMTAG_OPENPGP",
                    "RPMTAG_RSAHEADER",
                    "RPMTAG_DSAHEADER",
                    "RPMTAG_SIGPGP",
                    "RPMTAG_SIGGPG",
                ):
                    tag = getattr(rpm_mod, tag_name, None)
                    if tag is not None:
                        try:
                            if hdr[tag]:
                                has_sig_tags = True
                                break
                        except (KeyError, IndexError, TypeError):
                            continue
        except Exception:
            return RpmSignatureReport(
                state=RpmSignatureState.UNAVAILABLE,
                summary="Could not inspect header signature tags.",
            )
        finally:
            del ts
    if has_sig_tags:
        return RpmSignatureReport(
            state=RpmSignatureState.UNTRUSTED_OR_MISSING_KEY,
            summary="Package contains signature tags, but rpmkeys could not verify trust.",
        )
    return RpmSignatureReport(
        state=RpmSignatureState.UNSIGNED,
        summary="This RPM package has no OpenPGP signature.",
    )


def _create_read_only_rpm_transaction_set_unlocked() -> object:
    """Create a read-only RPM transaction set without signature-verification flags."""
    rpm_mod = _backend_hook("rpm", rpm)
    transaction_set = rpm_mod.TransactionSet()
    vsflags = getattr(
        rpm_mod,
        "RPMVSF_MASK_NOSIGNATURES",
        getattr(rpm_mod, "_RPMVSF_NOSIGNATURES", 0),
    )
    if vsflags:
        transaction_set.setVSFlags(vsflags)
    return transaction_set


def read_rpm_size_bytes(header: Any, rpm_mod: Any) -> int:
    """Return installed payload size preferring 64-bit ``RPMTAG_LONGSIZE``.

    RPM 6 writes v6 packages with 64-bit sizes only: ``build/files.cc`` stores
    ``RPMTAG_LONGSIZE`` for every v6 package and stores the 32-bit
    ``RPMTAG_SIZE`` only for v4 packages whose payload fits in 32 bits. A
    header that carries neither therefore reports 0 bytes instead of raising
    ``KeyError`` out of a helper whose contract is to return a size.
    """
    long_tag = getattr(rpm_mod, "RPMTAG_LONGSIZE", None)
    if long_tag is not None:
        try:
            long_value = header[long_tag]
        except (KeyError, TypeError):
            long_value = None
        if long_value is not None:
            return int(long_value)
    size_tag = getattr(rpm_mod, "RPMTAG_SIZE", None)
    if size_tag is not None:
        try:
            legacy_value = header[size_tag]
        except (KeyError, TypeError):
            legacy_value = None
        if legacy_value is not None:
            return int(legacy_value or 0)
    return 0


def read_rpm_file_sizes(header: Any, rpm_mod: Any) -> Sequence[Any]:
    """Return per-file sizes preferring 64-bit ``RPMTAG_LONGFILESIZES``.

    Same RPM 6 rule as :func:`read_rpm_size_bytes`: v6 packages carry per-file
    sizes exclusively in ``RPMTAG_LONGFILESIZES``, so the 32-bit
    ``RPMTAG_FILESIZES`` fallback only ever serves v4 packages.
    """
    long_values: Any = None
    long_tag = getattr(rpm_mod, "RPMTAG_LONGFILESIZES", None)
    if long_tag is not None:
        try:
            long_values = header[long_tag]
        except (KeyError, IndexError, TypeError):
            long_values = None
        if long_values:
            return long_values

    size_tag = getattr(rpm_mod, "RPMTAG_FILESIZES", None)
    if size_tag is not None:
        try:
            legacy_values = header[size_tag]
        except (KeyError, IndexError, TypeError):
            legacy_values = None
        if legacy_values is not None:
            return legacy_values

    return () if long_values is None else long_values


def create_rpm_transaction_set() -> object | None:
    """Create a read-only RPM transaction set when native bindings are available."""
    in_flatpak = _backend_hook("is_running_in_flatpak", is_running_in_flatpak)
    has_native = _backend_hook("HAS_NATIVE_RPM", HAS_NATIVE_RPM)
    if not has_native or in_flatpak():
        return None
    with RPM_GLOBAL_LOCK:
        try:
            return _create_read_only_rpm_transaction_set_unlocked()
        except Exception:
            LOGGER.warning(
                "Could not create an RPM transaction set; native RPM queries are unavailable.",
                exc_info=True,
            )
            return None


def get_system_protected_packages() -> set[str]:
    """Read DNF protected packages and retain a conservative static fallback."""
    protected: set[str] = set()
    in_flatpak = _backend_hook("is_running_in_flatpak", is_running_in_flatpak)
    protected_dirs = (
        [
            "/usr/share/dnf5/protected.d",
            "/etc/dnf/protected.d",
            "/etc/yum/protected.d",
        ]
        if not in_flatpak()
        else []
    )
    for protected_dir in protected_dirs:
        if not os.path.isdir(protected_dir):
            continue
        try:
            filenames = sorted(os.listdir(protected_dir))
        except OSError:
            LOGGER.warning(
                "Could not read protected-package configuration from %s.",
                protected_dir,
                exc_info=True,
            )
            continue
        for filename in filenames:
            if not filename.endswith(".conf"):
                continue
            conf_path = os.path.join(protected_dir, filename)
            try:
                with open(
                    conf_path,
                    encoding="utf-8",
                    errors="replace",
                ) as stream:
                    for line in stream:
                        package_name = line.split("#", 1)[0].strip()
                        if package_name:
                            protected.add(package_name.lower())
            except OSError:
                LOGGER.warning(
                    "Could not read protected-package configuration from %s.",
                    conf_path,
                    exc_info=True,
                )
    try:
        uname_release = os.uname().release.lower()
        protected.update(
            {
                f"kernel-{uname_release}",
                f"kernel-core-{uname_release}",
                f"kernel-modules-{uname_release}",
                f"kernel-modules-core-{uname_release}",
                "kernel",
                "kernel-core",
                "kernel-modules",
            }
        )
    except OSError:
        LOGGER.warning(
            "Could not determine the running kernel release for protected-package checks.",
            exc_info=True,
        )
    if not protected:
        protected.update(DEFAULT_SYSTEM_ROOT_PILLARS)
    else:
        protected.update(
            {"systemd", "glibc", "dnf", "dnf5", "rpm", "shared-mime-info", "glib2"}
        )
    return protected


def _rpm_query_target(package_name: str, package: PackageInfo | None) -> str:
    """Return the exact RPM query target when a selected record is available."""
    return package.full_nevra if package is not None else package_name


def _header_matches_package(header: Any, package: PackageInfo | None) -> bool:
    """Match a librpm header to one concrete selected package, if supplied."""
    if package is None:
        return True
    rpm_mod = _backend_hook("rpm", rpm)
    if not all(
        (
            package.name.strip(),
            package.version.strip(),
            package.release.strip(),
            package.arch.strip(),
        )
    ):
        return (
            _decode_rpm_str(header[rpm_mod.RPMTAG_NAME]).strip() == package.name.strip()
        )
    return (
        _decode_rpm_str(header[rpm_mod.RPMTAG_NAME]).strip() == package.name.strip()
        and _decode_rpm_str(header[rpm_mod.RPMTAG_VERSION]).strip()
        == package.version.strip()
        and _decode_rpm_str(header[rpm_mod.RPMTAG_RELEASE]).strip()
        == package.release.strip()
        and _decode_rpm_str(header[rpm_mod.RPMTAG_ARCH]).strip() == package.arch.strip()
        and _normalise_rpm_epoch(header[rpm_mod.RPMTAG_EPOCH])
        == _normalise_rpm_epoch(package.epoch)
    )


class LocalRpmInspectionError(RuntimeError):
    """A local RPM could not be inspected, rather than merely being absent."""


def inspect_local_rpm_file(
    file_path: str, *, raise_on_failure: bool = False
) -> LocalRpmInspectionResult | None:
    """Read one local RPM header without confusing a failed read with bad data."""

    def fail(detail: str) -> LocalRpmInspectionResult | None:
        LOGGER.warning("Local RPM inspection failed for %r: %s", file_path, detail)
        if raise_on_failure:
            raise LocalRpmInspectionError(detail)
        return None

    in_flatpak = _backend_hook("is_running_in_flatpak", is_running_in_flatpak)
    if in_flatpak():
        return fail(flatpak_read_only_unavailable("Local RPM inspection"))
    if (
        not isinstance(file_path, str)
        or not file_path
        or "\x00" in file_path
        or not os.path.isfile(file_path)
    ):
        return fail("The selected RPM file does not exist or is not a regular file.")

    has_native = _backend_hook("HAS_NATIVE_RPM", HAS_NATIVE_RPM)
    rpm_mod = _backend_hook("rpm", rpm)
    classify_fn = _backend_hook(
        "_classify_local_rpm_manifest", _classify_local_rpm_manifest
    )

    if has_native:
        native_failed = False
        name = ver = rel = arch = summary = desc = lic = url = source_rpm = ""
        size = 0
        raw_reqs: list[str] = []
        raw_provs: list[str] = []
        raw_supplements: list[str] = []
        raw_enhances: list[str] = []
        raw_dirs: list[str] = []
        raw_basenames: list[str] = []
        mapped_file_paths: list[str] = []
        mapped_file_modes: list[int | None] = []
        mapped_file_linktos: list[str] = []
        mapped_file_flags: list[int | None] = []
        is_installed = False
        installed_ver = ""
        native_caps: PackageCapabilities | None = None

        open_flags = (
            os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
        )
        raw_fd: int | None = None
        try:
            raw_fd = os.open(file_path, open_flags)
            if not stat.S_ISREG(os.fstat(raw_fd).st_mode):
                with suppress(OSError):
                    os.close(raw_fd)
                return fail(
                    "The selected RPM file does not exist or is not a regular file."
                )
        except OSError as error:
            if raw_fd is not None:
                with suppress(OSError):
                    os.close(raw_fd)
            return fail(
                f"Could not open the selected RPM file: {error.strerror or error}"
            )

        # Hold RPM_GLOBAL_LOCK strictly for librpm C API calls; manifest anatomy,
        # catalog lookups, and classification run after releasing the lock.
        with RPM_GLOBAL_LOCK:
            ts: Any = None
            matches = None
            try:
                ts = _create_read_only_rpm_transaction_set_unlocked()

                fd_stream = os.fdopen(raw_fd, "rb")
                raw_fd = None
                with fd_stream as fd:
                    hdr = ts.hdrFromFdno(fd.fileno())
                    if hdr is None:
                        raise RuntimeError("librpm returned no package header")

                    name = _decode_rpm_str(hdr[rpm_mod.RPMTAG_NAME]).strip()
                    ver = _decode_rpm_str(hdr[rpm_mod.RPMTAG_VERSION]).strip()
                    rel = _decode_rpm_str(hdr[rpm_mod.RPMTAG_RELEASE]).strip()
                    arch = _decode_rpm_str(hdr[rpm_mod.RPMTAG_ARCH]).strip()
                    if not all((name, ver, rel, arch)):
                        raise RuntimeError(
                            "librpm returned a package header with missing identity fields"
                        )
                    summary = _decode_rpm_str(hdr[rpm_mod.RPMTAG_SUMMARY])
                    desc = _decode_rpm_str(hdr[rpm_mod.RPMTAG_DESCRIPTION])
                    lic = _decode_rpm_str(hdr[rpm_mod.RPMTAG_LICENSE])
                    url = _decode_rpm_str(hdr[rpm_mod.RPMTAG_URL])
                    size = read_rpm_size_bytes(hdr, rpm_mod)
                    if size < 0:
                        raise RuntimeError("librpm returned a negative package size")

                    raw_reqs = [
                        _decode_rpm_str(r)
                        for r in (hdr[rpm_mod.RPMTAG_REQUIRENAME] or [])
                    ]
                    raw_provs = [
                        _decode_rpm_str(p)
                        for p in (hdr[rpm_mod.RPMTAG_PROVIDENAME] or [])
                    ]
                    supplements_tag = getattr(rpm_mod, "RPMTAG_SUPPLEMENTS", None)
                    try:
                        raw_supplements = (
                            [
                                _decode_rpm_str(s)
                                for s in (hdr[supplements_tag] or [])
                                if s
                            ]
                            if supplements_tag is not None
                            else []
                        )
                    except (KeyError, IndexError, TypeError):
                        raw_supplements = []
                    enhances_tag = getattr(rpm_mod, "RPMTAG_ENHANCES", None)
                    try:
                        raw_enhances = (
                            [_decode_rpm_str(e) for e in (hdr[enhances_tag] or []) if e]
                            if enhances_tag is not None
                            else []
                        )
                    except (KeyError, IndexError, TypeError):
                        raw_enhances = []
                    raw_dirs = (
                        [
                            _decode_rpm_str(directory)
                            for directory in (hdr[rpm_mod.RPMTAG_DIRNAMES] or [])
                        ]
                        if hasattr(rpm_mod, "RPMTAG_DIRNAMES")
                        else []
                    )
                    raw_basenames = (
                        [
                            _decode_rpm_str(basename)
                            for basename in (hdr[rpm_mod.RPMTAG_BASENAMES] or [])
                        ]
                        if hasattr(rpm_mod, "RPMTAG_BASENAMES")
                        else []
                    )
                    raw_dirindexes = (
                        [int(idx) for idx in (hdr[rpm_mod.RPMTAG_DIRINDEXES] or [])]
                        if hasattr(rpm_mod, "RPMTAG_DIRINDEXES")
                        else []
                    )
                    mode_tag = getattr(rpm_mod, "RPMTAG_FILEMODES", None)
                    try:
                        raw_modes = (
                            [int(mode) for mode in (hdr[mode_tag] or [])]
                            if mode_tag is not None
                            else []
                        )
                    except (KeyError, IndexError, TypeError, ValueError):
                        raw_modes = []
                    linkto_tag = getattr(rpm_mod, "RPMTAG_FILELINKTOS", None)
                    try:
                        raw_linktos = (
                            [
                                _decode_rpm_str(target)
                                for target in (hdr[linkto_tag] or [])
                            ]
                            if linkto_tag is not None
                            else []
                        )
                    except (KeyError, IndexError, TypeError):
                        raw_linktos = []
                    flag_tag = getattr(rpm_mod, "RPMTAG_FILEFLAGS", None)
                    try:
                        raw_flags = (
                            [int(flag) for flag in (hdr[flag_tag] or [])]
                            if flag_tag is not None
                            else []
                        )
                    except (KeyError, IndexError, TypeError, ValueError):
                        raw_flags = []
                    if (
                        raw_dirs
                        and raw_basenames
                        and len(raw_dirindexes) == len(raw_basenames)
                    ):
                        for index, (basename, dir_idx) in enumerate(
                            zip(raw_basenames, raw_dirindexes, strict=True)
                        ):
                            if not basename or not (0 <= dir_idx < len(raw_dirs)):
                                continue
                            directory = raw_dirs[dir_idx].rstrip("/")
                            mapped_file_paths.append(
                                f"/{basename}"
                                if not directory
                                else f"{directory}/{basename}"
                            )
                            mapped_file_modes.append(
                                raw_modes[index]
                                if len(raw_modes) == len(raw_basenames)
                                else None
                            )
                            mapped_file_linktos.append(
                                raw_linktos[index]
                                if len(raw_linktos) == len(raw_basenames)
                                else ""
                            )
                            mapped_file_flags.append(
                                raw_flags[index]
                                if len(raw_flags) == len(raw_basenames)
                                else None
                            )
                    elif hasattr(rpm_mod, "RPMTAG_OLDFILENAMES"):
                        try:
                            old_paths = [
                                _decode_rpm_str(path)
                                for path in (hdr[rpm_mod.RPMTAG_OLDFILENAMES] or [])
                            ]
                            for index, path in enumerate(old_paths):
                                if path:
                                    mapped_file_paths.append(path)
                                    mapped_file_modes.append(
                                        raw_modes[index]
                                        if len(raw_modes) == len(old_paths)
                                        else None
                                    )
                                    mapped_file_linktos.append(
                                        raw_linktos[index]
                                        if len(raw_linktos) == len(old_paths)
                                        else ""
                                    )
                                    mapped_file_flags.append(
                                        raw_flags[index]
                                        if len(raw_flags) == len(old_paths)
                                        else None
                                    )
                        except (KeyError, IndexError, TypeError):
                            mapped_file_paths = []
                    src_tag = getattr(rpm_mod, "RPMTAG_SOURCERPM", None)
                    try:
                        source_rpm = (
                            _decode_rpm_str(hdr[src_tag]) if src_tag is not None else ""
                        )
                    except (KeyError, IndexError, TypeError):
                        source_rpm = ""
                    try:
                        native_caps = extract_header_capabilities(hdr, rpm_mod)
                    except Exception:
                        native_caps = None

                matches = ts.dbMatch("name", name)
                for inst_hdr in matches:
                    inst_arch = _decode_rpm_str(inst_hdr[rpm_mod.RPMTAG_ARCH]).strip()
                    if inst_arch != arch:
                        continue
                    is_installed = True
                    inst_v = _decode_rpm_str(inst_hdr[rpm_mod.RPMTAG_VERSION])
                    inst_r = _decode_rpm_str(inst_hdr[rpm_mod.RPMTAG_RELEASE])
                    installed_ver = f"{inst_v}-{inst_r}" if inst_r else inst_v
                    break
            except Exception:
                native_failed = True
                LOGGER.warning(
                    "Native RPM inspection failed for %r; trying `rpm -qp` as a fallback.",
                    file_path,
                    exc_info=True,
                )
            finally:
                if raw_fd is not None:
                    with suppress(OSError):
                        os.close(raw_fd)
                if matches is not None:
                    del matches
                if ts is not None:
                    del ts

        if not native_failed:
            if mapped_file_paths:
                anatomy = PackagePhysicalAnatomy.from_file_paths(
                    mapped_file_paths,
                    raw_provs,
                    dirnames=raw_dirs,
                    file_modes=mapped_file_modes,
                    file_linktos=mapped_file_linktos or None,
                    file_flags=mapped_file_flags or None,
                    supplements=raw_supplements,
                    enhances=raw_enhances,
                )
            else:
                anatomy = PackagePhysicalAnatomy.from_manifest_data(
                    raw_dirs,
                    raw_provs,
                    raw_basenames,
                    supplements=raw_supplements,
                    enhances=raw_enhances,
                )
            if classify_fn is _classify_local_rpm_manifest:
                classification = classify_fn(
                    name,
                    summary,
                    desc,
                    raw_dirs,
                    raw_provs,
                    raw_basenames,
                    file_paths=mapped_file_paths or None,
                    anatomy=anatomy,
                    source_rpm=source_rpm,
                    requires=raw_reqs,
                    supplements=raw_supplements,
                    enhances=raw_enhances,
                    architecture=arch,
                    version=ver,
                    release=rel,
                )
            else:
                classification = classify_fn(
                    name,
                    summary,
                    desc,
                    raw_dirs,
                    raw_provs,
                    raw_basenames,
                )

            return LocalRpmInspectionResult(
                file_path=os.path.abspath(file_path),
                name=name,
                version=ver,
                release=rel,
                arch=arch,
                summary=summary,
                description=desc,
                license=lic,
                url=url,
                size_bytes=size,
                requires=raw_reqs,
                provides=raw_provs,
                classification=classification,
                is_already_installed=is_installed,
                installed_version=installed_ver,
                capabilities=native_caps,
                desktop_entry_ids=tuple(sorted(anatomy.provided_desktop_ids))
                if anatomy.provided_desktop_ids
                else (),
                metainfo_files=tuple(sorted(anatomy.provided_metainfo_files))
                if anatomy.provided_metainfo_files
                else (),
                icon_names=extract_rpm_header_icon_names(mapped_file_paths),
            )

    record_separator = "\x1e"
    field_separator = "\x1f"
    list_separator = "\x07"
    query_format = (
        f"%{{NAME}}{field_separator}%{{VERSION}}{field_separator}"
        f"%{{RELEASE}}{field_separator}%{{ARCH}}{field_separator}"
        f"%{{SUMMARY}}{field_separator}%{{DESCRIPTION}}{field_separator}"
        f"%{{LICENSE}}{field_separator}%{{URL}}{field_separator}"
        f"%{{LONGSIZE}}{field_separator}%{{SOURCERPM}}{field_separator}"
        f"[%{{DIRNAMES}}{list_separator}]{field_separator}"
        f"[%{{BASENAMES}}{list_separator}]{field_separator}"
        f"[%{{REQUIRENAME}}{list_separator}]{field_separator}"
        f"%|FILENAMES?{{[%{{FILENAMES}}{list_separator}]}}:{{[%{{OLDFILENAMES}}{list_separator}]}}|{field_separator}"
        f"[%{{FILEMODES}}{list_separator}]{field_separator}"
        f"[%{{FILELINKTOS}}{list_separator}]{field_separator}"
        f"[%{{FILEFLAGS}}{list_separator}]{field_separator}"
        f"[%{{SUPPLEMENTS}}{list_separator}]{field_separator}"
        f"[%{{ENHANCES}}{list_separator}]{record_separator}"
    )
    try:
        proc = subprocess.run(
            [
                "rpm",
                "-qp",
                "--nosignature",
                "--queryformat",
                query_format,
                "--",
                file_path,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=get_clean_env(),
            check=False,
            timeout=8,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return fail(
            f"Could not read the RPM package header: {describe_subprocess_failure(exc)}"
        )

    if proc.returncode != 0:
        detail = (
            proc.stderr.strip()
            or f"rpm package-header query exited with status {proc.returncode}."
        )
        return fail(f"Could not read the RPM package header: {detail}")

    if record_separator in proc.stdout:
        records = [
            record for record in proc.stdout.split(record_separator) if record.strip()
        ]
        if len(records) != 1:
            return fail(
                "rpm package-header query returned an unexpected number of records."
            )
        raw_header = records[0]
    else:
        raw_header = proc.stdout.rstrip("\r\n")
        if not raw_header.strip():
            return fail(
                "rpm package-header query returned an unexpected number of records."
            )
    parts = raw_header.split(field_separator)
    if len(parts) not in (14, 15, 19):
        records = [line for line in proc.stdout.splitlines() if line.strip()]
        if len(records) > 1 and record_separator not in proc.stdout:
            return fail(
                "rpm package-header query returned an unexpected number of records."
            )
        return fail("rpm package-header query returned a malformed package record.")
    (
        name,
        ver,
        rel,
        arch,
        summary,
        desc,
        lic,
        url,
        size_str,
        raw_sourcerpm,
        raw_dirs_field,
        raw_basenames_field,
        raw_reqs_field,
        raw_files_field,
    ) = parts[:14]
    raw_modes_field = parts[14] if len(parts) >= 15 else ""
    raw_linktos_field = parts[15] if len(parts) == 19 else ""
    raw_flags_field = parts[16] if len(parts) == 19 else ""
    raw_supplements_field = parts[17] if len(parts) == 19 else ""
    raw_enhances_field = parts[18] if len(parts) == 19 else ""
    summary = " ".join(summary.split())
    desc = desc.strip()
    lic = " ".join(lic.split())
    url = url.strip()
    source_rpm = raw_sourcerpm.strip()
    if source_rpm == "(none)":
        source_rpm = ""
    if any(
        "\n" in field or "\r" in field for field in (name, ver, rel, arch, size_str)
    ):
        return fail(
            "rpm package-header query returned an unexpected number of records."
        )
    name, ver, rel, arch = (value.strip() for value in (name, ver, rel, arch))
    if not all((name, ver, rel, arch)):
        return fail("rpm package-header query returned missing identity fields.")
    try:
        size = int(size_str.strip())
    except ValueError:
        return fail("rpm package-header query returned an invalid package size.")
    if size < 0:
        return fail("rpm package-header query returned a negative package size.")

    raw_dirs = [item for item in raw_dirs_field.split(list_separator) if item]
    raw_basenames = [item for item in raw_basenames_field.split(list_separator) if item]
    raw_reqs = [item for item in raw_reqs_field.split(list_separator) if item]
    raw_file_paths = split_rpm_file_paths(raw_files_field, list_separator)
    fallback_linktos = (
        split_rpm_file_paths(raw_linktos_field, list_separator)
        if raw_linktos_field
        else None
    )
    fallback_flags = (
        parse_rpm_file_flags(raw_flags_field, list_separator)
        if raw_flags_field
        else None
    )
    raw_supplements = [
        item for item in raw_supplements_field.split(list_separator) if item
    ]
    raw_enhances = [item for item in raw_enhances_field.split(list_separator) if item]

    try:
        provides_proc = subprocess.run(
            ["rpm", "-qp", "--nosignature", "--provides", "--", file_path],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=get_clean_env(),
            check=False,
            timeout=8,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return fail(
            f"Could not read local RPM capabilities: {describe_subprocess_failure(exc)}"
        )
    if provides_proc.returncode != 0:
        detail = (
            provides_proc.stderr.strip()
            or f"rpm capability query exited with status {provides_proc.returncode}."
        )
        return fail("Could not read local RPM capabilities: " + detail)
    raw_provs = [
        line.strip() for line in provides_proc.stdout.splitlines() if line.strip()
    ]
    if classify_fn is _classify_local_rpm_manifest:
        classification = classify_fn(
            name,
            summary,
            desc,
            raw_dirs,
            raw_provs,
            raw_basenames,
            file_paths=raw_file_paths or None,
            file_modes=parse_rpm_file_modes(raw_modes_field, list_separator),
            file_linktos=fallback_linktos,
            file_flags=fallback_flags,
            source_rpm=source_rpm,
            requires=raw_reqs,
            supplements=raw_supplements,
            enhances=raw_enhances,
            architecture=arch,
            version=ver,
            release=rel,
        )
    else:
        classification = classify_fn(
            name,
            summary,
            desc,
            raw_dirs,
            raw_provs,
            raw_basenames,
        )

    try:
        chk_proc = subprocess.run(
            [
                "rpm",
                "-q",
                "--queryformat",
                "%{VERSION}-%{RELEASE}\n",
                "--",
                f"{name}.{arch}",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=get_clean_env(),
            check=False,
            timeout=4,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return fail(
            "Could not check whether the local RPM is already installed: "
            f"{describe_subprocess_failure(exc)}"
        )

    if chk_proc.returncode == 0:
        inst_versions = [
            line.strip() for line in chk_proc.stdout.splitlines() if line.strip()
        ]
        inst_ver = ", ".join(dict.fromkeys(inst_versions))
        if not inst_ver:
            return fail(
                "rpm reported that the package is installed but returned no installed version."
            )
        is_installed = True
    elif chk_proc.returncode == 1:
        inst_ver = ""
        is_installed = False
    else:
        detail = (
            chk_proc.stderr.strip()
            or f"rpm installed-version query exited with status {chk_proc.returncode}."
        )
        return fail(
            "Could not check whether the local RPM is already installed: " + detail
        )

    cli_anatomy = (
        PackagePhysicalAnatomy.from_file_paths(raw_file_paths, raw_provs)
        if raw_file_paths
        else PackagePhysicalAnatomy.from_manifest_data(
            raw_dirs, raw_provs, raw_basenames
        )
    )
    return LocalRpmInspectionResult(
        file_path=os.path.abspath(file_path),
        name=name,
        version=ver,
        release=rel,
        arch=arch,
        summary=summary,
        description=desc,
        license=lic,
        url=url,
        size_bytes=size,
        requires=raw_reqs,
        provides=raw_provs,
        classification=classification,
        is_already_installed=is_installed,
        installed_version=inst_ver,
        desktop_entry_ids=tuple(sorted(cli_anatomy.provided_desktop_ids))
        if cli_anatomy.provided_desktop_ids
        else (),
        metainfo_files=tuple(sorted(cli_anatomy.provided_metainfo_files))
        if cli_anatomy.provided_metainfo_files
        else (),
        icon_names=extract_rpm_header_icon_names(raw_file_paths),
    )


class LocalRpmInspectionSignals(QObject):
    """Terminal outcomes for one local RPM header inspection."""

    inspected = pyqtSignal(str, object)
    failed = pyqtSignal(str, str)


class LocalRpmInspectionWorker(ShutdownSafeRunnable):
    """Inspect a local RPM without pausing the application event loop."""

    def __init__(self, file_path: str) -> None:
        super().__init__()
        self.file_path = file_path
        self.signals = LocalRpmInspectionSignals()
        self._is_cancelled = threading.Event()
        self.setAutoDelete(True)

    def cancel(self) -> None:
        self._is_cancelled.set()

    @pyqtSlot()
    def run(self) -> None:
        if self._is_cancelled.is_set():
            return
        try:
            inspect_fn = _backend_hook("inspect_local_rpm_file", inspect_local_rpm_file)
            result = inspect_fn(self.file_path, raise_on_failure=True)
        except LocalRpmInspectionError as error:
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(self.file_path, str(error))
        except Exception as error:
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(
                    self.file_path, f"{type(error).__name__}: {error}"
                )
        else:
            if not self._is_cancelled.is_set():
                if isinstance(result, LocalRpmInspectionResult):
                    if result.capabilities is None:
                        result.capabilities = PackageCapabilities.from_sequences(
                            provides=result.provides,
                            requires=result.requires,
                        )
                    if (
                        result.signature_report is None
                        and isinstance(self.file_path, str)
                        and "\x00" not in self.file_path
                        and os.path.isfile(self.file_path)
                    ):
                        try:
                            sig_fn = _backend_hook(
                                "verify_rpm_file_signature", verify_rpm_file_signature
                            )
                            result.signature_report = sig_fn(self.file_path)
                        except Exception:
                            LOGGER.warning(
                                "Signature verification failed unexpectedly for %r.",
                                self.file_path,
                                exc_info=True,
                            )
                if not self._is_cancelled.is_set():
                    self.signals.inspected.emit(self.file_path, result)


class FileOwnerLookupError(RuntimeError):
    """RPM ownership inspection could not complete, rather than finding no owner."""


def find_package_owning_file_info(
    file_path: str, *, raise_on_failure: bool = False
) -> PackageInfo | None:
    """Resolve the exact installed RPM record owning ``file_path``."""
    in_flatpak = _backend_hook("is_running_in_flatpak", is_running_in_flatpak)
    if in_flatpak():
        if raise_on_failure:
            raise FileOwnerLookupError(
                flatpak_read_only_unavailable("File-owner lookup")
            )
        return None

    def fail(detail: str) -> None:
        LOGGER.warning("RPM file-owner lookup failed for %r: %s", file_path, detail)
        if raise_on_failure:
            raise FileOwnerLookupError(detail)

    if not isinstance(file_path, str) or "\x00" in file_path:
        return None
    clean_path = file_path.strip().removeprefix("file:").strip()
    if not clean_path.startswith("/"):
        return None

    clean_path = os.path.normpath(clean_path)
    real_path = os.path.realpath(clean_path)
    target_paths = {clean_path, real_path}
    candidate_basenames = [
        name
        for name in (os.path.basename(real_path), os.path.basename(clean_path))
        if name
    ]
    rpm_mod = _backend_hook("rpm", rpm)

    def package_info_from_header(header: Any) -> PackageInfo:
        name = _decode_rpm_str(header[rpm_mod.RPMTAG_NAME]).strip()
        version = _decode_rpm_str(header[rpm_mod.RPMTAG_VERSION]).strip()
        release = _decode_rpm_str(header[rpm_mod.RPMTAG_RELEASE]).strip()
        arch = _decode_rpm_str(header[rpm_mod.RPMTAG_ARCH]).strip()
        if not all((name, version, release, arch)):
            raise RuntimeError(
                "Native RPM file-owner record has an incomplete package identity."
            )
        return PackageInfo(
            name=name,
            version=version,
            release=release,
            arch=arch,
            epoch=_normalise_rpm_epoch(header[rpm_mod.RPMTAG_EPOCH]),
            state=PackageState.INSTALLED,
        )

    create_ts = _backend_hook("create_rpm_transaction_set", create_rpm_transaction_set)
    ts = create_ts()
    if ts is not None:
        owner_pkg: PackageInfo | None = None
        with RPM_GLOBAL_LOCK:
            matches = None
            try:
                for base_name in dict.fromkeys(candidate_basenames):
                    matches = ts.dbMatch("basenames", base_name)
                    for hdr in matches:
                        dirs = [
                            _decode_rpm_str(d)
                            for d in (hdr[rpm_mod.RPMTAG_DIRNAMES] or [])
                        ]
                        bases = [
                            _decode_rpm_str(b)
                            for b in (hdr[rpm_mod.RPMTAG_BASENAMES] or [])
                        ]
                        d_indices = hdr[rpm_mod.RPMTAG_DIRINDEXES] or []

                        if len(d_indices) == len(bases):
                            for b, d_idx in zip(bases, d_indices, strict=True):
                                if b == base_name and 0 <= d_idx < len(dirs):
                                    full_file = dirs[d_idx].rstrip("/") + "/" + b
                                    if full_file in target_paths:
                                        owner_pkg = package_info_from_header(hdr)
                                        break
                        else:
                            files = [
                                _decode_rpm_str(f)
                                for f in (hdr[rpm_mod.RPMTAG_FILENAMES] or [])
                            ]
                            if any(p in files for p in target_paths):
                                owner_pkg = package_info_from_header(hdr)
                        if owner_pkg is not None:
                            break
                    del matches
                    matches = None
                    if owner_pkg is not None:
                        break
            except Exception:
                LOGGER.warning(
                    "Native RPM ownership lookup failed for %r; trying `rpm -qf` as a fallback.",
                    clean_path,
                    exc_info=True,
                )
            finally:
                if matches is not None:
                    del matches
                del ts
        if owner_pkg is not None:
            return owner_pkg

    field_separator = "\x1f"
    query_format = (
        f"%{{NAME}}{field_separator}%{{EPOCH}}{field_separator}%{{VERSION}}"
        f"{field_separator}%{{RELEASE}}{field_separator}%{{ARCH}}\n"
    )
    try:
        clean_env = get_clean_env()
        clean_env["LC_ALL"] = "C"
        for query_target in dict.fromkeys((real_path, clean_path)):
            cmd = ["rpm", "-qf", "--queryformat", query_format, "--", query_target]
            res = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=clean_env,
                check=False,
                timeout=4,
            )
            if res.returncode == 1:
                continue
            if res.returncode != 0:
                fail(
                    res.stderr.strip()
                    or f"rpm file-owner query exited with status {res.returncode}."
                )
                return None
            records = [line for line in res.stdout.splitlines() if line.strip()]
            if len(records) == 1:
                parts = records[0].split(field_separator)
                if len(parts) == 5:
                    name, raw_epoch, version, release, arch = (
                        value.strip() for value in parts
                    )
                    if (
                        RPM_PACKAGE_NAME_PATTERN.fullmatch(name) is not None
                        and version
                        and release
                        and arch
                    ):
                        return PackageInfo(
                            name=name,
                            version=version,
                            release=release,
                            arch=arch,
                            epoch=_normalise_rpm_epoch(raw_epoch),
                            state=PackageState.INSTALLED,
                        )
            fail(
                "rpm file-owner query succeeded without returning one valid package identity."
            )
            return None
    except (OSError, subprocess.TimeoutExpired) as exc:
        fail(f"rpm file-owner query failed: {describe_subprocess_failure(exc)}")

    return None


class FileOwnerLookupSignals(QObject):
    """Terminal outcomes for one potentially slow RPM file-owner lookup."""

    resolved = pyqtSignal(str, object)
    failed = pyqtSignal(str, str)


class FileOwnerLookupWorker(ShutdownSafeRunnable):
    """Resolve one file owner without blocking interactive search input."""

    def __init__(self, file_path: str) -> None:
        super().__init__()
        self.file_path = file_path
        self.signals = FileOwnerLookupSignals()
        self._is_cancelled = threading.Event()
        self.setAutoDelete(True)

    def cancel(self) -> None:
        self._is_cancelled.set()

    @pyqtSlot()
    def run(self) -> None:
        if self._is_cancelled.is_set():
            return
        try:
            lookup_fn = _backend_hook(
                "find_package_owning_file_info", find_package_owning_file_info
            )
            owner = lookup_fn(self.file_path, raise_on_failure=True)
        except FileOwnerLookupError as error:
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(self.file_path, str(error))
        except Exception as error:
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(
                    self.file_path, f"{type(error).__name__}: {error}"
                )
        else:
            if not self._is_cancelled.is_set():
                self.signals.resolved.emit(self.file_path, owner)


__all__ = (
    "HAS_NATIVE_RPM",
    "RPM_GLOBAL_LOCK",
    "FileOwnerLookupError",
    "FileOwnerLookupSignals",
    "FileOwnerLookupWorker",
    "LocalRpmInspectionError",
    "LocalRpmInspectionSignals",
    "LocalRpmInspectionWorker",
    "_create_read_only_rpm_transaction_set_unlocked",
    "_header_matches_package",
    "_rpm_query_target",
    "create_rpm_transaction_set",
    "extract_header_capabilities",
    "find_package_owning_file_info",
    "get_system_protected_packages",
    "inspect_local_rpm_file",
    "parse_rpmkeys_output",
    "read_rpm_file_sizes",
    "read_rpm_size_bytes",
    "rpm",
    "verify_rpm_file_signature",
)
