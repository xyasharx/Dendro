# dendro/core/rpm_detail_workers.py
"""Qt workers for RPM files, changelogs, scriptlets, verification, and capabilities."""

from __future__ import annotations

import logging
import stat
import subprocess
import threading
from datetime import UTC, datetime
from types import MappingProxyType
from typing import Any, Final

from PyQt6.QtCore import QObject, pyqtSignal, pyqtSlot

from dendro.core.backend_parsers import (
    CVE_REGEX_PATTERN,
    parse_rpm_verify_line,
)
from dendro.core.config_drift import (
    RPMFILE_CONFIG,
    ConfigDriftScanReport,
    scan_config_drift,
)
from dendro.core.i18n import tr
from dendro.core.package_types import (
    FileVerificationResult,
    PackageCapabilities,
    PackageChangelogEntry,
    PackageFileInfo,
    PackageInfo,
    PackageScriptlets,
    PackageState,
    _decode_rpm_str,
)
from dendro.core.process_utils import (
    describe_subprocess_failure,
    flatpak_read_only_unavailable,
    get_clean_env,
    is_running_in_flatpak,
)
from dendro.core.rpm_dep_workers import (
    BackendSignals,
    _backend_hook,
    _get_host_environment,
)
from dendro.core.rpm_inspection import (
    RPM_GLOBAL_LOCK,
    _header_matches_package,
    _rpm_query_target,
    create_rpm_transaction_set,
    extract_header_capabilities,
    read_rpm_file_sizes,
    rpm,
)
from dendro.core.worker_lifecycle import ShutdownSafeRunnable

LOGGER = logging.getLogger(__name__)

_NATIVE_SCRIPTLET_TAGS: Final[tuple[tuple[str, str, str], ...]] = (
    ("pretrans", "RPMTAG_PRETRANS", "RPMTAG_PRETRANSPROG"),
    ("prein", "RPMTAG_PREIN", "RPMTAG_PREINPROG"),
    ("postin", "RPMTAG_POSTIN", "RPMTAG_POSTINPROG"),
    ("preun", "RPMTAG_PREUN", "RPMTAG_PREUNPROG"),
    ("postun", "RPMTAG_POSTUN", "RPMTAG_POSTUNPROG"),
    ("posttrans", "RPMTAG_POSTTRANS", "RPMTAG_POSTTRANSPROG"),
    ("preuntrans", "RPMTAG_PREUNTRANS", "RPMTAG_PREUNTRANSPROG"),
    ("postuntrans", "RPMTAG_POSTUNTRANS", "RPMTAG_POSTUNTRANSPROG"),
    ("verify", "RPMTAG_VERIFYSCRIPT", "RPMTAG_VERIFYSCRIPTPROG"),
)
_SCRIPTLET_HEADINGS: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        "pretrans scriptlet": "pretrans",
        "preinstall scriptlet": "prein",
        "postinstall scriptlet": "postin",
        "preuninstall scriptlet": "preun",
        "postuninstall scriptlet": "postun",
        "posttrans scriptlet": "posttrans",
        "preuntrans scriptlet": "preuntrans",
        "postuntrans scriptlet": "postuntrans",
        "verify scriptlet": "verify",
    }
)
_PROGRAM_HEADINGS: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        "pretrans program:": "pretrans",
        "preinstall program:": "prein",
        "postinstall program:": "postin",
        "preuninstall program:": "preun",
        "postuninstall program:": "postun",
        "posttrans program:": "posttrans",
        "preuntrans program:": "preuntrans",
        "postuntrans program:": "postuntrans",
        "verify program:": "verify",
    }
)


def _format_changelog_utc_date(timestamp: int) -> str:
    """Format a Unix timestamp as UTC ``YYYY-MM-DD``, returning ``""`` if invalid."""
    if not timestamp:
        return ""
    try:
        return datetime.fromtimestamp(timestamp, tz=UTC).strftime("%Y-%m-%d")
    except (OSError, ValueError, OverflowError):
        return ""


class PackageFilesWorker(ShutdownSafeRunnable):
    def __init__(self, package_name: str, package_info: PackageInfo | None = None):
        super().__init__()
        self.signals = BackendSignals()
        self.package_name = package_name
        self.package_info = package_info
        self._is_cancelled = threading.Event()

    def cancel(self) -> None:
        self._is_cancelled.set()

    @pyqtSlot()
    def run(self) -> None:
        if self._is_cancelled.is_set():
            return
        in_flatpak = _backend_hook("is_running_in_flatpak", is_running_in_flatpak)
        if in_flatpak():
            self.signals.error_occurred.emit(
                self.package_name,
                flatpak_read_only_unavailable("Installed-package file inspection"),
            )
            return

        create_ts = _backend_hook(
            "create_rpm_transaction_set", create_rpm_transaction_set
        )
        rpm_mod = _backend_hook("rpm", rpm)
        try:
            files: list[PackageFileInfo] = []
            ts = create_ts()

            if ts is not None:
                package_found = False
                with RPM_GLOBAL_LOCK:
                    matches = None
                    try:
                        matches = ts.dbMatch("name", self.package_name)
                        for hdr in matches:
                            if not _header_matches_package(hdr, self.package_info):
                                continue
                            package_found = True
                            if self._is_cancelled.is_set():
                                return

                            filenames = hdr[rpm_mod.RPMTAG_FILENAMES] or []
                            filesizes = read_rpm_file_sizes(hdr, rpm_mod)
                            filemodes = hdr[rpm_mod.RPMTAG_FILEMODES] or []
                            fileflags_tag = getattr(rpm_mod, "RPMTAG_FILEFLAGS", None)
                            try:
                                raw_fileflags = (
                                    hdr[fileflags_tag] or []
                                    if fileflags_tag is not None
                                    else []
                                )
                            except (KeyError, IndexError, TypeError):
                                raw_fileflags = []
                            has_fileflags = len(raw_fileflags) == len(filenames)
                            config_bit = getattr(
                                rpm_mod, "RPMFILE_CONFIG", RPMFILE_CONFIG
                            )
                            if len(filesizes) != len(filenames) or len(
                                filemodes
                            ) != len(filenames):
                                raise RuntimeError(
                                    "Native RPM file manifest has mismatched path, size, or mode fields."
                                )

                            for i, raw_path in enumerate(filenames):
                                path = _decode_rpm_str(raw_path)
                                if not path.startswith("/"):
                                    raise RuntimeError(
                                        "Native RPM file manifest contains an invalid path."
                                    )
                                size = int(filesizes[i])
                                if size < 0:
                                    raise RuntimeError(
                                        "Native RPM file manifest contains a negative file size."
                                    )
                                mode_int = int(filemodes[i])
                                mode_octal = oct(mode_int)

                                is_dir = stat.S_ISDIR(mode_int)
                                is_config = (
                                    bool(int(raw_fileflags[i]) & config_bit)
                                    if has_fileflags
                                    else path.startswith("/etc/")
                                )
                                is_executable = stat.S_ISREG(mode_int) and bool(
                                    mode_int & 0o111
                                )

                                files.append(
                                    PackageFileInfo(
                                        path=path,
                                        size_bytes=size,
                                        mode=mode_octal,
                                        is_dir=is_dir,
                                        is_config=is_config,
                                        is_executable=is_executable,
                                    )
                                )
                            break
                    finally:
                        del matches
                        del ts
                if not package_found:
                    raise LookupError(
                        f"Package '{self.package_name}' is not installed."
                    )
            else:
                field_separator = "\x1f"
                query_format = (
                    f"[%{{FILENAMES}}{field_separator}%{{LONGFILESIZES}}"
                    f"{field_separator}%{{FILEMODES:octal}}"
                    f"{field_separator}%{{FILEFLAGS}}\n]"
                )
                cmd = [
                    "rpm",
                    "-q",
                    "--queryformat",
                    query_format,
                    "--",
                    _rpm_query_target(self.package_name, self.package_info),
                ]
                if self._is_cancelled.is_set():
                    return
                file_env = get_clean_env()
                file_env["LC_ALL"] = "C"
                res = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    env=file_env,
                    check=False,
                    timeout=10,
                )

                if res.returncode != 0:
                    detail = (
                        res.stderr.strip()
                        or f"rpm file-list query exited with status {res.returncode}."
                    )
                    raise RuntimeError(
                        f"Could not read files for '{self.package_name}': {detail}"
                    )
                if not self._is_cancelled.is_set():
                    for line in res.stdout.splitlines():
                        if self._is_cancelled.is_set():
                            return
                        if not line:
                            continue
                        parts = line.split(field_separator)
                        if len(parts) not in (3, 4):
                            raise RuntimeError(
                                "rpm file-list query returned a malformed file record; "
                                "refusing to display a partial manifest."
                            )
                        path, size_text, mode = parts[:3]
                        raw_flag = parts[3] if len(parts) == 4 else ""
                        if not path.startswith("/"):
                            raise RuntimeError(
                                "rpm file-list query returned a file record with an invalid path."
                            )
                        try:
                            size = int(size_text)
                        except ValueError as exc:
                            raise RuntimeError(
                                "rpm file-list query returned a file record with an invalid size."
                            ) from exc
                        if size < 0:
                            raise RuntimeError(
                                "rpm file-list query returned a file record with a negative size."
                            )
                        if not mode:
                            raise RuntimeError(
                                "rpm file-list query returned a file record with an invalid mode."
                            )
                        try:
                            parsed_mode = int(mode, 8)
                        except ValueError:
                            is_dir = False
                            is_executable = "/bin/" in path or "/sbin/" in path
                        else:
                            is_dir = stat.S_ISDIR(parsed_mode)
                            is_executable = stat.S_ISREG(parsed_mode) and bool(
                                parsed_mode & 0o111
                            )
                        try:
                            is_config = (
                                bool(int(raw_flag) & RPMFILE_CONFIG)
                                if raw_flag
                                else path.startswith("/etc/")
                            )
                        except ValueError:
                            is_config = path.startswith("/etc/")

                        files.append(
                            PackageFileInfo(
                                path=path,
                                size_bytes=size,
                                mode=mode,
                                is_dir=is_dir,
                                is_config=is_config,
                                is_executable=is_executable,
                            )
                        )

            if not self._is_cancelled.is_set():
                self.signals.package_files_loaded.emit(self.package_name, files)

        except Exception as ex:
            if not self._is_cancelled.is_set():
                self.signals.error_occurred.emit(
                    self.package_name,
                    tr("Could not read the package file list: {detail}").format(
                        detail=describe_subprocess_failure(ex)
                    ),
                )


class PackageChangelogWorker(ShutdownSafeRunnable):
    """Read installed-package changelogs without hiding RPM or I/O failures."""

    def __init__(self, package_name: str, package_info: PackageInfo | None = None):
        super().__init__()
        self.signals = BackendSignals()
        self.package_name = package_name
        self.package_info = package_info
        self._cve_pattern = CVE_REGEX_PATTERN
        self._is_cancelled = threading.Event()

    def cancel(self) -> None:
        self._is_cancelled.set()

    @pyqtSlot()
    def run(self) -> None:
        if self._is_cancelled.is_set():
            return
        in_flatpak = _backend_hook("is_running_in_flatpak", is_running_in_flatpak)
        if in_flatpak():
            self.signals.error_occurred.emit(
                self.package_name,
                flatpak_read_only_unavailable("Package changelog inspection"),
            )
            return

        create_ts = _backend_hook(
            "create_rpm_transaction_set", create_rpm_transaction_set
        )
        rpm_mod = _backend_hook("rpm", rpm)
        entries: list[PackageChangelogEntry] = []
        failures: list[str] = []
        package_found = False
        ts = create_ts()
        if ts is not None:
            raw_changelog_triples: list[tuple[Any, int, Any]] = []
            with RPM_GLOBAL_LOCK:
                matches = None
                try:
                    matches = ts.dbMatch("name", self.package_name)
                    for hdr in matches:
                        if not _header_matches_package(hdr, self.package_info):
                            continue
                        names = hdr[rpm_mod.RPMTAG_CHANGELOGNAME] or []
                        times = hdr[rpm_mod.RPMTAG_CHANGELOGTIME] or []
                        texts = hdr[rpm_mod.RPMTAG_CHANGELOGTEXT] or []
                        for index, raw_author in enumerate(names):
                            if index < len(times):
                                raw_time = times[index]
                                if isinstance(raw_time, bool):
                                    raise TypeError("boolean RPM changelog timestamp")
                                timestamp = int(raw_time)
                            else:
                                timestamp = 0
                            raw_text = texts[index] if index < len(texts) else ""
                            raw_changelog_triples.append(
                                (raw_author, timestamp, raw_text)
                            )
                        package_found = True
                        break
                except Exception as exc:
                    package_found = False
                    raw_changelog_triples.clear()
                    failures.append(
                        f"native RPM changelog query failed: {describe_subprocess_failure(exc)}"
                    )
                finally:
                    if matches is not None:
                        del matches
                    del ts

            for raw_author, timestamp, raw_text in raw_changelog_triples:
                if self._is_cancelled.is_set():
                    return
                text = _decode_rpm_str(raw_text)
                entries.append(
                    PackageChangelogEntry(
                        author=_decode_rpm_str(raw_author),
                        timestamp=timestamp,
                        date_str=_format_changelog_utc_date(timestamp),
                        text=text,
                        cves=sorted(set(self._cve_pattern.findall(text))),
                    )
                )

        if not entries and not package_found:
            if self._is_cancelled.is_set():
                return
            try:
                changelog_env = get_clean_env()
                changelog_env["LC_ALL"] = "C"
                res = subprocess.run(
                    [
                        "rpm",
                        "-q",
                        "--changelog",
                        "--",
                        _rpm_query_target(self.package_name, self.package_info),
                    ],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    env=changelog_env,
                    check=False,
                    timeout=8,
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                failures.append(
                    "rpm is not installed on this system"
                    if isinstance(exc, FileNotFoundError)
                    else f"rpm changelog command failed: {describe_subprocess_failure(exc)}"
                )
            else:
                if res.returncode != 0:
                    failures.append(
                        res.stderr.strip()
                        or f"rpm changelog query exited with status {res.returncode}."
                    )
                else:
                    failures.clear()
                    header = ""
                    body: list[str] = []
                    for line in res.stdout.splitlines():
                        if line.startswith("* "):
                            if header:
                                content = "\n".join(body).strip()
                                entries.append(
                                    PackageChangelogEntry(
                                        author=header,
                                        timestamp=0,
                                        date_str="",
                                        text=content,
                                        cves=sorted(
                                            set(self._cve_pattern.findall(content))
                                        ),
                                    )
                                )
                            header, body = line[2:].strip(), []
                        else:
                            body.append(line)
                    if header:
                        content = "\n".join(body).strip()
                        entries.append(
                            PackageChangelogEntry(
                                author=header,
                                timestamp=0,
                                date_str="",
                                text=content,
                                cves=sorted(set(self._cve_pattern.findall(content))),
                            )
                        )
                    if res.stdout.strip() and not entries:
                        failures.append(
                            "rpm changelog output did not contain recognizable entries."
                        )

        if failures and not entries:
            if not self._is_cancelled.is_set():
                self.signals.error_occurred.emit(
                    self.package_name,
                    tr("Could not read package changelog: {detail}").format(
                        detail=" | ".join(failures)
                    ),
                )
            return
        if not self._is_cancelled.is_set():
            self.signals.package_changelog_loaded.emit(self.package_name, entries)


class PackageScriptletsWorker(ShutdownSafeRunnable):
    """Read installed RPM scriptlets without misreporting failed reads as empty data."""

    def __init__(self, package_name: str, package_info: PackageInfo | None = None):
        super().__init__()
        self.signals = BackendSignals()
        self.package_name = package_name
        self.package_info = package_info
        self._is_cancelled = threading.Event()

    def cancel(self) -> None:
        self._is_cancelled.set()

    @pyqtSlot()
    def run(self) -> None:
        if self._is_cancelled.is_set():
            return
        in_flatpak = _backend_hook("is_running_in_flatpak", is_running_in_flatpak)
        if in_flatpak():
            self.signals.error_occurred.emit(
                self.package_name,
                flatpak_read_only_unavailable("RPM scriptlet inspection"),
            )
            return

        create_ts = _backend_hook(
            "create_rpm_transaction_set", create_rpm_transaction_set
        )
        rpm_mod = _backend_hook("rpm", rpm)
        scripts = PackageScriptlets()
        failures: list[str] = []
        package_found = False
        ts = create_ts()
        if ts is not None:
            with RPM_GLOBAL_LOCK:
                matches = None
                try:
                    matches = ts.dbMatch("name", self.package_name)
                    for hdr in matches:
                        if not _header_matches_package(hdr, self.package_info):
                            continue
                        for (
                            attr,
                            body_tag_name,
                            prog_tag_name,
                        ) in _NATIVE_SCRIPTLET_TAGS:
                            body_tag = getattr(rpm_mod, body_tag_name, None)
                            if body_tag is None:
                                continue
                            body = _decode_rpm_str(hdr[body_tag] or "").strip()
                            if not body:
                                prog_tag = getattr(rpm_mod, prog_tag_name, None)
                                raw_prog = (
                                    hdr[prog_tag] if prog_tag is not None else None
                                )
                                if isinstance(raw_prog, (list, tuple)):
                                    prog = " ".join(
                                        _decode_rpm_str(p).strip()
                                        for p in raw_prog
                                        if _decode_rpm_str(p).strip()
                                    )
                                else:
                                    prog = _decode_rpm_str(raw_prog or "").strip()
                                if prog:
                                    body = f"# program: {prog}"
                            if body:
                                setattr(scripts, attr, body)
                        package_found = True
                        break
                except Exception as exc:
                    package_found = False
                    scripts = PackageScriptlets()
                    failures.append(
                        f"native RPM scriptlet query failed: {describe_subprocess_failure(exc)}"
                    )
                finally:
                    if matches is not None:
                        del matches
                    del ts

        if not scripts.has_any and not package_found:
            if self._is_cancelled.is_set():
                return
            try:
                script_env = get_clean_env()
                script_env["LC_ALL"] = "C"
                res = subprocess.run(
                    [
                        "rpm",
                        "-q",
                        "--scripts",
                        "--",
                        _rpm_query_target(self.package_name, self.package_info),
                    ],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    env=script_env,
                    check=False,
                    timeout=6,
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                failures.append(
                    "rpm is not installed on this system"
                    if isinstance(exc, FileNotFoundError)
                    else f"rpm scriptlet command failed: {describe_subprocess_failure(exc)}"
                )
            else:
                if res.returncode != 0:
                    failures.append(
                        res.stderr.strip()
                        or f"rpm scriptlet query exited with status {res.returncode}."
                    )
                else:
                    failures.clear()
                if res.returncode == 0 and res.stdout.strip():
                    current_tag: str | None = None
                    recognized_heading = False
                    buffer: list[str] = []
                    for line in res.stdout.splitlines():
                        stripped_lower = line.strip().lower()
                        next_tag = next(
                            (
                                tag
                                for heading, tag in _SCRIPTLET_HEADINGS.items()
                                if stripped_lower.startswith(heading)
                                and stripped_lower.endswith(":")
                            ),
                            None,
                        )
                        if next_tag:
                            recognized_heading = True
                            if current_tag:
                                setattr(scripts, current_tag, "\n".join(buffer).strip())
                            current_tag, buffer = next_tag, []
                            continue
                        prog_match = next(
                            (
                                (heading, tag)
                                for heading, tag in _PROGRAM_HEADINGS.items()
                                if stripped_lower.startswith(heading)
                            ),
                            None,
                        )
                        if prog_match is not None:
                            recognized_heading = True
                            if current_tag:
                                setattr(scripts, current_tag, "\n".join(buffer).strip())
                                current_tag, buffer = None, []
                            heading, tag = prog_match
                            prog_value = line.strip()[len(heading) :].strip()
                            setattr(
                                scripts,
                                tag,
                                f"# program: {prog_value}" if prog_value else heading,
                            )
                            continue
                        buffer.append(line)
                    if current_tag:
                        setattr(scripts, current_tag, "\n".join(buffer).strip())
                    if not recognized_heading:
                        failures.append(
                            "rpm scriptlet output did not contain recognizable scriptlet headings."
                        )

        if failures and not scripts.has_any:
            if not self._is_cancelled.is_set():
                self.signals.error_occurred.emit(
                    self.package_name,
                    tr("Could not read RPM scriptlets: {detail}").format(
                        detail=" | ".join(failures)
                    ),
                )
            return
        if not self._is_cancelled.is_set():
            self.signals.package_scriptlets_loaded.emit(self.package_name, scripts)


class PackageVerifyWorker(ShutdownSafeRunnable):
    def __init__(
        self,
        package_name: str,
        package_info: PackageInfo | None = None,
        *,
        ignore_mtime: bool | None = None,
    ):
        super().__init__()
        self.signals = BackendSignals()
        self.package_name = package_name
        self.package_info = package_info
        self._ignore_mtime_override = ignore_mtime
        self.ignored_mtime = False
        self._is_cancelled = threading.Event()

    def cancel(self) -> None:
        self._is_cancelled.set()

    @pyqtSlot()
    def run(self) -> None:
        if self._is_cancelled.is_set():
            return
        in_flatpak = _backend_hook("is_running_in_flatpak", is_running_in_flatpak)
        if in_flatpak():
            if not self._is_cancelled.is_set():
                self.signals.error_occurred.emit(
                    self.package_name,
                    flatpak_read_only_unavailable("RPM file verification"),
                )
            return

        host_env_fn = _backend_hook("get_host_environment", _get_host_environment)
        ignore_mtime = (
            host_env_fn().normalizes_rpm_mtimes
            if self._ignore_mtime_override is None
            else bool(self._ignore_mtime_override)
        )
        self.ignored_mtime = ignore_mtime
        command = ["rpm", "-V"]
        if ignore_mtime:
            command.append("--nomtime")
        command.extend(("--", _rpm_query_target(self.package_name, self.package_info)))

        verify_env = get_clean_env()
        verify_env["LC_ALL"] = "C"

        try:
            res = subprocess.run(
                command,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=verify_env,
                check=False,
                timeout=18,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            if not self._is_cancelled.is_set():
                self.signals.error_occurred.emit(
                    self.package_name,
                    tr("Could not verify package files: {detail}").format(
                        detail=describe_subprocess_failure(exc)
                    ),
                )
            return

        if res.returncode not in {0, 1} or (
            res.returncode == 1 and not res.stdout.strip() and res.stderr.strip()
        ):
            detail = (
                res.stderr.strip()
                or f"rpm verification exited with status {res.returncode}."
            )
            if not self._is_cancelled.is_set():
                self.signals.error_occurred.emit(
                    self.package_name,
                    tr("Could not verify package files: {detail}").format(
                        detail=detail
                    ),
                )
            return

        results: list[FileVerificationResult] = []
        unparsed_lines: list[str] = []
        for line in res.stdout.splitlines():
            line = line.rstrip()
            if not line:
                continue

            parsed = parse_rpm_verify_line(line)
            if parsed is None:
                unparsed_lines.append(line)
                continue
            results.append(parsed)
        if unparsed_lines:
            if not self._is_cancelled.is_set():
                self.signals.error_occurred.emit(
                    self.package_name,
                    tr("Could not verify package files: {detail}").format(
                        detail=(
                            "rpm verification output contained an unrecognized line: "
                            + unparsed_lines[0]
                        )
                    ),
                )
            return
        if not self._is_cancelled.is_set():
            self.signals.package_verification_finished.emit(self.package_name, results)


class PackageCapabilitiesWorker(ShutdownSafeRunnable):
    """Fetch structured RPM capabilities for installed or remote packages."""

    def __init__(
        self,
        package_name: str,
        package_info: PackageInfo | None = None,
        *,
        client_factory: Any = None,
    ):
        super().__init__()
        self.signals = BackendSignals()
        self.package_name = package_name
        self.package_info = package_info
        self._client_factory = client_factory
        self._is_cancelled = threading.Event()

    def cancel(self) -> None:
        self._is_cancelled.set()

    @pyqtSlot()
    def run(self) -> None:
        if self._is_cancelled.is_set():
            return

        in_flatpak = _backend_hook("is_running_in_flatpak", is_running_in_flatpak)
        if in_flatpak():
            self.signals.error_occurred.emit(
                self.package_name,
                flatpak_read_only_unavailable("Capability inspection"),
            )
            return

        if (
            self.package_info is not None
            and self.package_info.state == PackageState.AVAILABLE
        ):
            self._run_remote_capabilities()
            return

        create_ts = _backend_hook(
            "create_rpm_transaction_set", create_rpm_transaction_set
        )
        rpm_mod = _backend_hook("rpm", rpm)
        ts = create_ts()
        if ts is not None:
            try:
                package_found = False
                caps: PackageCapabilities | None = None
                with RPM_GLOBAL_LOCK:
                    matches = None
                    try:
                        matches = ts.dbMatch("name", self.package_name)
                        for hdr in matches:
                            if not _header_matches_package(hdr, self.package_info):
                                continue
                            package_found = True
                            caps = extract_header_capabilities(hdr, rpm_mod)
                            break
                    finally:
                        if matches is not None:
                            del matches
                        del ts
                if not package_found or caps is None:
                    raise LookupError(
                        f"Package '{self.package_name}' is not installed."
                    )
            except Exception as ex:
                if not self._is_cancelled.is_set():
                    self.signals.error_occurred.emit(
                        self.package_name,
                        tr("Could not inspect capabilities: {detail}").format(
                            detail=str(ex)
                        ),
                    )
                return

            if not self._is_cancelled.is_set():
                self.signals.package_capabilities_loaded.emit(self.package_name, caps)
            return

        if self._is_cancelled.is_set():
            return

        field_sep = "\x1f"
        list_sep = "\x07"
        tag_blocks = [
            f"[%{{{name_tag}}} %{{{flag_tag}:depflags}} %{{{ver_tag}}}{list_sep}]"
            for name_tag, flag_tag, ver_tag in (
                ("PROVIDENAME", "PROVIDEFLAGS", "PROVIDEVERSION"),
                ("REQUIRENAME", "REQUIREFLAGS", "REQUIREVERSION"),
                ("RECOMMENDNAME", "RECOMMENDFLAGS", "RECOMMENDVERSION"),
                ("SUGGESTNAME", "SUGGESTFLAGS", "SUGGESTVERSION"),
                ("ENHANCENAME", "ENHANCEFLAGS", "ENHANCEVERSION"),
                ("SUPPLEMENTNAME", "SUPPLEMENTFLAGS", "SUPPLEMENTVERSION"),
                ("CONFLICTNAME", "CONFLICTFLAGS", "CONFLICTVERSION"),
                ("OBSOLETENAME", "OBSOLETEFLAGS", "OBSOLETEVERSION"),
            )
        ]
        query_format = field_sep.join(tag_blocks)
        cmd = [
            "rpm",
            "-q",
            "--queryformat",
            query_format,
            "--",
            _rpm_query_target(self.package_name, self.package_info),
        ]
        try:
            cap_env = get_clean_env()
            cap_env["LC_ALL"] = "C"
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=cap_env,
                check=False,
                timeout=8,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            if not self._is_cancelled.is_set():
                self.signals.error_occurred.emit(
                    self.package_name,
                    tr("Could not inspect capabilities: {detail}").format(
                        detail=describe_subprocess_failure(exc)
                    ),
                )
            return

        if proc.returncode != 0:
            detail = (
                proc.stderr.strip()
                or f"rpm capability query exited with status {proc.returncode}."
            )
            if not self._is_cancelled.is_set():
                self.signals.error_occurred.emit(
                    self.package_name,
                    tr("Could not inspect capabilities: {detail}").format(
                        detail=detail
                    ),
                )
            return

        sections = proc.stdout.split(field_sep)
        if len(sections) != 8:
            if not self._is_cancelled.is_set():
                self.signals.error_occurred.emit(
                    self.package_name,
                    tr("Could not inspect capabilities: {detail}").format(
                        detail="rpm returned a malformed capability record."
                    ),
                )
            return

        def _split_entries(raw: str) -> tuple[str, ...]:
            return tuple(
                dict.fromkeys(
                    " ".join(entry.split())
                    for entry in raw.split(list_sep)
                    if entry.strip()
                )
            )

        caps = PackageCapabilities(
            provides=_split_entries(sections[0]),
            requires=_split_entries(sections[1]),
            recommends=_split_entries(sections[2]),
            suggests=_split_entries(sections[3]),
            enhances=_split_entries(sections[4]),
            supplements=_split_entries(sections[5]),
            conflicts=_split_entries(sections[6]),
            obsoletes=_split_entries(sections[7]),
        )
        if not self._is_cancelled.is_set():
            self.signals.package_capabilities_loaded.emit(self.package_name, caps)

    def _run_remote_capabilities(self) -> None:
        from dendro.core.dnf5daemon import (
            Dnf5DaemonClient,
            Dnf5DaemonError,
            Dnf5DaemonUnavailable,
            Dnf5DaemonUnsupportedError,
        )

        pkg = self.package_info
        if pkg is None:
            return
        factory = (
            self._client_factory
            if self._client_factory is not None
            else _backend_hook("Dnf5DaemonClient", Dnf5DaemonClient)
        )
        host_env_fn = _backend_hook("get_host_environment", _get_host_environment)
        environment = host_env_fn()

        if self._client_factory is not None or environment.supports_dnf5_daemon_queries:
            client = None
            try:
                client = factory()
                caps = client.query_package_capabilities(
                    pkg.name,
                    arch=pkg.arch,
                    epoch=pkg.epoch,
                    version=pkg.version,
                    release=pkg.release,
                    repo_id=pkg.repository,
                    scope="available",
                    cancel_event=self._is_cancelled,
                )
            except (Dnf5DaemonUnavailable, Dnf5DaemonUnsupportedError):
                pass
            except Dnf5DaemonError as exc:
                cached_caps = pkg.capabilities()
                if not cached_caps.is_empty:
                    if not self._is_cancelled.is_set():
                        self.signals.package_capabilities_loaded.emit(
                            self.package_name, cached_caps
                        )
                    return
                if not self._is_cancelled.is_set():
                    self.signals.error_occurred.emit(
                        self.package_name,
                        tr("Could not inspect capabilities: {detail}").format(
                            detail=exc.detail
                        ),
                    )
                return
            except Exception as exc:
                cached_caps = pkg.capabilities()
                if not cached_caps.is_empty:
                    if not self._is_cancelled.is_set():
                        self.signals.package_capabilities_loaded.emit(
                            self.package_name, cached_caps
                        )
                    return
                if not self._is_cancelled.is_set():
                    self.signals.error_occurred.emit(
                        self.package_name,
                        tr("Could not inspect capabilities: {detail}").format(
                            detail=f"{type(exc).__name__}: {exc}"
                        ),
                    )
                return
            else:
                if not self._is_cancelled.is_set():
                    self.signals.package_capabilities_loaded.emit(
                        self.package_name, caps
                    )
                return
            finally:
                if client is not None:
                    close_fn = getattr(client, "close", None)
                    if callable(close_fn):
                        try:
                            close_fn()
                        except Exception:
                            LOGGER.debug(
                                "Could not close DNF5 daemon client cleanly.",
                                exc_info=True,
                            )

        cached_caps = pkg.capabilities()
        if not cached_caps.is_empty:
            if not self._is_cancelled.is_set():
                self.signals.package_capabilities_loaded.emit(
                    self.package_name, cached_caps
                )
            return

        if not self._is_cancelled.is_set():
            self.signals.error_occurred.emit(
                self.package_name,
                environment.feature_unavailable("Remote capability inspection"),
            )


class ConfigDriftSignals(QObject):
    """Signals emitted by :class:`ConfigDriftScanWorker`."""

    loaded = pyqtSignal(object)
    error_occurred = pyqtSignal(str)


class ConfigDriftScanWorker(ShutdownSafeRunnable):
    """Read-only background worker scanning ``%config`` files for ``.rpmnew``/``.rpmsave``."""

    def __init__(self, *, package_name: str = "") -> None:
        super().__init__()
        self.signals = ConfigDriftSignals()
        self.package_name = package_name.strip()
        self._is_cancelled = threading.Event()

    def cancel(self) -> None:
        self._is_cancelled.set()

    @pyqtSlot()
    def run(self) -> None:
        if self._is_cancelled.is_set():
            return
        in_flatpak = _backend_hook("is_running_in_flatpak", is_running_in_flatpak)
        if in_flatpak():
            if not self._is_cancelled.is_set():
                self.signals.error_occurred.emit(
                    flatpak_read_only_unavailable("Configuration drift scanning")
                )
            return

        host_env_fn = _backend_hook("get_host_environment", _get_host_environment)
        environment = host_env_fn()
        if not environment.supports_local_rpm_inspection:
            if not self._is_cancelled.is_set():
                self.signals.error_occurred.emit(
                    environment.feature_unavailable("Configuration drift scanning")
                )
            return

        try:
            report: ConfigDriftScanReport = scan_config_drift(
                package_name=self.package_name,
                cancel_check=self._is_cancelled.is_set,
            )
        except Exception as exc:
            if not self._is_cancelled.is_set():
                self.signals.error_occurred.emit(
                    tr("Could not scan configuration drift: {detail}").format(
                        detail=describe_subprocess_failure(exc)
                    )
                )
            return

        if not self._is_cancelled.is_set():
            self.signals.loaded.emit(report)


__all__ = (
    "ConfigDriftScanWorker",
    "ConfigDriftSignals",
    "PackageCapabilitiesWorker",
    "PackageChangelogWorker",
    "PackageFilesWorker",
    "PackageScriptletsWorker",
    "PackageVerifyWorker",
)
