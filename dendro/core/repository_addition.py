"""Validated, narrowly privileged installation of third-party repository files.

The DNF5 daemon API can list repositories and change the enabled state of an
existing one, but it does not create persistent repository configuration files.
This module deliberately does not invoke ``dnf``, a shell, or an arbitrary
host command. It downloads a direct HTTPS ``.repo`` file as the unprivileged
user, then sends its bounded UTF-8 payload to Dendro's fixed Polkit helper.
The helper independently validates and atomically creates one new file below
``/etc/yum.repos.d``.
"""

from __future__ import annotations

import hashlib
import os
import re
import ssl
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, cast
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from PyQt6.QtCore import (
    QObject,
    QProcess,
    QProcessEnvironment,
    QThreadPool,
    pyqtSignal,
    pyqtSlot,
)

from dendro.core.dnf5daemon import Dnf5DaemonValidationError
from dendro.core.host_environment import HostEnvironment, detect_host_environment
from dendro.core.operation_gate import HostOperationGate
from dendro.core.repository_deletion import (
    DEFAULT_HELPER_PATH,
    DEFAULT_PKEXEC_PATH,
    describe_helper_exit,
)
from dendro.core.worker_lifecycle import (
    ShutdownSafeRunnable,
    WorkerScope,
    connect_scoped_signal,
    start_scoped_worker,
)

MAX_REPOSITORY_URL_LENGTH = 4096
MAX_REPOSITORY_CONFIGURATION_BYTES = 256 * 1024
MAX_REDIRECT_BODY_BYTES = 64 * 1024
MAX_REDIRECTS = 3
# A transport deadline bounds an untrusted remote read; lifecycle completion is
# still signal-driven and never coordinated through a timer or polling loop.
NETWORK_TIMEOUT_SECONDS = 30
# The socket timeout applies to each read. A server that trickles bytes can keep
# every read below that timeout, so the whole download also has a deadline.
NETWORK_TOTAL_TIMEOUT_SECONDS = 60
_monotonic = time.monotonic
_FILENAME_SAFE = re.compile(r"[^a-z0-9._-]+")
COPR_HOST = "copr.fedorainfracloud.org"
_COPR_SLUG_SEGMENT_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_RELEASEVER_SAFE_PATTERN = re.compile(r"^(?:rawhide|[0-9]+)$")


class RepositoryConfigDownloadError(Dnf5DaemonValidationError):
    """A URL or downloaded repository configuration failed validation."""


@dataclass(frozen=True, slots=True)
class DownloadedRepositoryConfiguration:
    """Unprivileged, validated repository configuration awaiting authorization."""

    source_url: str
    destination_filename: str
    payload: bytes


def detect_fedora_releasever(*, os_release_path: str = "/etc/os-release") -> str:
    """Detect the host Fedora ``releasever`` (e.g. ``'44'`` or ``'rawhide'``)."""
    fields: dict[str, str] = {}
    try:
        with open(os_release_path, encoding="utf-8", errors="replace") as handle:
            for raw_line in handle:
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, raw_val = line.split("=", 1)
                val = raw_val.strip().strip('"').strip("'")
                fields[key.strip()] = val
    except OSError:
        return ""

    distro_id = fields.get("ID", "").strip().casefold()
    id_like = {part.strip().casefold() for part in fields.get("ID_LIKE", "").split()}
    if distro_id and distro_id != "fedora" and "fedora" not in id_like:
        return ""

    codename = fields.get("VERSION_CODENAME", "").strip().casefold()
    version_text = fields.get("VERSION", "").strip().casefold()
    support_ver = fields.get("REDHAT_SUPPORT_PRODUCT_VERSION", "").strip().casefold()
    if codename == "rawhide" or "rawhide" in version_text or support_ver == "rawhide":
        return "rawhide"

    version_id = fields.get("VERSION_ID", "").strip().casefold()
    if _RELEASEVER_SAFE_PATTERN.fullmatch(version_id):
        return version_id
    return ""


def _parse_copr_slug(spec: str) -> tuple[bool, str, str]:
    """Parse ``owner/project`` or ``@group/project`` into ``(is_group, owner, project)``."""
    cleaned = spec.strip()
    is_group = cleaned.startswith("@")
    owner_part = cleaned[1:] if is_group else cleaned
    if "/" not in owner_part:
        raise RepositoryConfigDownloadError(
            "Invalid COPR repository reference",
            "Enter a COPR repository as 'copr:owner/project', 'owner/project', or '@group/project'.",
        )
    parts = owner_part.split("/")
    if len(parts) != 2:
        raise RepositoryConfigDownloadError(
            "Invalid COPR repository reference",
            "COPR repository references must contain exactly one '/' between owner and project.",
        )
    owner, project = parts
    if (
        ".." in owner
        or ".." in project
        or not _COPR_SLUG_SEGMENT_PATTERN.fullmatch(owner)
        or not _COPR_SLUG_SEGMENT_PATTERN.fullmatch(project)
    ):
        raise RepositoryConfigDownloadError(
            "Invalid COPR repository reference",
            "COPR owner and project names may only contain letters, digits, '.', '_', and '-'.",
        )
    return is_group, owner, project


def resolve_copr_shorthand(
    spec: str,
    *,
    releasever: str = "",
    host: str = COPR_HOST,
) -> tuple[str, str]:
    """Expand a COPR shorthand into ``(https_repo_url, canonical_slug)``.

    Matches ``dnf5``'s ``copr_plugin`` repository URL convention for Fedora:
    - user repo: ``https://<host>/coprs/<owner>/<project>/repo/fedora-<ver>/<owner>-<project>-fedora-<ver>.repo``
    - group repo (``@group/project``): ``https://<host>/coprs/g/<group>/<project>/repo/fedora-<ver>/group_<group>-<project>-fedora-<ver>.repo``
    """
    if not isinstance(spec, str) or not spec.strip():
        raise RepositoryConfigDownloadError(
            "Invalid COPR repository reference",
            "Enter a COPR repository as 'copr:owner/project' or 'owner/project'.",
        )
    trimmed = spec.strip()
    if trimmed != spec or any(
        ch.isspace() or ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F for ch in trimmed
    ):
        raise RepositoryConfigDownloadError(
            "Invalid COPR repository reference",
            "COPR repository references cannot contain whitespace or control characters.",
        )

    lowered = trimmed.casefold()
    if lowered.startswith("copr:"):
        body = trimmed[5:]
        if body.startswith("//"):
            raise RepositoryConfigDownloadError(
                "Invalid COPR repository reference",
                "Use 'copr:owner/project' without '//'.",
            )
        # Accept optional host prefix like copr:copr.fedorainfracloud.org/owner/project
        host_prefix = f"{host.casefold()}/"
        if body.casefold().startswith(host_prefix):
            body = body[len(host_prefix) :]
        slug = body
    else:
        slug = trimmed

    is_group, owner, project = _parse_copr_slug(slug)
    canonical_slug = f"@{owner}/{project}" if is_group else f"{owner}/{project}"

    resolved_releasever = (
        str(releasever).strip().casefold() if releasever else detect_fedora_releasever()
    )
    if not resolved_releasever or not _RELEASEVER_SAFE_PATTERN.fullmatch(
        resolved_releasever
    ):
        raise RepositoryConfigDownloadError(
            "Could not determine Fedora release version",
            "Dendro could not detect the Fedora release version from /etc/os-release "
            "to expand this COPR shorthand. Enter the full https://...repo URL instead.",
        )

    chroot = f"fedora-{resolved_releasever}"
    if is_group:
        url = (
            f"https://{host}/coprs/g/{owner}/{project}/repo/"
            f"{chroot}/group_{owner}-{project}-{chroot}.repo"
        )
    else:
        url = (
            f"https://{host}/coprs/{owner}/{project}/repo/"
            f"{chroot}/{owner}-{project}-{chroot}.repo"
        )
    return validate_repository_configuration_url(url), canonical_slug


def resolve_repository_input(
    value: str,
    *,
    releasever: str = "",
    host: str = COPR_HOST,
) -> tuple[str, str | None]:
    """Resolve either a direct HTTPS ``.repo`` URL or a COPR shorthand.

    Returns ``(validated_https_url, copr_slug_or_none)``.
    """
    if not isinstance(value, str) or not value:
        raise RepositoryConfigDownloadError(
            "Invalid repository address",
            "Enter a direct HTTPS .repo URL or a COPR shorthand such as copr:owner/project.",
        )
    if value != value.strip():
        raise RepositoryConfigDownloadError(
            "Invalid repository address",
            "Repository addresses cannot have leading or trailing whitespace.",
        )
    lowered = value.casefold()
    if "://" in value or lowered.startswith(("http:", "https:", "file:", "ftp:")):
        return validate_repository_configuration_url(value), None

    if lowered.startswith("copr:") or (
        "/" in value
        and "\\" not in value
        and "?" not in value
        and "#" not in value
        and ":" not in value
    ):
        resolved_url, slug = resolve_copr_shorthand(
            value, releasever=releasever, host=host
        )
        return resolved_url, slug

    return validate_repository_configuration_url(value), None


def validate_repository_configuration_url(value: str) -> str:
    """Accept one direct HTTPS repository-configuration URL without credentials.

    The URL is downloaded before privilege escalation. Restricting it to HTTPS
    avoids local-file and cleartext schemes, while rejecting embedded
    credentials prevents accidental password disclosure through process logs or
    configuration files.
    """
    if not isinstance(value, str) or not value:
        raise RepositoryConfigDownloadError(
            "Invalid repository address",
            "Enter a non-empty direct HTTPS URL for a .repo configuration file.",
        )
    if value != value.strip():
        raise RepositoryConfigDownloadError(
            "Invalid repository address",
            "Repository addresses cannot have leading or trailing whitespace.",
        )
    if len(value) > MAX_REPOSITORY_URL_LENGTH:
        raise RepositoryConfigDownloadError(
            "Invalid repository address",
            f"Repository addresses cannot exceed {MAX_REPOSITORY_URL_LENGTH} characters.",
        )
    if any(
        character.isspace() or ord(character) < 32 or 0x7F <= ord(character) <= 0x9F
        for character in value
    ):
        raise RepositoryConfigDownloadError(
            "Invalid repository address",
            "Repository addresses cannot contain whitespace or control characters.",
        )
    if any(character in value for character in ("\\", "<", ">", '"', "'", "`", ",")):
        raise RepositoryConfigDownloadError(
            "Invalid repository address",
            "Repository addresses contain unsupported URL characters.",
        )

    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError as exc:
        raise RepositoryConfigDownloadError(
            "Invalid repository address", f"The URL is malformed: {exc}"
        ) from exc

    if parsed.scheme.casefold() != "https" or not parsed.hostname:
        raise RepositoryConfigDownloadError(
            "Invalid repository address",
            "Only direct HTTPS repository-configuration URLs are accepted.",
        )
    if parsed.username is not None or parsed.password is not None:
        raise RepositoryConfigDownloadError(
            "Invalid repository address",
            "Repository addresses must not contain embedded credentials.",
        )
    if parsed.fragment:
        raise RepositoryConfigDownloadError(
            "Invalid repository address",
            "Repository addresses must not contain a fragment.",
        )
    if port is not None and not 1 <= port <= 65535:
        raise RepositoryConfigDownloadError(
            "Invalid repository address", "The URL port is outside the valid range."
        )
    return value


def repository_filename_for_url(url: str) -> str:
    """Derive a stable, helper-validated filename without trusting URL paths."""
    normalized_url = validate_repository_configuration_url(url)
    hostname = urlsplit(normalized_url).hostname or "repository"
    try:
        host_label = hostname.encode("idna").decode("ascii").casefold()
    except UnicodeError as exc:
        raise RepositoryConfigDownloadError(
            "Invalid repository address",
            "The URL hostname cannot be normalized safely.",
        ) from exc
    host_label = _FILENAME_SAFE.sub("-", host_label).strip(".-") or "repository"
    digest = hashlib.sha256(normalized_url.encode("utf-8")).hexdigest()[:16]
    return f"dendro-{host_label[:48]}-{digest}.repo"


def validate_downloaded_repository_configuration(payload: bytes) -> bytes:
    """Validate transport-level invariants before any Polkit request.

    The privileged helper repeats stricter semantic validation. This early
    check prevents non-text, oversized, or malformed data from needlessly
    reaching the authorization boundary.
    """
    if not isinstance(payload, bytes) or not payload:
        raise RepositoryConfigDownloadError(
            "Repository download failed",
            "The server returned an empty repository configuration file.",
        )
    if len(payload) > MAX_REPOSITORY_CONFIGURATION_BYTES:
        raise RepositoryConfigDownloadError(
            "Repository download failed",
            f"Repository configuration files cannot exceed {MAX_REPOSITORY_CONFIGURATION_BYTES // 1024} KiB.",
        )
    try:
        text = payload.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise RepositoryConfigDownloadError(
            "Repository download failed",
            "The repository configuration is not valid UTF-8 text.",
        ) from exc
    if not text.strip():
        raise RepositoryConfigDownloadError(
            "Repository download failed",
            "The server returned an empty repository configuration file.",
        )
    if "\x00" in text or any(
        (ord(character) < 32 and character not in "\t\r\n")
        or 0x7F <= ord(character) <= 0x9F
        for character in text
    ):
        raise RepositoryConfigDownloadError(
            "Repository download failed",
            "The repository configuration contains unsupported control characters.",
        )
    return text.replace("\r\n", "\n").replace("\r", "\n").encode("utf-8")


class _BoundedRedirectBody:
    """Prevent ``HTTPRedirectHandler`` from reading an unbounded 30x body."""

    def __init__(
        self,
        stream,  # type: ignore[no-untyped-def]
        cancellation: threading.Event,
        deadline: float | None,
    ) -> None:
        self._stream = stream
        self._cancellation = cancellation
        self._deadline = deadline

    def read(self, amount: int | None = None) -> bytes:
        if amount is not None:
            return self._stream.read(amount)
        remaining = MAX_REDIRECT_BODY_BYTES + 1
        while remaining > 0:
            if self._cancellation.is_set():
                self.close()
                raise RepositoryConfigDownloadError(
                    "Repository download cancelled",
                    "The repository download was cancelled.",
                )
            if self._deadline is not None and _monotonic() > self._deadline:
                self.close()
                raise RepositoryConfigDownloadError(
                    "Repository download failed",
                    f"The repository server did not finish sending the configuration within {NETWORK_TOTAL_TIMEOUT_SECONDS} seconds.",
                )
            chunk = self._stream.read(min(16 * 1024, remaining))
            if not chunk:
                return b""
            remaining -= len(chunk)
        self.close()
        raise RepositoryConfigDownloadError(
            "Repository download failed",
            f"The repository redirect response exceeded {MAX_REDIRECT_BODY_BYTES // 1024} KiB.",
        )

    def close(self) -> None:
        self._stream.close()

    def __getattr__(self, name: str):  # type: ignore[no-untyped-def]
        return getattr(self._stream, name)


class _HTTPSOnlyRedirectHandler(HTTPRedirectHandler):
    """Bound redirects to validated HTTPS targets without copying credentials."""

    def __init__(
        self,
        cancellation: threading.Event,
        *,
        deadline: float | None = None,
    ) -> None:
        super().__init__()
        self._cancellation = cancellation
        self._deadline = deadline
        self._redirect_count = 0

    def http_error_302(self, request, file_pointer, code, message, headers):  # type: ignore[no-untyped-def]
        bounded: Any = (
            _BoundedRedirectBody(file_pointer, self._cancellation, self._deadline)
            if file_pointer is not None
            else None
        )
        return super().http_error_302(request, bounded, code, message, headers)

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302

    def redirect_request(self, request, file_pointer, code, message, headers, new_url):  # type: ignore[no-untyped-def]
        if self._cancellation.is_set():
            raise RepositoryConfigDownloadError(
                "Repository download cancelled",
                "The repository download was cancelled.",
            )
        if self._deadline is not None and _monotonic() > self._deadline:
            raise RepositoryConfigDownloadError(
                "Repository download failed",
                f"The repository server did not finish sending the configuration within {NETWORK_TOTAL_TIMEOUT_SECONDS} seconds.",
            )
        self._redirect_count += 1
        if self._redirect_count > MAX_REDIRECTS:
            raise RepositoryConfigDownloadError(
                "Repository download failed",
                f"The repository URL redirected more than {MAX_REDIRECTS} times.",
            )
        validated_url = validate_repository_configuration_url(str(new_url))
        return super().redirect_request(
            request, file_pointer, code, message, headers, validated_url
        )


def _download_repository_configuration(
    url: str, cancellation: threading.Event
) -> DownloadedRepositoryConfiguration:
    """Download one bounded configuration on a worker thread as the user."""
    source_url = validate_repository_configuration_url(url)
    if cancellation.is_set():
        raise RepositoryConfigDownloadError(
            "Repository download cancelled", "The repository download was cancelled."
        )

    request = Request(
        source_url,
        headers={
            "Accept": "text/plain, text/*, application/octet-stream;q=0.5",
            "User-Agent": "Dendro repository configuration downloader",
        },
        method="GET",
    )
    deadline = _monotonic() + NETWORK_TOTAL_TIMEOUT_SECONDS
    opener = build_opener(_HTTPSOnlyRedirectHandler(cancellation, deadline=deadline))
    try:
        with opener.open(request, timeout=NETWORK_TIMEOUT_SECONDS) as response:
            status = getattr(response, "status", 200)
            if status != 200:
                raise RepositoryConfigDownloadError(
                    "Repository download failed",
                    f"The repository server returned HTTP status {status}.",
                )
            final_url = validate_repository_configuration_url(str(response.geturl()))
            content_length = response.headers.get("Content-Length")
            if content_length:
                try:
                    advertised_length = int(content_length)
                except ValueError as exc:
                    raise RepositoryConfigDownloadError(
                        "Repository download failed",
                        "The repository server returned an invalid Content-Length header.",
                    ) from exc
                if (
                    advertised_length < 0
                    or advertised_length > MAX_REPOSITORY_CONFIGURATION_BYTES
                ):
                    raise RepositoryConfigDownloadError(
                        "Repository download failed",
                        f"The repository configuration exceeds {MAX_REPOSITORY_CONFIGURATION_BYTES // 1024} KiB.",
                    )

            chunks: list[bytes] = []
            total = 0
            while True:
                if cancellation.is_set():
                    raise RepositoryConfigDownloadError(
                        "Repository download cancelled",
                        "The repository download was cancelled.",
                    )
                if _monotonic() > deadline:
                    raise RepositoryConfigDownloadError(
                        "Repository download failed",
                        f"The repository server did not finish sending the configuration within {NETWORK_TOTAL_TIMEOUT_SECONDS} seconds.",
                    )
                chunk = response.read(
                    min(64 * 1024, MAX_REPOSITORY_CONFIGURATION_BYTES + 1 - total)
                )
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_REPOSITORY_CONFIGURATION_BYTES:
                    raise RepositoryConfigDownloadError(
                        "Repository download failed",
                        f"The repository configuration exceeds {MAX_REPOSITORY_CONFIGURATION_BYTES // 1024} KiB.",
                    )
                chunks.append(chunk)
    except RepositoryConfigDownloadError:
        raise
    except HTTPError as exc:
        raise RepositoryConfigDownloadError(
            "Repository download failed",
            f"The repository server returned HTTP status {exc.code}.",
        ) from exc
    except (URLError, ssl.SSLError, TimeoutError, OSError, ValueError) as exc:
        if cancellation.is_set():
            raise RepositoryConfigDownloadError(
                "Repository download cancelled",
                "The repository download was cancelled.",
            ) from exc
        raise RepositoryConfigDownloadError(
            "Repository download failed",
            f"Could not download the repository configuration over HTTPS: {exc}",
        ) from exc

    payload = validate_downloaded_repository_configuration(b"".join(chunks))
    return DownloadedRepositoryConfiguration(
        source_url=final_url,
        destination_filename=repository_filename_for_url(final_url),
        payload=payload,
    )


class RepositoryConfigFetchSignals(QObject):
    """One terminal result for an unprivileged repository-config download."""

    downloaded = pyqtSignal(object)
    failed = pyqtSignal(str, str)


class RepositoryConfigFetchWorker(ShutdownSafeRunnable):
    """Fetch untrusted repository bytes without blocking the GUI event loop."""

    def __init__(self, url: str, cancellation: threading.Event) -> None:
        super().__init__()
        self._url = url
        self._cancellation = cancellation
        self.signals = RepositoryConfigFetchSignals()
        self.setAutoDelete(True)

    def cancel(self) -> None:
        self._cancellation.set()

    @pyqtSlot()
    def run(self) -> None:
        if self._cancellation.is_set():
            return
        try:
            configuration = _download_repository_configuration(
                self._url, self._cancellation
            )
        except RepositoryConfigDownloadError as exc:
            if not self._cancellation.is_set():
                self.signals.failed.emit(exc.title, exc.detail)
        except (
            Exception
        ) as exc:  # Every QRunnable path must report one terminal result.
            if not self._cancellation.is_set():
                self.signals.failed.emit(
                    "Repository download failed", f"{type(exc).__name__}: {exc}"
                )
        else:
            if not self._cancellation.is_set():
                self.signals.downloaded.emit(configuration)


class RepositoryAdditionRunner(QObject):
    """Own the download-to-helper lifecycle for one new repository file.

    The runner holds the shared host-operation gate only after the unprivileged
    download has completed. A slow remote server must not unnecessarily block a
    pending DNF transaction, while the privileged file mutation itself remains
    serialized with package and repository-delete operations.
    """

    log_received = pyqtSignal(str)
    finished = pyqtSignal(bool, str)

    def __init__(
        self,
        *,
        helper_path: str = DEFAULT_HELPER_PATH,
        flatpak_detector: Callable[[], bool] | None = None,
        environment_detector: Callable[[], HostEnvironment] | None = None,
        host_operation_gate: HostOperationGate | None = None,
        thread_pool: QThreadPool | None = None,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(cast(Any, parent))
        self._helper_path = helper_path
        self._explicit_flatpak_detector = flatpak_detector
        self._flatpak_detector = flatpak_detector or (
            lambda: os.path.exists("/.flatpak-info")
        )
        self._environment_detector = environment_detector
        self._host_operation_gate = host_operation_gate
        self._thread_pool = thread_pool or QThreadPool()
        self._owns_thread_pool = thread_pool is None
        self._worker_scope = WorkerScope(
            self,
            thread_pool=self._thread_pool if self._owns_thread_pool else None,
        )
        self._host_operation_owner = "repository-file-addition"
        self._process: QProcess | None = None
        self._configuration: DownloadedRepositoryConfiguration | None = None
        self._payload_offset = 0
        self._cancellation: threading.Event | None = None
        self._process_failure_detail: str | None = None
        self._cancel_requested = False
        self._phase = "idle"
        self._finished = True
        self._gate_claimed = False

    def _current_environment(self) -> HostEnvironment:
        if self._environment_detector is not None:
            environment = self._environment_detector()
            if (
                self._explicit_flatpak_detector is not None
                and self._explicit_flatpak_detector()
                and not environment.is_flatpak
            ):
                return HostEnvironment.flatpak()
            return environment
        if self._explicit_flatpak_detector is not None:
            return (
                HostEnvironment.flatpak()
                if self._explicit_flatpak_detector()
                else HostEnvironment.traditional()
            )
        return detect_host_environment()

    def _require_helper_supported(self) -> None:
        environment = self._current_environment()
        if not environment.supports_repository_helper:
            title, detail = environment.repository_helper_unavailable("addition")
            raise Dnf5DaemonValidationError(title, detail)

    @property
    def is_running(self) -> bool:
        return not self._finished

    def add_from_url(self, url: str) -> None:
        source_url = validate_repository_configuration_url(url)
        if self.is_running:
            raise Dnf5DaemonValidationError(
                "Repository addition already active",
                "Wait for the active repository addition to finish before starting another one.",
            )
        self._require_helper_supported()
        if not os.path.isfile(self._helper_path) or not os.access(
            self._helper_path, os.X_OK
        ):
            raise Dnf5DaemonValidationError(
                "Repository addition helper is unavailable",
                f"The RPM-host helper is not installed or executable: {self._helper_path}",
            )

        self._finished = False
        self._phase = "downloading"
        self._configuration = None
        self._payload_offset = 0
        self._process_failure_detail = None
        self._cancel_requested = False
        self._cancellation = threading.Event()
        self.log_received.emit(
            "Downloading repository configuration as the current user…\n"
        )
        try:
            worker = RepositoryConfigFetchWorker(source_url, self._cancellation)
            connect_scoped_signal(
                self._worker_scope,
                worker.signals.downloaded,
                self._on_configuration_downloaded,
                worker=worker,
            )
            connect_scoped_signal(
                self._worker_scope,
                worker.signals.failed,
                self._on_configuration_download_failed,
                worker=worker,
            )
            start_scoped_worker(
                self._worker_scope,
                self._thread_pool,
                worker,
                raise_on_error=True,
            )
        except Exception as exc:
            self._finish(
                False,
                f"Could not start repository download worker: {type(exc).__name__}: {exc}",
            )

    def shutdown(self, *, timeout_ms: int = 2000) -> bool:
        """Cancel any active download/helper and drain an owned thread pool."""
        self.cancel()
        scope = getattr(self, "_worker_scope", None)
        if isinstance(scope, WorkerScope):
            return scope.shutdown(
                wait=bool(getattr(self, "_owns_thread_pool", False)),
                timeout_ms=timeout_ms,
            )
        if not getattr(self, "_owns_thread_pool", False):
            return True
        clear_fn = getattr(self._thread_pool, "clear", None)
        if callable(clear_fn):
            clear_fn()
        wait_fn = getattr(self._thread_pool, "waitForDone", None)
        if callable(wait_fn):
            return bool(wait_fn(timeout_ms))
        return True

    def cancel(self) -> None:
        """Cancel downloading or request graceful termination of the fixed helper."""
        if not self.is_running:
            return
        if self._phase == "downloading":
            if self._cancellation is not None and not self._cancellation.is_set():
                self.log_received.emit(
                    "Requesting cancellation of repository configuration download…\n"
                )
                self._cancellation.set()
            # The worker owns the response and reports the terminal result
            # after closing it. Do not release the runner lifecycle early.
            return
        if self._process is not None:
            self._cancel_requested = True
            self.log_received.emit(
                "Requesting cancellation of repository configuration installation…\n"
            )
            self._process.terminate()

    def _on_configuration_downloaded(self, configuration: object) -> None:
        if not self.is_running or self._phase != "downloading":
            return
        if self._cancellation is not None and self._cancellation.is_set():
            self._finish(False, "Repository configuration download cancelled.")
            return
        if not isinstance(configuration, DownloadedRepositoryConfiguration):
            self._finish(
                False, "Repository downloader returned an invalid configuration result."
            )
            return
        try:
            self._require_helper_supported()
            self._claim_host_operation()
            self._configuration = configuration
            self._phase = "authorizing"
            self._start_helper()
        except Dnf5DaemonValidationError as exc:
            self._finish(False, exc.detail)
        except Exception as exc:
            self._finish(
                False, f"Could not start repository helper: {type(exc).__name__}: {exc}"
            )

    def _on_configuration_download_failed(self, title: str, detail: str) -> None:
        if not self.is_running or self._phase != "downloading":
            return
        if self._cancellation is not None and self._cancellation.is_set():
            self._finish(False, "Repository configuration download cancelled.")
            return
        self._finish(False, f"{title}: {detail}")

    def _start_helper(self) -> None:
        configuration = self._configuration
        if configuration is None:
            raise Dnf5DaemonValidationError(
                "Repository addition failed",
                "No validated repository configuration is available.",
            )

        process = QProcess(self)
        process.setProcessChannelMode(QProcess.ProcessChannelMode.MergedChannels)
        environment: QProcessEnvironment = QProcessEnvironment.systemEnvironment()
        for variable in (
            "LD_AUDIT",
            "LD_LIBRARY_PATH",
            "LD_PRELOAD",
            "PYTHONPATH",
            "PYTHONHOME",
            "QT_PLUGIN_PATH",
            "QT_QPA_PLATFORM_PLUGIN_PATH",
        ):
            environment.remove(variable)
        process.setProcessEnvironment(environment)
        process.started.connect(self._write_configuration)
        process.bytesWritten.connect(self._write_configuration)
        process.readyReadStandardOutput.connect(self._read_output)
        process.errorOccurred.connect(self._on_process_error)
        process.finished.connect(self._on_process_finished)
        self._process = process

        if os.geteuid() == 0:
            self.log_received.emit(
                "Installing validated repository configuration with the fixed Dendro helper…\n"
            )
            process.start(
                self._helper_path, ["add", configuration.destination_filename]
            )
        else:
            self.log_received.emit(
                "Requesting authorization for the fixed Dendro repository helper…\n"
            )
            process.start(
                DEFAULT_PKEXEC_PATH,
                [self._helper_path, "add", configuration.destination_filename],
            )

    def _write_configuration(self, _written: int = 0) -> None:
        process = self._process
        configuration = self._configuration
        if process is not None and self._cancel_requested:
            process.terminate()
            return
        if (
            process is None
            or configuration is None
            or self._finished
            or self._process_failure_detail is not None
        ):
            return
        if self._payload_offset >= len(configuration.payload):
            process.closeWriteChannel()
            return

        accepted = process.write(configuration.payload[self._payload_offset :])
        if accepted <= 0:
            # Do not release the host-operation gate until QProcess reports a
            # terminal child state. Closing stdin lets the fixed helper reject
            # a truncated payload and exit without force-killing it.
            self._process_failure_detail = (
                "Could not send the repository configuration to the privileged helper."
            )
            process.closeWriteChannel()
            return
        self._payload_offset += accepted
        if self._payload_offset >= len(configuration.payload):
            process.closeWriteChannel()

    def _claim_host_operation(self) -> None:
        if self._host_operation_gate is None:
            return
        conflict = self._host_operation_gate.claim(
            self._host_operation_owner,
            "repository-file addition",
        )
        if conflict is not None:
            raise Dnf5DaemonValidationError(
                "Another host package operation is active",
                f"Cannot add a repository file while {conflict.label} is active.",
            )
        self._gate_claimed = True

    def _release_host_operation(self) -> None:
        if self._host_operation_gate is None or not self._gate_claimed:
            return
        self._host_operation_gate.release(self._host_operation_owner)
        self._gate_claimed = False

    def _read_output(self) -> None:
        process = self._process
        if process is None:
            return
        data = bytes(process.readAllStandardOutput()).decode("utf-8", errors="replace")
        if data:
            self.log_received.emit(data)

    def _on_process_error(self, error: QProcess.ProcessError) -> None:
        process = self._process
        detail = process.errorString() if process is not None else str(error)
        message = f"Repository helper process error: {detail}"
        if error == QProcess.ProcessError.FailedToStart:
            # Qt does not guarantee a finished signal when exec never starts.
            self._finish(False, message)
            return
        # Crashes and stream errors can be delivered before finished. Preserve
        # the failure but retain the shared gate until QProcess confirms that
        # the privileged child is terminal.
        self._process_failure_detail = message

    def _on_process_finished(
        self, exit_code: int, exit_status: QProcess.ExitStatus
    ) -> None:
        if self._process is not None:
            self._read_output()
        if self._process_failure_detail:
            self._finish(False, self._process_failure_detail)
            return
        if exit_status != QProcess.ExitStatus.NormalExit:
            self._finish(False, "Repository helper terminated unexpectedly.")
            return
        if exit_code != 0:
            self._finish(False, describe_helper_exit(exit_code))
            return
        self._finish(True, "")

    def _finish(self, success: bool, detail: str) -> None:
        if self._finished:
            return
        self._finished = True
        self._phase = "idle"
        self._cancellation = None
        self._configuration = None
        self._payload_offset = 0
        self._process_failure_detail = None
        self._cancel_requested = False
        process = self._process
        self._process = None
        if process is not None:
            process.deleteLater()
        self._release_host_operation()
        self.finished.emit(success, detail)
