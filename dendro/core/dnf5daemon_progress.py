"""Progress tracking and repository OpenPGP key-prompt helpers for DNF5 daemon."""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable, Sequence
from contextlib import suppress
from dataclasses import replace
from typing import Any, Protocol

from dendro.core.dnf5daemon_parsers import (
    _key_import_arguments,
    _key_import_prompt,
)
from dendro.core.dnf5daemon_transport import DbusTransport
from dendro.core.dnf5daemon_types import (
    BASE_INTERFACE,
    GOAL_INTERFACE,
    KEY_IMPORT_REQUEST_SIGNAL,
    KEY_IMPORTED_SIGNAL,
    REPOSITORY_INTERFACE,
    RPM_INTERFACE,
    Dnf5DaemonCallError,
    RepositoryKeyPrompt,
    TransactionPlan,
    _as_text,
    _single_line,
)

LOGGER = logging.getLogger(__name__)


class _Dnf5ClientProtocol(Protocol):
    _lock: threading.RLock
    _plans: dict[str, TransactionPlan]
    _subscriptions: dict[str, list[object]]
    _progress: dict[str, _PlanProgress]
    _key_responders: dict[str, _RepositoryKeyResponder]
    _declined_keys: list[str]
    _key_import_policy: Callable[[], bool] | None
    _key_import_prompt: Callable[[RepositoryKeyPrompt], bool | None] | None

    def _get_transport(self) -> DbusTransport: ...

    def _call(
        self,
        path: str,
        interface: str,
        method: str,
        signatures: Sequence[str],
        arguments: Sequence[Any],
    ) -> tuple[Any, ...]: ...

    def _call_with_fallback(
        self,
        path: str,
        interface: str,
        *,
        modern_method: str,
        modern_signatures: tuple[str, ...],
        modern_arguments: tuple[Any, ...],
        legacy_method: str | None = None,
        legacy_signatures: tuple[str, ...] = (),
        legacy_arguments: tuple[Any, ...] = (),
        fallback_on_invalid_args: bool = False,
    ) -> tuple[Any, ...]: ...

    def _open_session(
        self,
        *,
        load_system_repo: bool,
        load_available_repos: bool,
        optional_metadata_types: Sequence[str] = (),
        releasever: str = "",
    ) -> str: ...

    def _close_session_path(self, session_path: str) -> None: ...

    def _assert_active_plan(self, plan: TransactionPlan) -> None: ...

    def _close_plan(self, plan: TransactionPlan) -> None: ...

    def detach_progress(self, plan: TransactionPlan) -> None: ...

    def _confirm_repository_key(
        self, session_path: str, key_id: str, confirmed: bool
    ) -> None: ...

    def _report_declined_key(self, prompt: RepositoryKeyPrompt) -> None: ...

    def _key_import_is_automatic(self) -> bool: ...

    def _ask_about_repository_key(self, prompt: RepositoryKeyPrompt) -> bool: ...

    def _report_imported_key(self, arguments: tuple[Any, ...]) -> None: ...


class _RepositoryKeyResponder:
    """Answer repository key-import prompts the daemon is blocking on."""

    def __init__(
        self,
        *,
        confirm: Callable[[str, str, bool], None],
        automatic: Callable[[], bool],
        ask: Callable[[RepositoryKeyPrompt], bool | None] | None = None,
        imported: Callable[[tuple[Any, ...]], None] | None = None,
        declined: Callable[[RepositoryKeyPrompt], None] | None = None,
    ) -> None:
        self._confirm = confirm
        self._automatic = automatic
        self._ask = ask
        self._imported_callback = imported
        self._declined_callback = declined
        self._lock = threading.RLock()
        self._tokens: list[tuple[DbusTransport, object]] = []

    def watch(self, transport: DbusTransport, session_path: str) -> None:
        """Subscribe to this session's key prompts, best effort."""
        wanted = [(KEY_IMPORT_REQUEST_SIGNAL, self._requested)]
        if self._imported_callback is not None:
            wanted.append((KEY_IMPORTED_SIGNAL, self._reported_imported))
        for signal, callback in wanted:
            try:
                token = transport.subscribe(
                    session_path, BASE_INTERFACE, signal, callback
                )
            except Exception:
                LOGGER.debug(
                    "Could not watch %s on %s.", signal, session_path, exc_info=True
                )
                continue
            with self._lock:
                self._tokens.append((transport, token))

    def stop(self) -> None:
        """Drop every subscription installed by :meth:`watch`."""
        with self._lock:
            tokens = tuple(self._tokens)
            self._tokens.clear()
        for transport, token in tokens:
            try:
                transport.unsubscribe(token)
            except Exception:
                LOGGER.debug(
                    "Could not stop watching repository key prompts.", exc_info=True
                )

    def _reported_imported(self, arguments: tuple[Any, ...]) -> None:
        callback = self._imported_callback
        if callback is None:
            return
        try:
            callback(arguments)
        except Exception:
            LOGGER.debug("Imported-key callback failed.", exc_info=True)

    def _report_declined(self, prompt: RepositoryKeyPrompt) -> None:
        callback = self._declined_callback
        if callback is None:
            return
        try:
            callback(prompt)
        except Exception:
            LOGGER.debug("Declined-key callback failed.", exc_info=True)

    def _decide(self, prompt: RepositoryKeyPrompt) -> bool:
        try:
            if self._automatic():
                return True
        except Exception:
            LOGGER.exception("Could not read the repository key import preference.")
        ask = self._ask
        if ask is None:
            return False
        try:
            answer = ask(prompt)
        except Exception:
            LOGGER.exception(
                "Could not ask about the repository key %s.", prompt.key_id
            )
            return False
        return bool(answer)

    def _requested(self, arguments: tuple[Any, ...]) -> None:
        try:
            prompt = _key_import_prompt(arguments)
        except Exception:
            LOGGER.exception("Could not interpret a repository key import request.")
            return
        decided = self._decide(prompt)
        try:
            self._confirm(prompt.session_path, prompt.key_id, decided)
        except Exception as exc:
            LOGGER.exception(
                "Could not answer the key import prompt for %s.", prompt.key_id
            )
            prompt = replace(
                prompt, key_url=f"{prompt.key_url} ({type(exc).__name__}: {exc})"
            )
            self._report_declined(prompt)
            return
        if not decided:
            self._report_declined(prompt)


class _PlanProgress:
    """Converts daemon callback signals into monotonic presentation progress."""

    def __init__(
        self,
        session_path: str,
        emit_log: Callable[[str], None],
        emit_progress: Callable[[int], None],
    ) -> None:
        self.session_path = session_path
        self.emit_log = emit_log
        self.emit_progress = emit_progress
        self.downloads: dict[str, tuple[int, int]] = {}
        self.action_total = 0
        self.completed_actions: set[str] = set()
        self.last_percent = 0
        self.completed_signal_received = False
        self.completed_successfully = True
        self._lock = threading.RLock()

    def completion_status(self) -> tuple[bool, bool]:
        """Return a coherent completion-signal snapshot to the worker."""
        with self._lock:
            return self.completed_signal_received, self.completed_successfully

    def _belongs_to_session(self, values: tuple[Any, ...]) -> bool:
        return bool(values) and str(values[0]) == self.session_path

    @staticmethod
    def _non_negative_integer(value: Any, field: str) -> int | None:
        if isinstance(value, bool):
            LOGGER.warning(
                "Ignoring malformed DNF5 progress signal: %s is boolean, not an integer.",
                field,
            )
            return None
        try:
            number = int(value)
        except (TypeError, ValueError, OverflowError):
            LOGGER.warning(
                "Ignoring malformed DNF5 progress signal: %s is not an integer.", field
            )
            return None
        if number < 0:
            LOGGER.warning(
                "Ignoring malformed DNF5 progress signal: %s is negative.", field
            )
            return None
        return number

    def _set_progress(self, value: int) -> None:
        with self._lock:
            bounded = max(self.last_percent, min(100, value))
            if bounded == self.last_percent:
                return
            self.last_percent = bounded
        self.emit_progress(bounded)

    def download_add_new(self, values: tuple[Any, ...]) -> None:
        if not self._belongs_to_session(values) or len(values) < 4:
            return
        total = self._non_negative_integer(values[3], "download total")
        if total is None:
            return
        download_id, description = str(values[1]), _single_line(values[2])
        with self._lock:
            self.downloads[download_id] = (total, 0)
        self.emit_log(f"Downloading: {description}\n")

    def download_progress(self, values: tuple[Any, ...]) -> None:
        if not self._belongs_to_session(values) or len(values) < 4:
            return
        total = self._non_negative_integer(values[2], "download total")
        downloaded = self._non_negative_integer(values[3], "downloaded bytes")
        if total is None or downloaded is None:
            return
        download_id = str(values[1])
        with self._lock:
            self.downloads[download_id] = (
                total,
                min(downloaded, total) if total else downloaded,
            )
            known_total = sum(
                item_total for item_total, _item_done in self.downloads.values()
            )
            known_done = sum(
                item_done for _item_total, item_done in self.downloads.values()
            )
        if known_total:
            self._set_progress(int((known_done / known_total) * 30))

    def download_end(self, values: tuple[Any, ...]) -> None:
        if not self._belongs_to_session(values) or len(values) < 4:
            return
        status = self._non_negative_integer(values[2], "download transfer status")
        if status is None:
            return
        if status != 0:
            self.emit_log(f"Download failed: {values[3]}\n")

    def transaction_before_begin(self, values: tuple[Any, ...]) -> None:
        if not self._belongs_to_session(values) or len(values) < 2:
            return
        action_total = self._non_negative_integer(values[1], "transaction action total")
        if action_total is None:
            return
        with self._lock:
            self.action_total = action_total
        self._set_progress(30)
        self.emit_log("Applying RPM transaction…\n")

    def transaction_action_start(self, values: tuple[Any, ...]) -> None:
        if not self._belongs_to_session(values) or len(values) < 4:
            return
        self.emit_log(f"Processing: {_single_line(values[1])}\n")

    def transaction_action_stop(self, values: tuple[Any, ...]) -> None:
        if not self._belongs_to_session(values) or len(values) < 3:
            return
        action = str(values[1])
        with self._lock:
            self.completed_actions.add(action)
            action_total = self.action_total
            completed_actions = len(self.completed_actions)
        if action_total:
            self._set_progress(30 + int((completed_actions / action_total) * 60))

    def transaction_verify_progress(self, values: tuple[Any, ...]) -> None:
        if not self._belongs_to_session(values) or len(values) < 3:
            return
        processed = self._non_negative_integer(values[1], "verification processed")
        total = self._non_negative_integer(values[2], "verification total")
        if processed is None or total is None:
            return
        if total:
            self._set_progress(90 + int((min(processed, total) / total) * 10))

    def transaction_script_error(self, values: tuple[Any, ...]) -> None:
        if self._belongs_to_session(values) and len(values) >= 4:
            package = _single_line(values[1])
            code = _single_line(values[3], max_length=32)
            self.emit_log(f"Scriptlet error for {package} (exit {code}).\n")

    def transaction_unpack_error(self, values: tuple[Any, ...]) -> None:
        if self._belongs_to_session(values) and len(values) >= 2:
            self.emit_log(f"Package unpack error: {_single_line(values[1])}\n")

    def transaction_after_complete(self, values: tuple[Any, ...]) -> None:
        if not self._belongs_to_session(values) or len(values) < 2:
            return
        if not isinstance(values[1], bool):
            LOGGER.warning(
                "Ignoring malformed DNF5 completion signal: success is not boolean."
            )
            return
        with self._lock:
            self.completed_signal_received = True
            self.completed_successfully = values[1]
        if values[1]:
            self._set_progress(100)
            self.emit_log("RPM transaction completed.\n")
        else:
            self.emit_log("RPM transaction reported a failure.\n")


class _Dnf5DaemonProgressMixin:
    """Transaction progress subscription, cancellation, and key-prompt mixins."""

    def _default_automatic_key_policy(self) -> bool:
        from dendro.core.dnf5daemon import repository_key_import_is_automatic

        return repository_key_import_is_automatic()

    def request_cancellation(
        self: _Dnf5ClientProtocol, plan: TransactionPlan
    ) -> tuple[bool, str]:
        """Request cancellation only through the daemon-supported download phase."""
        self._assert_active_plan(plan)
        response = self._call(plan.session_path, GOAL_INTERFACE, "cancel", (), ())
        if len(response) != 2:
            raise Dnf5DaemonCallError(
                "DNF5 daemon returned an invalid cancellation result",
                "Goal.cancel did not return a success flag and diagnostic message.",
            )
        if not isinstance(response[0], bool):
            raise Dnf5DaemonCallError(
                "DNF5 daemon returned an invalid cancellation result",
                "Goal.cancel returned a success flag that is not boolean.",
            )
        return response[0], _as_text(response[1])

    def attach_progress(
        self: _Dnf5ClientProtocol,
        plan: TransactionPlan,
        emit_log: Callable[[str], None],
        emit_progress: Callable[[int], None],
    ) -> None:
        """Subscribe before execution so no daemon progress event is lost."""
        self._assert_active_plan(plan)
        self.detach_progress(plan)
        tracker = _PlanProgress(plan.session_path, emit_log, emit_progress)
        handlers: tuple[tuple[str, Callable[[tuple[Any, ...]], None]], ...] = (
            ("download_add_new", tracker.download_add_new),
            ("download_progress", tracker.download_progress),
            ("download_end", tracker.download_end),
            ("transaction_before_begin", tracker.transaction_before_begin),
            ("transaction_action_start", tracker.transaction_action_start),
            ("transaction_action_stop", tracker.transaction_action_stop),
            ("transaction_verify_progress", tracker.transaction_verify_progress),
            ("transaction_script_error", tracker.transaction_script_error),
            ("transaction_unpack_error", tracker.transaction_unpack_error),
            ("transaction_after_complete", tracker.transaction_after_complete),
        )
        subscriptions: list[object] = []
        transport = self._get_transport()
        subscribe_fn = getattr(transport, "subscribe_background", transport.subscribe)
        try:
            for signal, callback in handlers:
                interface = (
                    BASE_INTERFACE if signal.startswith("download_") else RPM_INTERFACE
                )
                subscriptions.append(
                    subscribe_fn(plan.session_path, interface, signal, callback)
                )
        except Exception as subscribe_error:
            with self._lock:
                self._subscriptions[plan.token] = subscriptions
                self._progress[plan.token] = tracker
            try:
                self.detach_progress(plan)
            except Exception as cleanup_error:
                raise Dnf5DaemonCallError(
                    "Could not subscribe to DNF5 progress",
                    f"{type(subscribe_error).__name__}: {subscribe_error}\n"
                    "Cleanup of partially registered subscriptions also failed: "
                    f"{type(cleanup_error).__name__}: {cleanup_error}",
                ) from subscribe_error
            raise Dnf5DaemonCallError(
                "Could not subscribe to DNF5 progress",
                f"{type(subscribe_error).__name__}: {subscribe_error}",
            ) from subscribe_error
        with self._lock:
            self._subscriptions[plan.token] = subscriptions
            self._progress[plan.token] = tracker

    def detach_progress(self: _Dnf5ClientProtocol, plan: TransactionPlan) -> None:
        """Unsubscribe every tracker callback, retaining tokens that need retry."""
        with self._lock:
            subscriptions = tuple(self._subscriptions.get(plan.token, ()))
        if not subscriptions:
            with self._lock:
                self._subscriptions.pop(plan.token, None)
                self._progress.pop(plan.token, None)
            return

        failures: list[str] = []
        remaining: list[object] = []
        for subscription in subscriptions:
            try:
                self._get_transport().unsubscribe(subscription)
            except Exception as exc:
                remaining.append(subscription)
                failures.append(f"{type(exc).__name__}: {exc}")

        with self._lock:
            if remaining:
                self._subscriptions[plan.token] = remaining
            else:
                self._subscriptions.pop(plan.token, None)
                self._progress.pop(plan.token, None)
        if failures:
            raise Dnf5DaemonCallError(
                "Could not unsubscribe from DNF5 progress",
                "\n".join(failures),
            )

    def discard(self: _Dnf5ClientProtocol, plan: TransactionPlan) -> None:
        """Close the daemon session so a preview can never execute later."""
        self._assert_active_plan(plan)
        _finalize_plan(self, plan)

    def close_after_execution(self: _Dnf5ClientProtocol, plan: TransactionPlan) -> None:
        """Release subscriptions and the daemon session after a terminal result."""
        _finalize_plan(self, plan)

    def _finalize_plan(self: _Dnf5ClientProtocol, plan: TransactionPlan) -> None:
        _finalize_plan(self, plan)

    def _open_session_answering_key_prompts(
        self: _Dnf5ClientProtocol,
        *,
        load_system_repo: bool,
        load_available_repos: bool,
        optional_metadata_types: Sequence[str] = (),
        releasever: str = "",
    ) -> tuple[str, _RepositoryKeyResponder | None]:
        session_path = self._open_session(
            load_system_repo=load_system_repo,
            load_available_repos=load_available_repos,
            optional_metadata_types=optional_metadata_types,
            releasever=releasever,
        )
        if not load_available_repos:
            return session_path, None
        responder = _RepositoryKeyResponder(
            confirm=self._confirm_repository_key,
            automatic=self._key_import_is_automatic,
            ask=self._ask_about_repository_key,
            imported=self._report_imported_key,
            declined=self._report_declined_key,
        )
        try:
            responder.watch(self._get_transport(), session_path)
        except Exception as watch_error:
            with suppress(Exception):
                responder.stop()
            try:
                self._close_session_path(session_path)
            except Exception as cleanup_error:
                raise Dnf5DaemonCallError(
                    "DNF5 daemon cleanup failed",
                    f"{watch_error}; additionally, closing the daemon session failed: {cleanup_error}",
                ) from cleanup_error
            raise
        return session_path, responder

    def _key_import_is_automatic(self: _Dnf5ClientProtocol) -> bool:
        provider = self._key_import_policy
        if provider is not None:
            return bool(provider())
        from dendro.core.dnf5daemon import repository_key_import_is_automatic

        return repository_key_import_is_automatic()

    def _ask_about_repository_key(
        self: _Dnf5ClientProtocol, prompt: RepositoryKeyPrompt
    ) -> bool:
        provider = self._key_import_prompt
        if provider is None:
            return False
        return bool(provider(prompt))

    def _confirm_repository_key(
        self: _Dnf5ClientProtocol, session_path: str, key_id: str, confirmed: bool
    ) -> None:
        self._call_with_fallback(
            session_path,
            REPOSITORY_INTERFACE,
            modern_method="confirm_key_with_options",
            modern_signatures=("s", "b", "a{sv}"),
            modern_arguments=(key_id, confirmed, {"interactive": True}),
            legacy_method="confirm_key",
            legacy_signatures=("s", "b"),
            legacy_arguments=(key_id, confirmed),
            fallback_on_invalid_args=True,
        )

    def _report_imported_key(self, arguments: tuple[Any, ...]) -> None:
        try:
            _session_path, key_id, fingerprint = _key_import_arguments(arguments)
        except ValueError:
            LOGGER.debug("Ignoring an unreadable key-imported signal.", exc_info=True)
            return
        LOGGER.info(
            "The DNF5 daemon imported a repository OpenPGP key (%s, %s).",
            key_id,
            fingerprint or "unknown fingerprint",
        )

    def _report_declined_key(
        self: _Dnf5ClientProtocol, prompt: RepositoryKeyPrompt
    ) -> None:
        key = prompt.key_id or "unknown key"
        fingerprint = prompt.fingerprint or "unknown fingerprint"
        message = (
            f"Repository signing key {key} ({fingerprint}) was not trusted, so the "
            "repository that needs it was left out of this transaction. Import the "
            "key with 'sudo dnf' or enable automatic repository key import in "
            "Settings if you trust this repository."
        )
        LOGGER.warning(
            "Declined to import a repository signing key in session %s: %s",
            prompt.session_path,
            message,
        )
        with self._lock:
            if message not in self._declined_keys:
                self._declined_keys.append(message)

    def take_declined_key_notices(self: _Dnf5ClientProtocol) -> tuple[str, ...]:
        """Return and clear notices about repositories skipped for a missing key."""
        with self._lock:
            notices = tuple(self._declined_keys)
            self._declined_keys.clear()
        return notices


def _finalize_plan(client: _Dnf5ClientProtocol, plan: TransactionPlan) -> None:
    """Attempt every cleanup step while irrevocably invalidating the plan."""
    failures: list[str] = []
    try:
        client.detach_progress(plan)
    except Exception as exc:
        failures.append(f"progress subscriptions: {type(exc).__name__}: {exc}")
    try:
        client._close_plan(plan)
    except Exception as exc:
        failures.append(f"session: {type(exc).__name__}: {exc}")
    if failures:
        raise Dnf5DaemonCallError(
            "DNF5 daemon cleanup failed",
            "\n".join(failures),
        )
