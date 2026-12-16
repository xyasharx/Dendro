# dendro/core/network_updates.py
"""Scheduled background update-check cadence and metered-network policy.

Uses Qt 6's ``QNetworkInformation`` API (``PyQt6>=6.6.0``, loaded via
``loadBackendByFeatures(QNetworkInformation.Feature.Metered)`` with fallback to
``loadDefaultBackend()``) to inspect metered and reachability state without
blocking, polling, or triggering privilege prompts.
"""

from __future__ import annotations

import contextlib
from dataclasses import dataclass
from typing import Any, Final, cast

from PyQt6.QtCore import QCoreApplication, QObject, pyqtSignal
from PyQt6.QtNetwork import QNetworkInformation

from dendro.core.i18n import tr

UPDATE_CHECK_INTERVAL_PREFERENCE: Final[str] = "updates/background_check_interval_hours"
SKIP_METERED_UPDATES_PREFERENCE: Final[str] = "updates/skip_on_metered_connection"
BACKGROUND_TRAY_NOTIFICATIONS_PREFERENCE: Final[str] = (
    "updates/tray_notifications_enabled"
)
DEFAULT_UPDATE_CHECK_INTERVAL_HOURS: Final[int] = 6

BACKGROUND_CHECK_INTERVAL_OPTIONS: Final[tuple[tuple[int, str], ...]] = (
    (0, "Off (startup and manual only)"),
    (1, "Every hour"),
    (6, "Every 6 hours"),
    (12, "Every 12 hours"),
    (24, "Every 24 hours"),
)
_VALID_INTERVAL_HOURS: Final[frozenset[int]] = frozenset(
    hours for hours, _label in BACKGROUND_CHECK_INTERVAL_OPTIONS
)
_MILLISECONDS_PER_HOUR: Final[int] = 3_600_000


def normalize_check_interval_hours(raw_value: Any) -> int:
    """Clamp or normalize persisted interval preferences into a valid option."""
    if isinstance(raw_value, (bool, float)) or raw_value is None:
        return DEFAULT_UPDATE_CHECK_INTERVAL_HOURS
    try:
        hours = int(raw_value)
    except (TypeError, ValueError):
        return DEFAULT_UPDATE_CHECK_INTERVAL_HOURS
    if hours in _VALID_INTERVAL_HOURS:
        return hours
    return DEFAULT_UPDATE_CHECK_INTERVAL_HOURS


def interval_milliseconds(hours: int) -> int:
    """Convert a normalized hour cadence into milliseconds for ``QTimer``."""
    normalized = normalize_check_interval_hours(hours)
    return normalized * _MILLISECONDS_PER_HOUR


@dataclass(frozen=True, slots=True)
class NetworkCheckState:
    """Snapshot of Qt network metered and reachability capability."""

    backend_available: bool = False
    supports_metered: bool = False
    is_metered: bool = False
    supports_reachability: bool = False
    reachability: str = "Unknown"
    is_offline: bool = False


@dataclass(frozen=True, slots=True)
class ScheduledCheckDecision:
    """Result of gating an automatic background update check."""

    allowed: bool
    reason: str
    summary: str = ""


def ensure_network_information_backend() -> QNetworkInformation | None:
    """Load and return Qt 6's ``QNetworkInformation`` singleton when possible."""
    if QCoreApplication.instance() is None:
        return None
    try:
        instance: QNetworkInformation | None = QNetworkInformation.instance()
        if instance is not None:
            return instance
        # PyQt6 exposes ``QNetworkInformation.Feature`` as a plain ``enum.Enum``
        # rather than ``enum.Flag``, so bitwise OR raises ``TypeError``. Request
        # ``Metered`` first (Linux's ``networkmanager`` backend provides both),
        # then fall back to ``Reachability`` and finally the default backend.
        for required_feature in (
            QNetworkInformation.Feature.Metered,
            QNetworkInformation.Feature.Reachability,
        ):
            if QNetworkInformation.loadBackendByFeatures(required_feature):
                instance = QNetworkInformation.instance()
                if instance is not None:
                    return instance
        if QNetworkInformation.loadDefaultBackend():
            return QNetworkInformation.instance()
    except (RuntimeError, TypeError):
        return None
    return QNetworkInformation.instance()


def read_network_check_state(
    info: QNetworkInformation | None = None,
) -> NetworkCheckState:
    """Inspect metered and reachability state without raising on missing backends."""
    target = info if info is not None else QNetworkInformation.instance()
    if target is None:
        return NetworkCheckState()

    supports_metered = False
    is_metered = False
    supports_reachability = False
    reachability_name = "Unknown"
    is_offline = False
    metered_failed = False
    reachability_failed = False

    try:
        supports_metered = bool(target.supports(QNetworkInformation.Feature.Metered))
        if supports_metered:
            is_metered = bool(target.isMetered())
    except (RuntimeError, TypeError, AttributeError):
        metered_failed = True
        supports_metered = False
        is_metered = False

    try:
        supports_reachability = bool(
            target.supports(QNetworkInformation.Feature.Reachability)
        )
        if supports_reachability:
            reachability = target.reachability()
            reachability_name = getattr(reachability, "name", None) or str(reachability)
            is_offline = reachability == QNetworkInformation.Reachability.Disconnected
    except (RuntimeError, TypeError, AttributeError):
        reachability_failed = True
        supports_reachability = False
        reachability_name = "Unknown"
        is_offline = False

    if metered_failed and reachability_failed:
        return NetworkCheckState()

    return NetworkCheckState(
        backend_available=True,
        supports_metered=supports_metered,
        is_metered=is_metered,
        supports_reachability=supports_reachability,
        reachability=reachability_name,
        is_offline=is_offline,
    )


def evaluate_scheduled_check_gate(
    *,
    interval_hours: int,
    skip_on_metered: bool,
    network_state: NetworkCheckState,
) -> ScheduledCheckDecision:
    """Decide whether an automatic scheduled background update check may run."""
    normalized_hours = normalize_check_interval_hours(interval_hours)
    if normalized_hours <= 0:
        return ScheduledCheckDecision(
            allowed=False,
            reason="disabled",
            summary=tr("Scheduled background update checks are disabled."),
        )
    if network_state.is_offline:
        return ScheduledCheckDecision(
            allowed=False,
            reason="offline",
            summary=tr(
                "Scheduled update check deferred because the network appears offline."
            ),
        )
    if skip_on_metered and network_state.supports_metered and network_state.is_metered:
        return ScheduledCheckDecision(
            allowed=False,
            reason="metered",
            summary=tr(
                "Scheduled update check paused on a metered or tethered connection."
            ),
        )
    return ScheduledCheckDecision(allowed=True, reason="ready")


def should_show_tray_notification(
    *,
    notify_requested: bool,
    tray_notifications_enabled: bool,
    skip_on_metered: bool,
    network_state: NetworkCheckState,
    user_initiated: bool,
) -> bool:
    """Keep background tray alerts quiet when disabled or on metered links."""
    if not notify_requested or not tray_notifications_enabled:
        return False
    return not (
        not user_initiated
        and skip_on_metered
        and network_state.supports_metered
        and network_state.is_metered
    )


def format_network_status_hint(
    *, skip_on_metered: bool, network_state: NetworkCheckState
) -> str:
    """Return concise live connection status copy for Preferences or tooltips."""
    if not network_state.backend_available:
        return tr(
            "Metered-network status is not exposed by this desktop backend; "
            "scheduled checks run on the selected cadence."
        )
    if network_state.is_offline:
        return tr("Current connection: offline (scheduled checks resume once online).")
    if not network_state.supports_metered:
        return tr(
            "Metered-network status is not exposed by this desktop backend; "
            "scheduled checks run on the selected cadence."
        )
    if network_state.is_metered:
        if skip_on_metered:
            return tr(
                "Current connection: metered (automatic background checks are paused)."
            )
        return tr(
            "Current connection: metered (checks still run because skipping is off)."
        )
    return tr("Current connection: unmetered.")


class MeteredNetworkMonitor(QObject):
    """Bridge ``QNetworkInformation`` metered/reachability signals cleanly."""

    network_state_changed = pyqtSignal(object)

    def __init__(
        self,
        parent: QObject | None = None,
        *,
        info: QNetworkInformation | None = None,
    ) -> None:
        super().__init__(cast(Any, parent))
        self._info = info if info is not None else ensure_network_information_backend()
        self._connected = False
        self._connect_signals()

    def _connect_signals(self) -> None:
        if self._info is None or self._connected:
            return
        metered_connected = False
        try:
            self._info.isMeteredChanged.connect(self._on_backend_changed)
            metered_connected = True
            self._info.reachabilityChanged.connect(self._on_backend_changed)
            self._connected = True
        except (RuntimeError, TypeError, AttributeError):
            if metered_connected:
                with contextlib.suppress(RuntimeError, TypeError, AttributeError):
                    self._info.isMeteredChanged.disconnect(self._on_backend_changed)
            self._connected = False

    def shutdown(self) -> None:
        """Disconnect from the underlying ``QNetworkInformation`` instance."""
        if self._info is not None and self._connected:
            for signal_name in ("isMeteredChanged", "reachabilityChanged"):
                signal = getattr(self._info, signal_name, None)
                if signal is not None:
                    with contextlib.suppress(RuntimeError, TypeError, AttributeError):
                        signal.disconnect(self._on_backend_changed)
        self._connected = False

    def current_state(self) -> NetworkCheckState:
        """Return the latest ``NetworkCheckState`` snapshot."""
        return read_network_check_state(self._info)

    def _on_backend_changed(self, *_args: Any) -> None:
        self.network_state_changed.emit(self.current_state())


__all__ = (
    "BACKGROUND_CHECK_INTERVAL_OPTIONS",
    "BACKGROUND_TRAY_NOTIFICATIONS_PREFERENCE",
    "DEFAULT_UPDATE_CHECK_INTERVAL_HOURS",
    "SKIP_METERED_UPDATES_PREFERENCE",
    "UPDATE_CHECK_INTERVAL_PREFERENCE",
    "MeteredNetworkMonitor",
    "NetworkCheckState",
    "ScheduledCheckDecision",
    "ensure_network_information_backend",
    "evaluate_scheduled_check_gate",
    "format_network_status_hint",
    "interval_milliseconds",
    "normalize_check_interval_hours",
    "read_network_check_state",
    "should_show_tray_notification",
)
