"""Process-local ownership gate for host-affecting package operations.

The DNF5 controller already serializes its own state machine.  Dendro also runs
non-daemon host-mutating operations — including repository-file addition and
deletion, versionlock edits, install-reason (``mark``) changes through their
Polkit helpers, and system-wide Flatpak mutations.  This gate makes those paths
mutually exclusive without introducing polling, timeouts, or a hidden command
queue.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ActiveHostOperation:
    """The operation currently holding the process-local host-operation gate."""

    owner: str
    label: str


class HostOperationGate:
    """Serialize operations that can change host package-management state.

    ``claim`` is idempotent for the current ``owner`` (preserving its existing
    ``label``) so a single lifecycle such as a resolved DNF plan can retain its
    reservation across phases.  Consequently, independent operations that must
    not overlap (for example distinct system-wide Flatpak actions or separate
    runner instances) must each supply a distinct ``owner`` identifier.

    ``claim`` returns the active conflicting operation instead of raising a
    UI-specific exception; each caller converts that result into its own typed
    error surface.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._active: ActiveHostOperation | None = None

    @property
    def active(self) -> ActiveHostOperation | None:
        with self._lock:
            return self._active

    def claim(self, owner: str, label: str) -> ActiveHostOperation | None:
        """Claim the gate, or return the conflicting operation if it is held."""
        if not owner.strip() or not label.strip():
            raise ValueError(
                "Host-operation gate owner and label must be non-empty and non-blank."
            )
        with self._lock:
            if self._active is None:
                self._active = ActiveHostOperation(owner=owner, label=label)
                return None
            if self._active.owner == owner:
                return None
            return self._active

    def release(self, owner: str) -> None:
        """Release the caller's claim; mismatched release is a programming error."""
        if not owner.strip():
            raise ValueError(
                "Host-operation gate owner must be non-empty and non-blank."
            )
        with self._lock:
            if self._active is None:
                return
            if self._active.owner != owner:
                raise RuntimeError(
                    f"Host-operation gate is owned by {self._active.owner!r}, not {owner!r}."
                )
            self._active = None


__all__ = (
    "ActiveHostOperation",
    "HostOperationGate",
)
