"""Reduced-motion-aware micro-transitions for Dendro widgets.

Qt 6 QSS has no transition/animation properties, so visual state changes that
benefit from motion use QPropertyAnimation on explicit widget properties.
All animations are opt-in, short, interruptible, and disabled when the system
requests reduced motion or when the GUI platform is non-interactive
(offscreen/minimal), which keeps tests and screenshots deterministic.
"""

from __future__ import annotations

import contextlib
import os
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, cast
from weakref import WeakKeyDictionary

from PyQt6.QtCore import QEasingCurve, QPropertyAnimation
from PyQt6.QtWidgets import QGraphicsOpacityEffect, QWidget

from dendro.ui.styles import is_system_reduced_motion

_DEFAULT_FADE_IN_MS = 160
_DEFAULT_FADE_OUT_MS = 140

_ANIM_DISABLED_PLATFORMS = frozenset({"offscreen", "minimal", "vnc"})


@dataclass
class _FadeState:
    animation: QPropertyAnimation | None = None
    effect: QGraphicsOpacityEffect | None = None


_FADE_STATES: WeakKeyDictionary[QWidget, _FadeState] = WeakKeyDictionary()


def prefers_reduced_motion() -> bool:
    """Return True when the desktop/session requests reduced motion."""
    return bool(is_system_reduced_motion(allow_blocking=False))


def animations_enabled() -> bool:
    """Return True when short UI transitions should run.

    Disabled for reduced-motion sessions, missing GUI apps, explicit opt-out,
    and offscreen/minimal platforms (test/screenshot environments).
    """
    if os.environ.get("DENDRO_DISABLE_ANIMATIONS", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }:
        return False
    if prefers_reduced_motion():
        return False
    try:
        from PyQt6.QtGui import QGuiApplication
    except ModuleNotFoundError as exc:
        # Only treat a missing top-level PyQt6 package as unavailable.
        # A broken/partial PyQt6 install must fail loudly.
        if exc.name != "PyQt6":
            raise
        return False
    app: Any = QGuiApplication.instance()
    if app is None:
        return False
    platform_name = ""
    try:
        platform_name = str(app.platformName() or "").strip().lower()
    except RuntimeError:
        return False
    return platform_name not in _ANIM_DISABLED_PLATFORMS


def _is_deleted(obj: object) -> bool:
    try:
        from PyQt6.sip import isdeleted
    except ModuleNotFoundError as exc:
        # Only treat a missing top-level PyQt6 package as unavailable.
        # A broken/partial PyQt6 install must fail loudly.
        if exc.name != "PyQt6":
            raise
        return False
    try:
        return bool(isdeleted(cast(Any, obj)))
    except (RuntimeError, TypeError):
        return True


def _state(widget: QWidget) -> _FadeState:
    current = _FADE_STATES.get(widget)
    if current is None:
        current = _FadeState()
        _FADE_STATES[widget] = current
    return current


def _stop_existing_fade(widget: QWidget) -> None:
    current = _FADE_STATES.get(widget)
    if current is None or current.animation is None:
        return
    anim = current.animation
    current.animation = None
    if not _is_deleted(anim):
        try:
            anim.stop()
            anim.deleteLater()
        except RuntimeError:
            return


def _clear_owned_effect(widget: QWidget) -> None:
    current = _FADE_STATES.get(widget)
    if current is None or current.effect is None:
        return
    effect = current.effect
    current.effect = None
    if not _is_deleted(widget):
        try:
            current_effect = widget.graphicsEffect()
        except RuntimeError:
            current_effect = None
        if current_effect is effect:
            with contextlib.suppress(RuntimeError):
                widget.setGraphicsEffect(None)
    if not _is_deleted(effect):
        try:
            effect.deleteLater()
        except RuntimeError:
            return


def _clear_any_owned_fade(widget: QWidget) -> None:
    _stop_existing_fade(widget)
    _clear_owned_effect(widget)


def fade_in_widget(
    widget: QWidget | None,
    *,
    duration_ms: int = _DEFAULT_FADE_IN_MS,
    start_opacity: float = 0.0,
) -> None:
    """Fade a widget in when it becomes visible.

    The widget is made visible immediately (semantic state is stable for callers
    and tests); only opacity is animated.
    """
    if widget is None or _is_deleted(widget):
        return
    _clear_any_owned_fade(widget)
    try:
        widget.setVisible(True)
    except RuntimeError:
        return
    if not animations_enabled() or duration_ms <= 0:
        return

    effect = QGraphicsOpacityEffect(widget)
    effect.setOpacity(max(0.0, min(1.0, start_opacity)))
    widget.setGraphicsEffect(effect)
    st = _state(widget)
    st.effect = effect

    anim = QPropertyAnimation(effect, b"opacity", widget)
    anim.setDuration(duration_ms)
    anim.setStartValue(max(0.0, min(1.0, start_opacity)))
    anim.setEndValue(1.0)
    anim.setEasingCurve(QEasingCurve.Type.OutCubic)
    st.animation = anim

    def _finished() -> None:
        current = _FADE_STATES.get(widget)
        if current is not None and current.animation is anim:
            current.animation = None
        if current is not None and current.effect is effect:
            _clear_owned_effect(widget)

    anim.finished.connect(_finished)
    anim.start(QPropertyAnimation.DeletionPolicy.DeleteWhenStopped)


def fade_out_widget(
    widget: QWidget | None,
    *,
    duration_ms: int = _DEFAULT_FADE_OUT_MS,
    hide_on_finish: bool = True,
    on_finished: Callable[[], None] | None = None,
) -> None:
    """Fade a widget out, then optionally hide it.

    For state transitions where callers rely on immediate hidden semantics,
    prefer ``hide_widget_instantly``.
    """
    if widget is None or _is_deleted(widget):
        if on_finished is not None:
            on_finished()
        return
    _clear_any_owned_fade(widget)
    try:
        is_visible = widget.isVisible()
    except RuntimeError:
        if on_finished is not None:
            on_finished()
        return
    if not is_visible:
        if on_finished is not None:
            on_finished()
        return

    if not animations_enabled() or duration_ms <= 0:
        try:
            if hide_on_finish:
                widget.setVisible(False)
        except RuntimeError:
            pass
        if on_finished is not None:
            on_finished()
        return

    effect = QGraphicsOpacityEffect(widget)
    effect.setOpacity(1.0)
    widget.setGraphicsEffect(effect)
    st = _state(widget)
    st.effect = effect

    anim = QPropertyAnimation(effect, b"opacity", widget)
    anim.setDuration(duration_ms)
    anim.setStartValue(1.0)
    anim.setEndValue(0.0)
    anim.setEasingCurve(QEasingCurve.Type.OutCubic)
    st.animation = anim

    def _finished() -> None:
        current = _FADE_STATES.get(widget)
        if current is not None and current.animation is anim:
            current.animation = None
        try:
            if hide_on_finish and not _is_deleted(widget):
                widget.setVisible(False)
        except RuntimeError:
            pass
        if current is not None and current.effect is effect:
            _clear_owned_effect(widget)
        if on_finished is not None:
            on_finished()

    anim.finished.connect(_finished)
    anim.start(QPropertyAnimation.DeletionPolicy.DeleteWhenStopped)


def hide_widget_instantly(widget: QWidget | None) -> None:
    """Hide a widget immediately and clear any active Dendro fade effect."""
    if widget is None or _is_deleted(widget):
        return
    _clear_any_owned_fade(widget)
    try:
        widget.setVisible(False)
    except RuntimeError:
        return


def reveal_widget(widget: QWidget | None) -> None:
    """Show a widget with a fade-in unless reduced motion/animation is disabled."""
    fade_in_widget(widget)


__all__ = [
    "animations_enabled",
    "fade_in_widget",
    "fade_out_widget",
    "hide_widget_instantly",
    "prefers_reduced_motion",
    "reveal_widget",
]
