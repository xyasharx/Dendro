"""Reduced-motion-aware micro-transitions for Dendro widgets.

Qt 6 QSS has no transition/animation properties, so visual state changes that
benefit from motion use QPropertyAnimation on explicit widget properties.
All animations are opt-in, short, interruptible, and disabled when the system
requests reduced motion or when the GUI platform is non-interactive
(offscreen/minimal), which keeps tests and screenshots deterministic.
"""

from __future__ import annotations

import contextlib
import math
import os
import weakref
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from weakref import WeakKeyDictionary

from PyQt6.QtCore import QEasingCurve, QPropertyAnimation
from PyQt6.QtGui import QGuiApplication
from PyQt6.QtWidgets import QGraphicsOpacityEffect, QWidget

from dendro.core.worker_lifecycle import is_deleted_qobject_error, is_qobject_alive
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
    app: Any = QGuiApplication.instance()
    if app is None:
        return False
    platform_name = ""
    try:
        platform_name = str(app.platformName() or "").strip().lower()
    except RuntimeError as exc:
        if is_deleted_qobject_error(exc):
            return False
        raise
    return platform_name not in _ANIM_DISABLED_PLATFORMS


def _clamp_opacity(value: float, *, default: float) -> float:
    numeric = float(value)
    if not math.isfinite(numeric):
        return default
    return max(0.0, min(1.0, numeric))


def _state(widget: QWidget) -> _FadeState:
    current = _FADE_STATES.get(widget)
    if current is None:
        current = _FadeState()
        _FADE_STATES[widget] = current
    return current


def _prune_empty_state(widget: QWidget) -> None:
    current = _FADE_STATES.get(widget)
    if current is not None and current.animation is None and current.effect is None:
        _FADE_STATES.pop(widget, None)


def _stop_existing_fade(widget: QWidget) -> None:
    current = _FADE_STATES.get(widget)
    if current is None or current.animation is None:
        return
    anim = current.animation
    current.animation = None
    if is_qobject_alive(anim):
        with contextlib.suppress(RuntimeError, TypeError):
            anim.finished.disconnect()
        with contextlib.suppress(RuntimeError):
            anim.stop()
        if is_qobject_alive(anim):
            with contextlib.suppress(RuntimeError):
                anim.deleteLater()
    _prune_empty_state(widget)


def _clear_owned_effect(widget: QWidget) -> None:
    current = _FADE_STATES.get(widget)
    if current is None or current.effect is None:
        return
    effect = current.effect
    current.effect = None
    if is_qobject_alive(widget):
        try:
            current_effect = widget.graphicsEffect()
        except RuntimeError:
            current_effect = None
        if current_effect is effect:
            with contextlib.suppress(RuntimeError):
                widget.setGraphicsEffect(None)
    if is_qobject_alive(effect):
        with contextlib.suppress(RuntimeError):
            effect.deleteLater()
    _prune_empty_state(widget)


def _clear_any_owned_fade(widget: QWidget) -> None:
    _stop_existing_fade(widget)
    _clear_owned_effect(widget)


def _start_opacity_fade(
    widget: QWidget,
    *,
    start_opacity: float,
    end_opacity: float,
    duration_ms: int,
    hide_on_finish: bool = False,
    on_finished: Callable[[], None] | None = None,
) -> None:
    effect = QGraphicsOpacityEffect(widget)
    effect.setOpacity(start_opacity)
    widget.setGraphicsEffect(effect)
    st = _state(widget)
    st.effect = effect

    anim = QPropertyAnimation(effect, b"opacity", widget)
    anim.setDuration(duration_ms)
    anim.setStartValue(start_opacity)
    anim.setEndValue(end_opacity)
    anim.setEasingCurve(QEasingCurve.Type.OutCubic)
    st.animation = anim

    widget_ref = weakref.ref(widget)
    anim_ref = weakref.ref(anim)
    effect_ref = weakref.ref(effect)

    def _finished() -> None:
        target = widget_ref()
        active_anim = anim_ref()
        active_effect = effect_ref()
        if target is None:
            return
        current = _FADE_STATES.get(target)
        # Ignore stale completions from a fade that was already superseded or
        # cancelled so a replaced fade-out cannot hide a newly shown widget.
        if (
            current is None
            or active_anim is None
            or current.animation is not active_anim
        ):
            return
        current.animation = None
        if hide_on_finish and is_qobject_alive(target):
            with contextlib.suppress(RuntimeError):
                target.setVisible(False)
        if active_effect is not None and current.effect is active_effect:
            _clear_owned_effect(target)
        else:
            _prune_empty_state(target)
        if on_finished is not None:
            on_finished()

    anim.finished.connect(_finished)
    anim.start(QPropertyAnimation.DeletionPolicy.DeleteWhenStopped)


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
    if widget is None or not is_qobject_alive(widget):
        return
    _clear_any_owned_fade(widget)
    try:
        widget.setVisible(True)
    except RuntimeError:
        return
    if not animations_enabled() or duration_ms <= 0:
        return

    clamped_start = _clamp_opacity(start_opacity, default=0.0)
    _start_opacity_fade(
        widget,
        start_opacity=clamped_start,
        end_opacity=1.0,
        duration_ms=duration_ms,
    )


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
    if widget is None or not is_qobject_alive(widget):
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
        if hide_on_finish:
            with contextlib.suppress(RuntimeError):
                widget.setVisible(False)
        if on_finished is not None:
            on_finished()
        return

    _start_opacity_fade(
        widget,
        start_opacity=1.0,
        end_opacity=0.0,
        duration_ms=duration_ms,
        hide_on_finish=hide_on_finish,
        on_finished=on_finished,
    )


def hide_widget_instantly(widget: QWidget | None) -> None:
    """Hide a widget immediately and clear any active Dendro fade effect."""
    if widget is None or not is_qobject_alive(widget):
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
