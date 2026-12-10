"""Regression coverage for reduced-motion-aware UI micro-transitions."""

from __future__ import annotations

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtWidgets import QLabel

from dendro.ui.motion import (
    animations_enabled,
    fade_in_widget,
    hide_widget_instantly,
    reveal_widget,
)


def test_animations_disabled_on_offscreen_platform(qapp) -> None:
    # CI runs with QT_QPA_PLATFORM=offscreen; motion must stay deterministic.
    assert qapp.platformName().lower() == "offscreen"
    assert animations_enabled() is False


def test_fade_in_widget_shows_immediately_when_animations_disabled(qapp) -> None:
    widget = QLabel("hello")
    widget.hide()
    assert not widget.isVisible()

    fade_in_widget(widget)

    assert widget.isVisible()
    assert widget.graphicsEffect() is None


def test_hide_widget_instantly_hides_and_clears_owned_effect(qapp) -> None:
    widget = QLabel("hello")
    widget.show()
    fade_in_widget(widget)
    assert widget.isVisible()

    hide_widget_instantly(widget)

    assert not widget.isVisible()
    assert widget.graphicsEffect() is None


def test_reveal_widget_is_safe_for_none_and_repeated_calls(qapp) -> None:
    reveal_widget(None)
    hide_widget_instantly(None)

    widget = QLabel("hello")
    widget.hide()
    reveal_widget(widget)
    reveal_widget(widget)
    assert widget.isVisible()
    hide_widget_instantly(widget)
    hide_widget_instantly(widget)
    assert not widget.isVisible()


def test_fade_out_widget_calls_finished_immediately_when_disabled(qapp) -> None:
    from dendro.ui.motion import fade_out_widget

    widget = QLabel("hello")
    widget.show()
    called: list[bool] = []
    fade_out_widget(
        widget, hide_on_finish=True, on_finished=lambda: called.append(True)
    )
    assert called == [True]
    assert not widget.isVisible()
    assert widget.graphicsEffect() is None
