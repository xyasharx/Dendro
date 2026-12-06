"""UI tests for Feature 8 DNF5 install-reason inspector card and header filters."""

from __future__ import annotations

from dendro.core.host_environment import HostEnvironment, HostEnvironmentKind
from dendro.core.package_types import PackageInfo, PackageState
from dendro.ui.header import (
    FILTER_AUTOCOMPLETE_ITEMS,
    HeaderBar,
    SearchFilterHelpDialog,
)
from dendro.ui.inspector_panel import PackageInspectorPanel


def _pkg(
    name: str = "bash",
    *,
    state: PackageState = PackageState.INSTALLED,
    is_user_installed: bool = False,
    install_reason: str = "dependency",
) -> PackageInfo:
    return PackageInfo(
        name=name,
        version="5.2.15",
        arch="x86_64",
        summary="The GNU Bourne Again shell",
        state=state,
        epoch="0",
        release="5.fc44",
        is_user_installed=is_user_installed,
        install_reason=install_reason,
    )


def test_inspector_panel_renders_install_reason_and_emits_mark_signals(qtbot) -> None:
    panel = PackageInspectorPanel()
    qtbot.addWidget(panel)
    panel.set_host_environment(HostEnvironment.traditional())
    panel.set_mark_helper_installed(True)

    pkg = _pkg("libzstd", is_user_installed=False, install_reason="dependency")
    panel.set_package_info(pkg)

    assert not panel.install_reason_card.isHidden()
    assert panel.install_reason_badge.text() == "Dependency"
    assert panel.btn_mark_user.isEnabled()
    assert not panel.btn_mark_dependency.isEnabled()
    assert panel.btn_mark_weak.isEnabled()

    emitted: list[tuple[object, str]] = []
    panel.install_reason_change_requested.connect(
        lambda target, reason: emitted.append((target, reason))
    )
    panel.btn_mark_user.click()
    panel.btn_mark_weak.click()
    assert [(p.name, r) for p, r in emitted] == [
        ("libzstd", "user"),
        ("libzstd", "weak"),
    ]

    # Helper missing disables buttons with clear tooltip
    panel.set_mark_helper_installed(False)
    assert not panel.btn_mark_user.isEnabled()
    assert "/usr/libexec/dendro-mark-helper" in panel.btn_mark_user.toolTip()

    # Atomic host disables buttons with Atomic guidance
    panel.set_mark_helper_installed(True)
    panel.set_host_environment(HostEnvironment(HostEnvironmentKind.ATOMIC_OSTREE))
    panel.refresh_package_status(pkg)
    assert not panel.btn_mark_user.isEnabled()
    assert "Atomic" in panel.btn_mark_user.toolTip()

    # Available (uninstalled) package hides the install-reason card
    avail = _pkg("vim", state=PackageState.AVAILABLE, install_reason="")
    panel.set_package_info(avail)
    assert panel.install_reason_card.isHidden()


def test_header_bar_accepts_dep_weak_and_group_status_filters(qtbot) -> None:
    header = HeaderBar()
    qtbot.addWidget(header)

    assert "status:dep" in SearchFilterHelpDialog.QUICK_FILTER_CHIPS
    assert "status:weak" in SearchFilterHelpDialog.QUICK_FILTER_CHIPS
    for token in ("status:dep", "status:dependency", "status:weak", "status:group"):
        assert token in FILTER_AUTOCOMPLETE_ITEMS
        header.search_input.setText(token)
        assert header.search_input.property("filterState") == "valid"
