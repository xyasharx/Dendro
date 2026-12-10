"""Non-Qt regression checks for WCAG contrast, QSS focus rules, and source contracts."""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

from dendro.ui.stylesheet_builder import build_stylesheet
from dendro.ui.theme_palettes import THEMES_CONFIG

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def _srgb_channel(channel: int) -> float:
    s = channel / 255.0
    return s / 12.92 if s <= 0.03928 else ((s + 0.055) / 1.055) ** 2.4


def _relative_luminance(hex_color: str) -> float:
    cleaned = hex_color.lstrip("#")
    r, g, b = (int(cleaned[i : i + 2], 16) for i in (0, 2, 4))
    return (
        0.2126 * _srgb_channel(r)
        + 0.7152 * _srgb_channel(g)
        + 0.0722 * _srgb_channel(b)
    )


def _contrast_ratio(fg: str, bg: str) -> float:
    l1 = _relative_luminance(fg)
    l2 = _relative_luminance(bg)
    lighter, darker = (l1, l2) if l1 >= l2 else (l2, l1)
    return (lighter + 0.05) / (darker + 0.05)


@pytest.mark.parametrize("theme_key", ("dark", "light", "dark_hc", "light_hc"))
def test_danger_button_palette_meets_wcag_aa_in_all_interactive_states(
    theme_key: str,
) -> None:
    """Destructive CTA text and surface tokens meet WCAG 2.2 AA contrast."""
    c = THEMES_CONFIG[theme_key]
    min_text_ratio = 7.0 if theme_key.endswith("_hc") else 4.5
    for state_key in ("danger_bg", "danger_hover", "danger_pressed"):
        ratio = _contrast_ratio(c["danger_text"], c[state_key])
        assert ratio >= min_text_ratio, (
            f"{theme_key} {state_key} vs danger_text contrast is {ratio:.2f}:1 (< {min_text_ratio}:1)"
        )
    assert _contrast_ratio(c["danger_bg"], c["bg_base"]) >= 3.0
    assert _contrast_ratio(c["danger_bg"], c["bg_surface"]) >= 3.0
    assert _contrast_ratio(c["focus_solid_border"], c["bg_base"]) >= 3.0
    assert _contrast_ratio(c["focus_solid_border"], c["bg_surface"]) >= 3.0


@pytest.mark.parametrize("theme_key", ("dark", "light", "dark_hc", "light_hc"))
def test_focus_ring_colors_meet_non_text_contrast(theme_key: str) -> None:
    """Focus ring colors preserve >= 3:1 contrast against adjacent surfaces."""
    c = THEMES_CONFIG[theme_key]
    assert _contrast_ratio(c["accent"], c["bg_surface"]) >= 3.0
    assert _contrast_ratio(c["accent"], c["bg_selected"]) >= 3.0
    assert _contrast_ratio(c["accent"], c["bg_hover"]) >= 3.0


@pytest.mark.parametrize("theme_key", ("dark", "light", "dark_hc", "light_hc"))
def test_stylesheet_covers_danger_button_and_every_focusable_control(
    theme_key: str,
) -> None:
    """QSS must style DangerButton states and visible focus rings on every control."""
    c = THEMES_CONFIG[theme_key]
    qss = build_stylesheet(c)

    # Issue #1: DangerButton uses dedicated accessible tokens, never low-contrast maroon/surface.
    danger_match = re.search(
        r"QPushButton#DangerButton \{(?P<body>[^}]*)\}", qss, re.DOTALL
    )
    assert danger_match is not None
    assert c["danger_bg"] in danger_match.group("body")
    assert c["danger_text"] in danger_match.group("body")

    danger_hover = re.search(
        r"QPushButton#DangerButton:hover \{(?P<body>[^}]*)\}", qss, re.DOTALL
    )
    assert danger_hover is not None
    assert c["danger_hover"] in danger_hover.group("body")
    assert c["danger_text"] in danger_hover.group("body")
    assert c["badge_border_missing"] not in danger_hover.group("body")

    # Issue #4: Explicit focus selectors across buttons, inputs, tabs, views, and indicators.
    required_focus_selectors = (
        "QPushButton:focus",
        "QPushButton#ApplyButton:focus",
        "QPushButton#ApplyButton:hover:focus",
        "QPushButton#DangerButton:focus",
        "QPushButton#DangerButton:hover:focus",
        "QWidget#HeaderContainer QPushButton:focus",
        "QWidget#HeaderContainer QPushButton#ApplyButton:focus",
        "QWidget#HeaderContainer QPushButton#HeaderIconBtn:focus",
        "QWidget#HeaderContainer QToolButton#HeaderMenuBtn:focus",
        "QPushButton#HeaderToolBtn:focus",
        "QPushButton#HeaderIconBtn:focus",
        "QPushButton#SearchScopeBtn:focus",
        "QPushButton#UpdatesIndicatorBtn:focus",
        "QPushButton#HeaderDangerBtn:focus",
        "QPushButton#InspectorCloseBtn:focus, QPushButton#DrawerCloseBtn:focus",
        "QPushButton#InspectorMetadataToggle:focus,",
        "QPushButton#InspectorQueueBtn:focus",
        'QPushButton#InspectorQueueBtn[queueState="installed"]:focus',
        'QPushButton#InspectorQueueBtn[queueState="available"]:focus',
        "QLineEdit:focus",
        "QLineEdit#SearchBar:focus",
        'QLineEdit#SearchBar[filterState="valid"]:focus',
        'QLineEdit#SearchBar[filterState="invalid"]:focus',
        "QLineEdit#RepoAddressInput:focus, QLineEdit#RepoFilterInput:focus",
        "QComboBox:focus",
        "QCheckBox:focus, QRadioButton:focus",
        "QCheckBox::indicator:focus, QRadioButton::indicator:focus",
        "QCheckBox::indicator:checked:focus",
        "QRadioButton::indicator:checked:focus",
        "QTabBar::tab:focus",
        "QTabBar::tab:selected:focus",
        "QListWidget#SidebarList:focus",
        "QTreeView#PackageTreeView:focus",
        "QTreeView::branch:hover",
        "QTreeView::branch:selected",
        "QTableWidget:focus",
        "QTableView#InspectorFilesTable:focus",
    )
    for selector in required_focus_selectors:
        assert selector in qss, f"Missing {selector!r} focus rule in {theme_key} QSS"

    # Existing inspector tab constraint: font-weight: 600 and no font-size override.
    inspector_tab_match = re.search(
        r"QTabWidget#InspectorTabs > QTabBar::tab \{(?P<body>[^}]*)\}", qss
    )
    assert inspector_tab_match is not None
    tab_body = inspector_tab_match.group("body")
    assert "font-weight: 600;" in tab_body
    assert "font-size" not in tab_body

    # Inspector paints bg_surface + left dock divider directly across a single
    # inner scroll container; nested host/overview QScrollAreas stay removed.
    inspector_panel_match = re.search(
        r"QWidget#InspectorPanel \{(?P<body>[^}]*)\}",
        qss,
        re.DOTALL,
    )
    assert inspector_panel_match is not None
    panel_body = inspector_panel_match.group("body")
    assert c["bg_surface"] in panel_body
    assert "border-left: 1px solid" in panel_body
    assert "QScrollArea#InspectorHostScroll" not in qss
    assert "QScrollArea#InspectorOverviewScroll" not in qss
    assert "QScrollArea#InspectorPanelScroll" in qss
    assert "QScrollArea#SearchFilterHelpScroll" in qss

    # Checkbox indicator focused vs resting sizes stay identical (18x18 total box).
    cb_focus_ind = re.search(
        r"QCheckBox::indicator:focus, QRadioButton::indicator:focus \{(?P<body>[^}]*)\}",
        qss,
        re.DOTALL,
    )
    assert cb_focus_ind is not None
    assert "width: 14px;" in cb_focus_ind.group("body")
    assert "border: 2px solid" in cb_focus_ind.group("body")

    branch_hover = re.search(
        r"QTreeView::branch:hover \{(?P<body>[^}]*)\}", qss, re.DOTALL
    )
    assert branch_hover is not None
    assert c["bg_hover"] in branch_hover.group("body")

    branch_selected = re.search(
        r"QTreeView::branch:selected \{(?P<body>[^}]*)\}", qss, re.DOTALL
    )
    assert branch_selected is not None
    assert c["bg_selected"] in branch_selected.group("body")

    # Capabilities and HistoryDiff trees override generic QTreeView::branch so their
    # card/alternating gutters are never painted with bg_base (#13141b) notches.
    caps_branch = re.search(
        r"QTreeWidget#InspectorCapabilitiesTree::branch,\s*QTreeWidget#HistoryDiffTree::branch \{(?P<body>[^}]*)\}",
        qss,
        re.DOTALL,
    )
    assert caps_branch is not None
    assert "background-color: transparent;" in caps_branch.group("body")
    assert "QTreeView::branch:closed:has-children:has-siblings" in qss
    assert "QTreeView::branch:open:has-children:!has-siblings" in qss

    # No custom-ID QPushButton styled in stylesheet_builder may lack a :focus rule.
    styled_button_ids = set(re.findall(r"QPushButton#([A-Za-z0-9_]+)", qss))
    focused_button_ids = set(
        re.findall(r"QPushButton#([A-Za-z0-9_]+)(?:\[[^\]]+\])?(?::hover)?:focus", qss)
    )
    assert styled_button_ids == focused_button_ids, (
        f"Buttons missing :focus styling: {styled_button_ids - focused_button_ids}"
    )


def test_history_dialog_source_never_presents_fake_rollback_flow() -> None:
    """History dialog must remain honest about DNF5 daemon read-only capabilities."""
    history_src = (PROJECT_ROOT / "dendro" / "ui" / "history_dialog.py").read_text(
        encoding="utf-8"
    )
    tx_src = (PROJECT_ROOT / "dendro" / "ui" / "main_window_transactions.py").read_text(
        encoding="utf-8"
    )

    for forbidden in (
        "Confirm Rollback",
        "Undo Selected Transaction",
        "undo_requested",
        "ApplyButton",
    ):
        assert forbidden not in history_src
    assert "_on_undo_transaction_requested" not in tx_src
    assert "History Undo Is Not Available" not in tx_src

    tree = ast.parse(history_src)
    classes = {
        node.name: {
            item.name for item in node.body if isinstance(item, ast.FunctionDef)
        }
        for node in tree.body
        if isinstance(node, ast.ClassDef)
    }
    assert "DnfHistoryDialog" in classes
    methods = classes["DnfHistoryDialog"]
    assert {
        "set_undo_supported",
        "_on_inspect_clicked",
        "_on_copy_undo_clicked",
    } <= methods


@pytest.mark.parametrize("theme_key", ("dark", "light", "dark_hc", "light_hc"))
def test_theme_palettes_meet_aa_and_aaa_contrast_targets(theme_key: str) -> None:
    """Text tokens meet AA (>=4.5:1) in standard themes and AAA (>=7:1) in HC themes."""
    c = THEMES_CONFIG[theme_key]
    is_hc = theme_key.endswith("_hc")
    text_floor = 7.0 if is_hc else 4.5

    for surface in ("bg_base", "bg_surface", "bg_card"):
        assert _contrast_ratio(c["text_primary"], c[surface]) >= text_floor
        assert _contrast_ratio(c["text_secondary"], c[surface]) >= text_floor
        assert _contrast_ratio(c["text_dim"], c[surface]) >= 4.5

    assert _contrast_ratio(c["text_primary"], c["bg_selected"]) >= text_floor
    assert _contrast_ratio(c["accent_text"], c["accent"]) >= text_floor
    assert _contrast_ratio(c["accent"], c["bg_base"]) >= (4.5 if is_hc else 3.0)

    for badge in ("installed", "update", "missing", "queued_in", "queued_rm", "tag"):
        assert (
            _contrast_ratio(c[f"badge_fg_{badge}"], c[f"badge_bg_{badge}"])
            >= text_floor
        )

    qss = build_stylesheet(c)
    assert "QScrollArea#SettingsPageScroll" in qss


def test_ui_source_has_no_hardcoded_font_stacks() -> None:
    """UI widgets inherit system sans/monospace fonts instead of hardcoded stacks."""
    forbidden = (
        "Cantarell",
        "Segoe UI",
        "JetBrains Mono",
        "Fira Code",
        "Consolas",
    )
    ui_dir = PROJECT_ROOT / "dendro" / "ui"
    for path in sorted(ui_dir.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                for family in forbidden:
                    assert family not in node.value, (
                        f"Hardcoded font family {family!r} found in {path.name}:{node.lineno}"
                    )


def test_performance_architecture_invariants() -> None:
    """Verify #9 static invariants: no FontRole QFont alloc, uniformRowHeights, virtual manifest."""
    models_src = (PROJECT_ROOT / "dendro" / "core" / "models.py").read_text(
        encoding="utf-8"
    )
    assert "FontRole" not in models_src
    assert "QFont" not in models_src

    main_win_src = (PROJECT_ROOT / "dendro" / "ui" / "main_window.py").read_text(
        encoding="utf-8"
    )
    assert "setUniformRowHeights(True)" in main_win_src

    manifest_src = (PROJECT_ROOT / "dendro" / "ui" / "inspector_manifest.py").read_text(
        encoding="utf-8"
    )
    tree = ast.parse(manifest_src)
    classes = {node.name: node for node in tree.body if isinstance(node, ast.ClassDef)}
    assert "PackageFilesTableModel" in classes
    assert "_icon_cache" in manifest_src
    populate_fn = next(
        node
        for node in classes["PackageManifestMixin"].body
        if isinstance(node, ast.FunctionDef) and node.name == "_populate_files_table"
    )
    populate_src = ast.get_source_segment(manifest_src, populate_fn) or ""
    assert "QIcon.fromTheme" not in populate_src
    assert "QTableWidgetItem" not in manifest_src


def _rule_body(qss: str, selector: str) -> str:
    pattern = re.compile(
        rf"^{re.escape(selector)} \{{(?P<body>[^}}]*)\}}",
        re.DOTALL | re.MULTILINE,
    )
    match = pattern.search(qss)
    assert match is not None, f"Missing rule for {selector!r}"
    return match.group("body")


@pytest.mark.parametrize("theme_key", ("dark", "light"))
def test_standard_themes_use_soft_defined_surfaces(theme_key: str) -> None:
    """Standard themes use soft defined borders/surfaces while keeping ghost tool chrome."""
    c = THEMES_CONFIG[theme_key]
    qss = build_stylesheet(c)

    # Standard controls/cards are softly defined (not borderless, not HC-strong).
    assert f"border: 1px solid {c['border']};" in _rule_body(qss, "QPushButton")
    assert f"border: 1px solid {c['border']};" in _rule_body(qss, "QLineEdit")
    assert f"border: 1px solid {c['border']};" in _rule_body(qss, "QComboBox")
    assert "border-left: none;" in _rule_body(qss, "QComboBox::drop-down")

    # Header ghost controls stay quiet.
    assert "background-color: transparent;" in _rule_body(
        qss, "QPushButton#HeaderToolBtn"
    )
    assert "border: 1px solid transparent;" in _rule_body(
        qss, "QPushButton#HeaderToolBtn"
    )
    assert "border: 1px solid transparent;" in _rule_body(
        qss, "QPushButton#HeaderIconBtn"
    )

    assert f"border: 1px solid {c['border_subtle']};" in _rule_body(qss, "QTabBar")
    for card_sel in (
        "QFrame#StatGridCard",
        "QFrame#InspectorSectionCard",
        "QWidget#InspectorFilesCard",
        "QFrame#AICard, QFrame#StatsFrame",
        "QFrame#CoprBox, QFrame#RepoAddBox, QFrame#RepoOperationPanel",
    ):
        assert f"border: 1px solid {c['border_subtle']};" in _rule_body(qss, card_sel)
    # Tab panes stay borderless in standard themes to avoid double borders with
    # inner cards and to preserve inspector horizontal alignment.
    assert "border: none;" in _rule_body(
        qss, "QTabWidget#InspectorTabs::pane,\nQTabWidget#SettingsTabs::pane"
    )

    table_body = _rule_body(qss, "QTableWidget")
    assert f"border: 2px solid {c['border_subtle']};" in table_body
    assert "gridline-color: transparent;" in table_body
    assert c["bg_card"] != c["bg_surface"]


@pytest.mark.parametrize("theme_key", ("dark_hc", "light_hc"))
def test_high_contrast_themes_preserve_explicit_borders(theme_key: str) -> None:
    """High-contrast accessibility themes preserve explicit control and card outlines."""
    c = THEMES_CONFIG[theme_key]
    qss = build_stylesheet(c)

    assert f"border: 1px solid {c['border_strong']};" in _rule_body(qss, "QPushButton")
    assert f"border: 1px solid {c['border_strong']};" in _rule_body(qss, "QComboBox")
    assert f"border-left: 1px solid {c['border_strong']};" in _rule_body(
        qss, "QComboBox::drop-down"
    )
    assert f"border: 1px solid {c['border']};" in _rule_body(qss, "QTabBar")
    assert f"border: 1px solid {c['border']};" in _rule_body(qss, "QFrame#StatGridCard")
    assert f"border: 1px solid {c['border']};" in _rule_body(
        qss, "QTabWidget#InspectorTabs::pane,\nQTabWidget#SettingsTabs::pane"
    )


@pytest.mark.parametrize("theme_key", ("dark", "light", "dark_hc", "light_hc"))
def test_segmented_pill_tabs_and_centralized_ui_rules(theme_key: str) -> None:
    """Segmented pill tabs and dialog/banner cards use rounded cohesive theme rules."""
    c = THEMES_CONFIG[theme_key]
    is_hc = theme_key.endswith("_hc")
    is_dark = c.get("is_dark") == "true"
    text_floor = 7.0 if is_hc else 4.5
    qss = build_stylesheet(c)

    tab_bar_body = _rule_body(qss, "QTabBar")
    assert "border-radius: 10px;" in tab_bar_body
    assert "qproperty-drawBase: 0;" in tab_bar_body
    expected_track_bg = c["bg_card"] if (is_hc and not is_dark) else c["bg_input"]
    assert f"background-color: {expected_track_bg};" in tab_bar_body

    tab_body = _rule_body(qss, "QTabBar::tab")
    assert "border-radius: 7px;" in tab_body
    assert "border: 2px solid transparent;" in tab_body
    assert "border-top:" not in tab_body

    inspector_tab_body = _rule_body(qss, "QTabWidget#InspectorTabs > QTabBar::tab")
    assert "font-weight: 600;" in inspector_tab_body
    assert "font-size" not in inspector_tab_body
    # Inspector tabs rely on shared :selected/:hover/:focus rules without ID override.
    assert "border:" not in inspector_tab_body
    assert "background-color:" not in inspector_tab_body

    tab_selected_body = _rule_body(qss, "QTabBar::tab:selected")
    expected_selected_bg = c["badge_bg_update"] if is_dark else c["bg_surface"]
    expected_selected_fg = c["badge_fg_update"] if is_dark else c["accent"]
    assert expected_track_bg != expected_selected_bg
    assert expected_selected_bg in tab_selected_body
    assert expected_selected_fg in tab_selected_body
    assert _contrast_ratio(expected_selected_fg, expected_selected_bg) >= text_floor
    assert _contrast_ratio(c["text_secondary"], expected_track_bg) >= text_floor

    for pane_sel in (
        "QTabWidget#InspectorTabs::pane,\nQTabWidget#SettingsTabs::pane",
        "QTabWidget#SettingsTabs::pane,\nQTabWidget#HistoryTabs::pane",
    ):
        assert "border-radius: 10px;" in _rule_body(qss, pane_sel)

    assert (c["border"] if is_hc else c["border_subtle"]) in _rule_body(
        qss, "QFrame#HeaderSeparator"
    )
    assert "font-weight: bold;" in _rule_body(qss, "QCheckBox#SettingsCardCheckbox")
    assert "border-radius: 10px;" in _rule_body(qss, "QFrame#PlanWarningCard")
    assert c["badge_fg_missing"] in _rule_body(qss, "QLabel#PlanWarningTitle")
    assert c["badge_fg_installed"] in _rule_body(qss, "QLabel#PlanSafeLabel")
    assert c["badge_fg_installed"] in _rule_body(
        qss, 'QLabel#RepoOperationStatus[statusTone="success"]'
    )
    assert c["badge_fg_missing"] in _rule_body(
        qss, 'QLabel#RepoOperationStatus[statusTone="error"]'
    )


def test_ui_source_avoids_ad_hoc_inline_stylesheets() -> None:
    """UI widgets use centralized QSS selectors and font roles instead of ad-hoc inline CSS."""
    ui_dir = PROJECT_ROOT / "dendro" / "ui"
    for path in sorted(ui_dir.glob("*.py")):
        src = path.read_text(encoding="utf-8")
        if path.name != "stylesheet_builder.py":
            assert "rgba(" not in src, f"Hardcoded rgba() found in {path.name}"
        if path.name not in ("fonts.py", "theme_coordinator.py"):
            tree = ast.parse(src, filename=str(path))
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "setStyleSheet"
                    and node.args
                    and isinstance(node.args[0], ast.Constant)
                    and node.args[0].value != ""
                ):
                    raise AssertionError(
                        f"Inline non-empty setStyleSheet() found in {path.name}:{node.lineno}"
                    )


@pytest.mark.parametrize("theme_key", ("dark", "light", "dark_hc", "light_hc"))
def test_design_system_tokens_and_controls_are_consistent(theme_key: str) -> None:
    """Design-system heights, splitter handles, spinboxes, and Flatpak/error rules align."""
    from dendro.ui import design_tokens

    fonts_ast = ast.parse(
        (PROJECT_ROOT / "dendro" / "ui" / "fonts.py").read_text(encoding="utf-8")
    )
    registered_label_ids: set[str] = set()
    for node in fonts_ast.body:
        if (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id == "_LABEL_STYLES"
            and isinstance(node.value, ast.Dict)
        ):
            for key in node.value.keys:
                if isinstance(key, ast.Constant) and isinstance(key.value, str):
                    registered_label_ids.add(key.value)

    c = THEMES_CONFIG[theme_key]
    qss = build_stylesheet(c)

    # Canonical spacing & radii invariants
    assert design_tokens.SPACE_XS == 4
    assert design_tokens.SPACE_SM == 8
    assert design_tokens.SPACE_MD == 12
    assert design_tokens.SPACE_LG == 16
    assert design_tokens.RADIUS_LG > design_tokens.RADIUS_MD > design_tokens.RADIUS_SM
    assert (
        design_tokens.CONTROL_MIN_CONTENT_HEIGHT
        + 2 * design_tokens.CONTROL_V_PADDING
        + 2
        == 36
    )
    assert (
        design_tokens.TOOLBAR_MIN_CONTENT_HEIGHT
        + 2 * design_tokens.TOOLBAR_V_PADDING
        + 2
        == 34
    )
    assert design_tokens.SPLITTER_HANDLE_PX == 4

    # QSpinBox, QLineEdit, QComboBox, and QPushButton share uniform focus & height rules
    spin_body = _rule_body(qss, "QSpinBox")
    assert "min-height: 26px;" in spin_body
    assert f"border-radius: {design_tokens.RADIUS_MD}px;" in spin_body
    assert "QSpinBox:focus" in qss

    for splitter_sel in ("QSplitter::handle:horizontal", "QSplitter::handle:vertical"):
        assert splitter_sel in qss
    assert "width: 4px;" in _rule_body(qss, "QSplitter::handle:horizontal")
    assert "height: 4px;" in _rule_body(qss, "QSplitter::handle:vertical")

    # DialogErrorLabel and Flatpak status labels are styled in QSS and registered in _LABEL_STYLES
    assert c["badge_fg_missing"] in _rule_body(qss, "QLabel#DialogErrorLabel")
    for label_id in (
        "DialogErrorLabel",
        "FlatpakStatusLabel",
        "FlatpakScopeNotice",
        "FlatpakProgressSteps",
        "FlatpakSelectionHint",
        "FlatpakSectionTitle",
        "HistoryCapabilityLabel",
        "HistoryStatusLabel",
        "HistoryScopeLabel",
    ):
        assert label_id in qss, f"Missing QSS rule for #{label_id}"
        assert label_id in registered_label_ids, f"Missing font role for #{label_id}"


def test_ui_dialogs_avoid_unclamped_initial_resize_and_dead_ids() -> None:
    """Dialogs use fit_size_to_available_geometry() and avoid removed dead QSS IDs."""
    ui_dir = PROJECT_ROOT / "dendro" / "ui"
    dead_ids = ('"DialogPrimaryBtn"', '"DialogActionBtn"', '"PlanWarningLabel"')
    dialog_paths = [
        *sorted(ui_dir.glob("*_dialog.py")),
        ui_dir / "flatpak_maintenance_dialogs.py",
        ui_dir / "flatpak_remotes_widget.py",
        ui_dir / "host_dialogs.py",
    ]
    for path in dialog_paths:
        src = path.read_text(encoding="utf-8")
        for dead_id in dead_ids:
            assert dead_id not in src, f"Dead objectName {dead_id} found in {path.name}"
        # Every dialog file except settings_dialog (_size_to_content)
        # should not call bare self.resize(w, h)
        if path.name != "settings_dialog.py":
            assert "self.resize(" not in src, (
                f"Bare self.resize() found in {path.name}; use fit_size_to_available_geometry()"
            )
