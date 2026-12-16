# tests/test_models_hardening.py
"""Headless contract and hardening tests for Component 18 models and proxy."""

from __future__ import annotations

import math
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from PyQt6.QtCore import (
    QAbstractItemModel,
    QModelIndex,
    QPersistentModelIndex,
    QSettings,
    QSortFilterProxyModel,
    Qt,
)

from dendro.core import models as models_mod
from dendro.core import package_filter_model as filter_mod
from dendro.core.i18n import active_locale, set_active_locale
from dendro.core.models import (
    COLUMN_HEADERS,
    MAX_DEPENDENCY_TREE_DEPTH,
    QUEUED_INSTALLED_STATES,
    SIZE_CONSTRAINT_PATTERN,
    STATUS_LABELS,
    CustomUserRoles,
    DependencyTreeModel,
    PackageFilterProxyModel,
    TreeItem,
)
from dendro.core.package_types import (
    AvailableUpdateInfo,
    DependencyNode,
    PackageInfo,
    PackageState,
)
from dendro.core.versionlock import parse_versionlock_toml


def _pkg(
    name: str,
    version: str = "1.0",
    release: str = "1.fc45",
    arch: str = "x86_64",
    **kwargs: Any,
) -> PackageInfo:
    defaults: dict[str, Any] = {
        "state": PackageState.INSTALLED,
        "repository": "@System",
        "primary_category": "cli_tools",
        "sub_category": "cli_general",
        "parent_pillar": "pillar_cli",
        "is_cli_tool": True,
    }
    defaults.update(kwargs)
    return PackageInfo(
        name=name,
        version=version,
        release=release,
        arch=arch,
        **defaults,
    )


def _assert_model_tree_invariants(model: QAbstractItemModel) -> None:
    """Headless subset of ``QAbstractItemModelTester`` checks (no QtGui needed)."""
    assert model.rowCount(QModelIndex()) >= 0
    assert model.columnCount(QModelIndex()) >= 0
    assert not model.parent(QModelIndex()).isValid()
    assert not model.index(-1, 0).isValid()
    assert not model.index(0, -1).isValid()
    assert not model.index(model.rowCount(), 0).isValid()
    assert not model.index(0, model.columnCount()).isValid()
    assert model.data(QModelIndex(), Qt.ItemDataRole.DisplayRole) is None
    assert model.flags(QModelIndex()) == Qt.ItemFlag.NoItemFlags
    assert model.hasChildren(QModelIndex()) == (model.rowCount(QModelIndex()) > 0)

    stack: list[QModelIndex] = [QModelIndex()]
    visited = 0
    while stack:
        parent = stack.pop()
        rows = model.rowCount(parent)
        cols = model.columnCount(parent)
        if parent.isValid():
            assert parent.model() is model
            assert parent.column() == 0
            if rows > 0:
                assert model.hasChildren(parent)
        for r in range(rows):
            for c in range(cols):
                idx = model.index(r, c, parent)
                assert idx.isValid()
                assert idx.model() is model
                assert idx.row() == r
                assert idx.column() == c
                assert model.parent(idx) == parent
                assert model.index(r, c, parent) == idx
                if c > 0:
                    assert model.rowCount(idx) == 0
                    assert model.hasChildren(idx) is False
                    assert model.canFetchMore(idx) is False
            col0 = model.index(r, 0, parent)
            if model.rowCount(col0) > 0:
                stack.append(col0)
            visited += 1
            assert visited < 5_000


class _SignalBalanceSpy:
    """Verify begin/end structural Qt signals are strictly balanced."""

    def __init__(self, model: DependencyTreeModel) -> None:
        self.events: list[tuple[str, int, int, int]] = []
        self._stack: list[tuple[str, int, int, int]] = []
        self.data_changed: list[tuple[int, int, int, int, list[int], bool]] = []
        self.queue_changes = 0
        self.header_changes: list[tuple[Qt.Orientation, int, int]] = []

        model.rowsAboutToBeInserted.connect(self._on_begin("insert"))
        model.rowsInserted.connect(self._on_end("insert"))
        model.rowsAboutToBeRemoved.connect(self._on_begin("remove"))
        model.rowsRemoved.connect(self._on_end("remove"))
        model.modelAboutToBeReset.connect(self._on_reset_begin)
        model.modelReset.connect(self._on_reset_end)
        model.dataChanged.connect(self._on_data_changed)
        model.queue_state_changed.connect(self._on_queue_changed)
        model.headerDataChanged.connect(
            lambda o, first, last: self.header_changes.append((o, first, last))
        )

    def _on_begin(self, kind: str):
        def _slot(parent: QModelIndex, first: int, last: int) -> None:
            col = parent.column() if parent.isValid() else -1
            assert col in (-1, 0), f"{kind} parent must be root or col 0, got {col}"
            assert first >= 0 and last >= first
            entry = (kind, col, first, last)
            self._stack.append(entry)
            self.events.append((f"begin_{kind}", col, first, last))

        return _slot

    def _on_end(self, kind: str):
        def _slot(parent: QModelIndex, first: int, last: int) -> None:
            col = parent.column() if parent.isValid() else -1
            expected = (kind, col, first, last)
            assert self._stack and self._stack.pop() == expected
            self.events.append((f"end_{kind}", col, first, last))

        return _slot

    def _on_reset_begin(self) -> None:
        self._stack.append(("reset", -1, -1, -1))
        self.events.append(("begin_reset", -1, -1, -1))

    def _on_reset_end(self) -> None:
        assert self._stack and self._stack.pop() == ("reset", -1, -1, -1)
        self.events.append(("end_reset", -1, -1, -1))

    def _on_data_changed(
        self, top_left: QModelIndex, bottom_right: QModelIndex, roles: list[int]
    ) -> None:
        self.data_changed.append(
            (
                top_left.row(),
                top_left.column(),
                bottom_right.row(),
                bottom_right.column(),
                list(roles),
                top_left.parent().isValid(),
            )
        )

    def _on_queue_changed(self) -> None:
        self.queue_changes += 1

    def assert_balanced(self) -> None:
        assert self._stack == []


# =============================================================================
# Module boundary, imports, immutability, and settings safety
# =============================================================================


def test_package_filter_model_imports_cleanly_before_models_and_shares_constants() -> (
    None
):
    """Importing ``package_filter_model`` first must not trigger a circular import."""
    code = (
        "from dendro.core.package_filter_model import "
        "PackageFilterProxyModel, QUEUED_INSTALLED_STATES; "
        "from dendro.core.models import DependencyTreeModel, "
        "QUEUED_INSTALLED_STATES as M_STATES; "
        "from dendro.core.package_types import PackageInfo, PackageState; "
        "assert QUEUED_INSTALLED_STATES is M_STATES; "
        "m = DependencyTreeModel(); "
        "m.set_packages([PackageInfo(name='vim', version='9', release='1', "
        "arch='x86_64', is_desktop_app=True, state=PackageState.INSTALLED)]); "
        "p = PackageFilterProxyModel(); p.setSourceModel(m); p.sort(0); "
        "assert p.rowCount() == 1"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    assert QUEUED_INSTALLED_STATES is filter_mod.QUEUED_INSTALLED_STATES
    assert "MAX_DEPENDENCY_TREE_DEPTH" in models_mod.__all__
    assert "PackageInfo" in models_mod.__all__
    with pytest.raises(TypeError):
        STATUS_LABELS[PackageState.INSTALLED] = "Mutated"  # type: ignore[index]


def test_show_epoch_reads_real_qsettings_safely_and_does_not_swallow_setup_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ini_path = tmp_path / "dendro.ini"

    def _write_and_open(raw: Any) -> QSettings:
        writer = QSettings(str(ini_path), QSettings.Format.IniFormat)
        writer.clear()
        writer.setValue("show_epoch", raw)
        writer.sync()
        return QSettings(str(ini_path), QSettings.Format.IniFormat)

    monkeypatch.setattr(
        "dendro.core.settings.get_app_settings", lambda: _write_and_open(True)
    )
    assert DependencyTreeModel()._show_epoch is True

    monkeypatch.setattr(
        "dendro.core.settings.get_app_settings", lambda: _write_and_open(False)
    )
    assert DependencyTreeModel()._show_epoch is False

    # PyQt6 returns [True, True] for a comma-separated INI string when type=bool.
    monkeypatch.setattr(
        "dendro.core.settings.get_app_settings", lambda: _write_and_open(["a", "b"])
    )
    assert DependencyTreeModel()._show_epoch is False

    # Malformed QVariant conversion errors degrade to default False.
    class _BadValueSettings:
        def value(self, key: str, default: Any = None, type: Any = None) -> Any:
            raise TypeError("cannot convert variant")

    monkeypatch.setattr(
        "dendro.core.settings.get_app_settings", lambda: _BadValueSettings()
    )
    assert DependencyTreeModel()._show_epoch is False

    # Broken settings object (missing .value) must fail loudly, never silently.
    monkeypatch.setattr("dendro.core.settings.get_app_settings", lambda: object())
    with pytest.raises(AttributeError):
        DependencyTreeModel()


def test_set_show_epoch_coerces_bool_and_skips_redundant_emissions() -> None:
    model = DependencyTreeModel()
    model.set_packages([_pkg("vim", "9.1", "1.fc45")])
    model.set_show_epoch(False)
    spy = _SignalBalanceSpy(model)

    model.set_show_epoch(1)  # type: ignore[arg-type]
    assert model._show_epoch is True
    assert len(spy.data_changed) == 1
    assert spy.data_changed[0][:4] == (
        0,
        DependencyTreeModel.COL_VERSION,
        0,
        DependencyTreeModel.COL_VERSION,
    )

    model.set_show_epoch(True)
    assert len(spy.data_changed) == 1


# =============================================================================
# TreeItem and QAbstractItemModel structural contract hardening
# =============================================================================


def test_tree_item_clear_children_is_iterative_and_handles_detached_rows() -> None:
    root = TreeItem("ROOT")
    assert root.get_root_package_item() is None

    cursor = root
    for i in range(2_000):
        child = TreeItem(f"node-{i}")
        child.is_loading_dependencies = True
        cursor.append_child(child)
        cursor = child

    deep_leaf = cursor
    root.clear_children()
    assert root.child_count() == 0
    assert deep_leaf.parent_item is None
    assert deep_leaf.is_loading_dependencies is False
    assert deep_leaf.child_count() == 0

    # Detached child whose parent_item still points to a parent must return -1.
    orphan = TreeItem("ghost", parent=root)
    assert orphan.row() == -1

    # Standalone PackageInfo TreeItem returns itself from get_root_package_item.
    standalone = TreeItem(_pkg("solo"))
    assert standalone.get_root_package_item() is standalone


def test_foreign_model_indexes_and_non_zero_columns_are_rejected_cleanly() -> None:
    model_a = DependencyTreeModel()
    model_b = DependencyTreeModel()
    pkg_a = _pkg("alpha")
    pkg_b = _pkg("beta")
    model_a.set_packages([pkg_a])
    model_b.set_packages([pkg_b])
    _assert_model_tree_invariants(model_a)

    foreign_idx = model_b.index(0, 0)
    foreign_pidx = QPersistentModelIndex(foreign_idx)
    col1_idx = model_a.index(0, 1)

    fetched: list[str] = []
    model_a.fetch_dependencies_requested.connect(
        lambda name, _idx: fetched.append(name)
    )

    assert model_a.data(foreign_idx, Qt.ItemDataRole.DisplayRole) is None
    assert model_a.flags(foreign_idx) == Qt.ItemFlag.NoItemFlags
    assert not model_a.parent(foreign_idx).isValid()
    assert model_a.rowCount(foreign_idx) == 0
    assert model_a.columnCount(foreign_idx) == 0
    assert not model_a.index(0, 0, foreign_idx).isValid()
    assert model_a.hasChildren(foreign_idx) is False
    assert model_a.canFetchMore(foreign_idx) is False
    model_a.fetchMore(foreign_idx)
    model_a.toggle_queue_state(foreign_idx)
    assert (
        model_a.set_package_queue_state(foreign_idx, PackageState.QUEUED_REMOVE)
        is False
    )
    assert (
        model_a.set_packages_queue_state_batch(
            [foreign_idx], PackageState.QUEUED_REMOVE
        )
        == 0
    )
    model_a.attach_dependencies(
        "alpha",
        [DependencyNode("libx.so.1", "libx")],
        foreign_pidx,
    )
    model_a.reset_loading_state_for_index(foreign_pidx)
    assert fetched == []
    assert pkg_a.state == PackageState.INSTALLED
    assert pkg_b.state == PackageState.INSTALLED
    assert model_a.rowCount(model_a.index(0, 0)) == 0
    assert model_b.rowCount(model_b.index(0, 0)) == 0

    # Column > 0 cannot have children or trigger fetchMore.
    assert model_a.hasChildren(col1_idx) is False
    assert model_a.canFetchMore(col1_idx) is False
    model_a.fetchMore(col1_idx)
    assert fetched == []

    # Out-of-range header sections return None; valid ones match COLUMN_HEADERS.
    assert model_a.headerData(-1, Qt.Orientation.Horizontal) is None
    assert model_a.headerData(len(COLUMN_HEADERS), Qt.Orientation.Horizontal) is None
    assert model_a.headerData(0, Qt.Orientation.Vertical) is None


def test_fetch_more_enforces_can_fetch_more_guards_and_attach_normalizes_and_guards() -> (
    None
):
    model = DependencyTreeModel()
    spy = _SignalBalanceSpy(model)
    fetched: list[tuple[str, int]] = []
    model.fetch_dependencies_requested.connect(
        lambda name, pidx: fetched.append((name, pidx.column()))
    )

    no_deps = _pkg("leaf", has_dependencies=False)
    blank = _pkg("")
    root_pkg = _pkg("app")
    model.set_packages([no_deps, blank, root_pkg])

    # Unexpandable top-level rows must not emit fetch requests even on direct fetchMore.
    model.fetchMore(model.index(0, 0))
    model.fetchMore(model.index(1, 0))
    assert fetched == []

    # Passing a column-1 persistent index to attach_dependencies normalizes to col 0.
    rev = DependencyNode("app", "parent-app", is_reverse=True)
    cyc = DependencyNode("liba", "app", is_cycle=True)
    missing = DependencyNode("libmissing", "libmissing", is_satisfied=False)
    empty_dep = DependencyNode("libnone", "")
    self_cycle = DependencyNode("self", "self-pkg")
    self_cycle.sub_dependencies.append(self_cycle)
    shared_leaf = DependencyNode("shared", "shared-pkg")
    diamond_a = DependencyNode("da", "da-pkg", sub_dependencies=[shared_leaf])
    diamond_b = DependencyNode("db", "db-pkg", sub_dependencies=[shared_leaf])

    col1_pidx = QPersistentModelIndex(model.index(2, 1))
    model.attach_dependencies(
        "app",
        [rev, cyc, missing, empty_dep, self_cycle, diamond_a, diamond_b],
        col1_pidx,
    )
    spy.assert_balanced()
    _assert_model_tree_invariants(model)

    app_idx = model.index(2, 0)
    assert model.rowCount(app_idx) == 7
    # DependencyNodeRole returns DependencyNode for dep rows and None for packages.
    assert model.data(app_idx, CustomUserRoles.DependencyNodeRole) is None
    assert (
        model.data(model.index(0, 0, app_idx), CustomUserRoles.DependencyNodeRole)
        is rev
    )

    # None of rev/cyc/missing/empty_dep may fetchMore.
    for row in (0, 1, 2, 3):
        cidx = model.index(row, 0, app_idx)
        assert model.canFetchMore(cidx) is False
        model.fetchMore(cidx)
    assert fetched == []

    # Self-cycle terminated cleanly without RecursionError; diamond kept both edges.
    assert model.rowCount(model.index(4, 0, app_idx)) == 0
    assert model.rowCount(model.index(5, 0, app_idx)) == 1
    assert model.rowCount(model.index(6, 0, app_idx)) == 1

    # Re-attaching non-empty deps to a package previously marked has_dependencies=False.
    model.attach_dependencies(
        "leaf",
        [DependencyNode("glibc", "glibc")],
        QPersistentModelIndex(model.index(0, 0)),
    )
    assert no_deps.has_dependencies is True
    assert model.rowCount(model.index(0, 0)) == 1
    assert model.hasChildren(model.index(0, 0)) is True

    # Attaching past MAX_DEPENDENCY_TREE_DEPTH stops growing without crashing.
    cursor_idx = model.index(0, 0, model.index(0, 0))  # depth 1
    for depth in range(2, MAX_DEPENDENCY_TREE_DEPTH + 1):
        model.attach_dependencies(
            f"d{depth}",
            [DependencyNode(f"d{depth}", f"d{depth}")],
            QPersistentModelIndex(cursor_idx),
        )
        cursor_idx = model.index(0, 0, cursor_idx)
    model.attach_dependencies(
        "too-deep",
        [DependencyNode("too-deep", "too-deep")],
        QPersistentModelIndex(cursor_idx),
    )
    assert model.rowCount(cursor_idx) == 0
    _assert_model_tree_invariants(model)


def test_set_packages_failing_iterator_preserves_state_and_attach_handles_reentrant_reset() -> (
    None
):
    model = DependencyTreeModel()
    spy = _SignalBalanceSpy(model)
    model.set_packages([_pkg("keep")])
    spy.events.clear()

    def _boom():
        yield _pkg("first")
        raise RuntimeError("iterator failed")

    with pytest.raises(RuntimeError, match="iterator failed"):
        model.set_packages(_boom())

    assert model.rowCount() == 1
    assert model.index(0, 0).data() == "keep"
    assert spy.events == []
    spy.assert_balanced()

    # Re-entrant clear() triggered while rowsRemoved fires during attach_dependencies.
    model.attach_dependencies("keep", [DependencyNode("old", "old")])
    triggered = False

    def _reset_on_remove(_parent: QModelIndex, _first: int, _last: int) -> None:
        nonlocal triggered
        if not triggered:
            triggered = True
            model.clear()

    model.rowsRemoved.connect(_reset_on_remove)
    model.attach_dependencies("keep", [DependencyNode("new", "new")])
    assert triggered is True
    assert model.rowCount() == 0
    spy.assert_balanced()


def test_reset_loading_state_clears_all_multilib_siblings() -> None:
    model = DependencyTreeModel()
    x64 = _pkg("zlib", arch="x86_64")
    i686 = _pkg("zlib", arch="i686")
    model.set_packages([x64, i686])

    model.fetchMore(model.index(0, 0))
    model.fetchMore(model.index(1, 0))
    assert model.item_for_package(x64).is_loading_dependencies is True  # type: ignore[union-attr]
    assert model.item_for_package(i686).is_loading_dependencies is True  # type: ignore[union-attr]

    model.reset_loading_state("zlib")
    assert model.item_for_package(x64).is_loading_dependencies is False  # type: ignore[union-attr]
    assert model.item_for_package(i686).is_loading_dependencies is False  # type: ignore[union-attr]


# =============================================================================
# Queue state transitions, spans, version column, and versionlocks
# =============================================================================


def test_queue_state_noop_and_missing_do_not_emit_and_targeted_version_renders() -> (
    None
):
    model = DependencyTreeModel()
    pkg_up = _pkg("vim", "9.1", "1.fc45", epoch="1")
    pkg_re = _pkg("nano", "8.0", "1.fc45")
    pkg_miss = _pkg("ghost", state=PackageState.MISSING)
    model.set_packages([pkg_up, pkg_re, pkg_miss])
    model.set_show_epoch(False)
    spy = _SignalBalanceSpy(model)

    # Toggling MISSING does nothing and emits nothing.
    model.toggle_queue_state(model.index(2, 0))
    assert spy.queue_changes == 0
    assert spy.data_changed == []

    # Explicit QUEUED_UPGRADE / QUEUED_REINSTALL with target_version renders arrow.
    assert model.set_package_queue_state(
        model.index(0, 0),
        PackageState.QUEUED_UPGRADE,
        target_version="1:9.2-1.fc45",
    )
    assert model.index(0, DependencyTreeModel.COL_VERSION).data() == (
        "9.1-1.fc45 -> 9.2-1.fc45"
    )
    model.set_show_epoch(True)
    assert model.index(0, DependencyTreeModel.COL_VERSION).data() == (
        "1:9.1-1.fc45 -> 1:9.2-1.fc45"
    )

    assert model.set_package_queue_state(
        model.index(1, 0),
        PackageState.QUEUED_REINSTALL,
        target_version="8.0-2.fc45",
    )
    assert model.index(1, DependencyTreeModel.COL_VERSION).data() == (
        "0:8.0-1.fc45 -> 0:8.0-2.fc45"
    )

    # Repeating the identical queue state returns False and emits no signals.
    prev_q = spy.queue_changes
    prev_dc = len(spy.data_changed)
    assert (
        model.set_package_queue_state(
            model.index(1, 0),
            PackageState.QUEUED_REINSTALL,
            target_version="8.0-2.fc45",
        )
        is False
    )
    assert spy.queue_changes == prev_q
    assert len(spy.data_changed) == prev_dc

    # Setting state on a dependency row returns False cleanly.
    model.attach_dependencies("vim", [DependencyNode("glibc", "glibc")])
    dep_idx = model.index(0, 0, model.index(0, 0))
    assert model.set_package_queue_state(dep_idx, PackageState.QUEUED_REMOVE) is False


def test_merge_remote_packages_minimizes_disambiguation_emissions_and_dedups() -> None:
    model = DependencyTreeModel()
    model.set_packages([_pkg("alpha"), _pkg("shared", arch="x86_64")])
    spy = _SignalBalanceSpy(model)

    # Blank names and duplicate archless entries are ignored; unique name emits no
    # dataChanged for existing rows.
    added = model.merge_remote_packages(
        [
            _pkg("   ", state=PackageState.AVAILABLE, repository="fedora"),
            _pkg(
                "brandnew", arch="", state=PackageState.AVAILABLE, repository="fedora"
            ),
            _pkg(
                "brandnew", arch="", state=PackageState.AVAILABLE, repository="updates"
            ),
        ]
    )
    assert added == 1
    assert spy.data_changed == []
    assert spy.events == [("begin_insert", -1, 2, 2), ("end_insert", -1, 2, 2)]

    # Adding a second arch for "shared" disambiguates row 1 only (not row 0 or 2).
    added = model.merge_remote_packages(
        [_pkg("shared", arch="i686", state=PackageState.AVAILABLE, repository="fedora")]
    )
    assert added == 1
    assert len(spy.data_changed) == 1
    assert spy.data_changed[0][:4] == (
        1,
        DependencyTreeModel.COL_NAME,
        1,
        DependencyTreeModel.COL_NAME,
    )
    assert model.index(1, DependencyTreeModel.COL_NAME).data() == "shared.x86_64"
    _assert_model_tree_invariants(model)


def test_batch_update_spans_and_versionlock_fast_path_and_retranslate() -> None:
    model = DependencyTreeModel()
    p0 = _pkg("aaa", version="1.0", release="1.fc45")
    p1 = _pkg("bbb", version="1.0", release="1.fc45")
    p2 = _pkg("ccc", version="1.0", release="1.fc45")
    model.set_packages([p0, p1, p2])
    spy = _SignalBalanceSpy(model)

    # Empty non-replace update_available_upgrades is a no-op; replace=True clears stale fields.
    model.update_available_upgrades({})
    assert spy.data_changed == []
    p1.available_update_version = "stale"
    model.update_available_upgrades({}, replace=True)
    assert p1.available_update_version == ""
    assert spy.data_changed[-1][:2] == (1, 0)
    assert spy.data_changed[-1][2:4] == (1, DependencyTreeModel.COL_COUNT - 1)

    # Empty name_arches / advisory_targets return (0, 0) immediately.
    assert model.queue_upgrade_packages(name_arches=[]) == (0, 0)
    assert model.queue_upgrade_packages(advisory_targets={}) == (0, 0)

    # update_available_upgrades tightens span to row 1 only.
    spy.data_changed.clear()
    model.update_available_upgrades(
        {
            "bbb.x86_64": AvailableUpdateInfo(
                name="bbb", new_version="2.0", arch="x86_64"
            )
        }
    )
    assert spy.data_changed == [
        (
            1,
            0,
            1,
            DependencyTreeModel.COL_COUNT - 1,
            [
                CustomUserRoles.HasUpdateRole,
                CustomUserRoles.IsSecurityUpdateRole,
                CustomUserRoles.AdvisorySeverityRole,
                CustomUserRoles.AdvisoryIdRole,
                Qt.ItemDataRole.DisplayRole,
                Qt.ItemDataRole.ToolTipRole,
            ],
            False,
        )
    ]

    # update_versionlocks skips is_package_locked for non-matching rows and accepts None.
    snap = parse_versionlock_toml(
        'version = "1.0"\n[[packages]]\nname = "bbb"\n'
        '[[packages.conditions]]\nkey = "evr"\ncomparator = "="\nvalue = "1.0-1.fc45"\n'
    )
    locked_calls: list[str] = []

    class _CountingSnap:
        rules = snap.rules

        def rules_for_package(self, pkg: PackageInfo) -> Any:
            return snap.rules_for_package(pkg)

        def is_package_locked(self, pkg: PackageInfo) -> bool:
            locked_calls.append(pkg.name)
            return snap.is_package_locked(pkg)

    model.update_versionlocks(_CountingSnap())
    assert locked_calls == ["bbb"]
    assert p1.is_versionlocked is True
    assert p0.is_versionlocked is False

    model.update_versionlocks(None)
    assert p1.is_versionlocked is False
    assert p1.versionlock_summary == ""

    # retranslate refreshes headers, root tooltips/cells, and loaded dep children.
    model.attach_dependencies("aaa", [DependencyNode("glibc", "glibc")])
    prev_locale = active_locale()
    spy.data_changed.clear()
    spy.header_changes.clear()
    try:
        set_active_locale("de")
        model.retranslate()
        assert spy.header_changes == [
            (Qt.Orientation.Horizontal, 0, DependencyTreeModel.COL_COUNT - 1)
        ]
        assert any(
            not has_parent and Qt.ItemDataRole.ToolTipRole in roles
            for _, _, _, _, roles, has_parent in spy.data_changed
        )
        assert any(has_parent for _, _, _, _, _, has_parent in spy.data_changed)
    finally:
        set_active_locale(prev_locale)


# =============================================================================
# PackageFilterProxyModel parsing, caching, filtering, and sorting
# =============================================================================


def test_size_constraint_and_natural_version_keys_are_exact_and_ascii_strict() -> None:
    parse = PackageFilterProxyModel._parse_size_constraint
    assert parse("=1.5kb") == ("=", 1536)
    assert parse("=0.5mb") == ("=", 524_288)
    assert parse("=9007199254740993b") == ("=", 9_007_199_254_740_993)
    assert parse(">=" + "0" * 50 + "1kb") == (">=", 1024)
    assert parse(">" + "9" * 10_000 + "tb") is None
    assert parse(">10mb\n") is None
    assert SIZE_CONSTRAINT_PATTERN.match(">10mb\n") is None
    assert parse(">٢mb") is None
    assert SIZE_CONSTRAINT_PATTERN.fullmatch(">٢mb") is None

    # Unicode digits must not be classified as ASCII numeric segments.
    keys_unicode = PackageFilterProxyModel._natural_version_keys("1.٢")
    assert all(
        not (bucket == 0 and not text.isascii()) for bucket, _, text in keys_unicode
    )
    assert PackageFilterProxyModel._natural_version_keys(
        "1.10"
    ) > PackageFilterProxyModel._natural_version_keys("1.2")


def test_remote_query_cache_is_bounded_lru_dedups_and_clear_invalidates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    model = DependencyTreeModel()
    rg = _pkg("ripgrep", state=PackageState.AVAILABLE, repository="fedora")
    model.set_packages([rg])

    proxy = PackageFilterProxyModel()
    proxy.setSourceModel(model)
    proxy.set_category_filter("all")

    filter_changes = 0
    orig_end = proxy._end_row_filter_change

    def _count_end(scoped: bool) -> None:
        nonlocal filter_changes
        filter_changes += 1
        orig_end(scoped)

    monkeypatch.setattr(proxy, "_end_row_filter_change", _count_end)

    # Clearing when empty is a no-op.
    proxy.clear_remote_query_matches()
    assert filter_changes == 0

    # Recording a new match invalidates once; repeating identical hit does not.
    proxy.record_remote_query_matches("whatprovides:/usr/bin/rg", [rg])
    assert filter_changes == 1
    proxy.record_remote_query_matches("whatprovides:/usr/bin/rg", [rg])
    assert filter_changes == 1

    # Recorded whatprovides: hit stays visible when narrowed with a second token.
    proxy.set_search_query("whatprovides:/usr/bin/rg arch:x86_64")
    assert proxy.rowCount() == 1
    proxy.set_search_query("whatprovides:/usr/bin/rg arch:aarch64")
    assert proxy.rowCount() == 0
    proxy.set_search_query("whatprovides:/usr/bin/rg")
    assert proxy.rowCount() == 1

    # Clearing invalidates and immediately removes the remote-only hit.
    before_clear = filter_changes
    proxy.clear_remote_query_matches()
    assert filter_changes == before_clear + 1
    assert proxy.rowCount() == 0

    # Bounded LRU eviction respects MAX_REMOTE_QUERY_CACHE_ENTRIES and recency.
    limit = proxy.MAX_REMOTE_QUERY_CACHE_ENTRIES
    proxy.record_remote_query_matches("whatprovides:/q/0", [rg])
    for i in range(1, limit):
        proxy.record_remote_query_matches(f"whatprovides:/q/{i}", [rg])
    # Refresh /q/0 so /q/1 becomes the oldest entry.
    proxy.record_remote_query_matches("whatprovides:/q/0", [rg])
    proxy.record_remote_query_matches("whatprovides:/q/extra", [rg])
    assert len(proxy._remote_query_matches) == limit
    assert "whatprovides:/q/0" in proxy._remote_query_matches
    assert "whatprovides:/q/1" not in proxy._remote_query_matches
    assert "whatprovides:/q/extra" in proxy._remote_query_matches


def test_capability_bracket_glob_noop_setters_and_less_than_edge_cases(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    model = DependencyTreeModel()
    ssl3 = _pkg("openssl-libs", provides=["libssl.so.3"], size_bytes=200)
    ssl4 = _pkg("openssl4-libs", provides=["libssl.so.4"], size_bytes=100)
    bad_size = _pkg("weird", size_bytes=math.nan)  # type: ignore[arg-type]
    model.set_packages([ssl3, ssl4, bad_size])

    proxy = PackageFilterProxyModel()
    proxy.setSourceModel(model)
    proxy.set_category_filter("all")
    _assert_model_tree_invariants(proxy)

    # Character-class glob with '[' works via fnmatchcase.
    proxy.set_search_query("provides:libssl.so.[23]")
    assert [proxy.index(r, 0).data() for r in range(proxy.rowCount())] == [
        "openssl-libs"
    ]

    # Repeated normalized category/search values skip redundant refilters.
    changes = 0
    orig_end = proxy._end_row_filter_change

    def _track(scoped: bool) -> None:
        nonlocal changes
        changes += 1
        orig_end(scoped)

    monkeypatch.setattr(proxy, "_end_row_filter_change", _track)
    proxy.set_category_filter(" ALL ")
    proxy.set_search_query("  provides:libssl.so.[23]  ")
    assert changes == 0

    # Exception inside _row_filter_change still closes the bracket.
    events: list[str] = []
    if hasattr(QSortFilterProxyModel, "Direction"):
        monkeypatch.setattr(proxy, "beginFilterChange", lambda: events.append("begin"))
        monkeypatch.setattr(
            proxy, "endFilterChange", lambda _d=None: events.append("end")
        )
        with pytest.raises(RuntimeError, match="boom"), proxy._row_filter_change():
            raise RuntimeError("boom")
        assert events == ["begin", "end"]

    # lessThan handles invalid indexes and malformed RawSizeRole values safely.
    invalid = QModelIndex()
    valid = model.index(0, DependencyTreeModel.COL_SIZE)
    assert proxy.lessThan(invalid, valid) is True
    assert proxy.lessThan(valid, invalid) is False
    assert proxy.lessThan(invalid, invalid) is False
    assert (
        proxy.lessThan(
            model.index(2, DependencyTreeModel.COL_SIZE),
            model.index(1, DependencyTreeModel.COL_SIZE),
        )
        is True
    )
    assert filter_mod._coerce_size_bytes(None) == 0
    assert filter_mod._coerce_size_bytes(True) == 0
    assert filter_mod._coerce_size_bytes(math.inf) == 0
    assert filter_mod._coerce_size_bytes("not-a-number") == 0
    assert filter_mod._coerce_size_bytes("42") == 42

    # Ensure batch queue install deselects sibling repo candidate in O(1) lookup.
    r1 = _pkg("hello", "2.10", state=PackageState.AVAILABLE, repository="fedora")
    r2 = _pkg("hello", "2.12", state=PackageState.AVAILABLE, repository="updates")
    model.set_packages([r1, r2])
    assert (
        model.set_packages_queue_state_batch(
            [model.index(0, 0), model.index(1, 0)], PackageState.QUEUED_INSTALL
        )
        == 2
    )
    assert r1.state == PackageState.AVAILABLE
    assert r2.state == PackageState.QUEUED_INSTALL
    assert r2.queued_target_repo == "updates"
    assert model.item_for_package(
        SimpleNamespace(full_nevra="missing", name_arch="hello.x86_64"),  # type: ignore[arg-type]
        allow_name_arch_fallback=True,
    ) is model.item_for_package(r1)
