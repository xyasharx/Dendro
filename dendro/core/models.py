# dendro/core/models.py
"""
Data models, tree representations, and proxy filter models for Dendro.
Features lazy-loading dependency trees, Qt User Roles, natural version sorting,
multi-criteria search syntax parsing, and two-tier hierarchical category filtering.
Zero font emoji glyphs to prevent Fontconfig shaping failures.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Final

from PyQt6.QtCore import (
    QAbstractItemModel,
    QModelIndex,
    QObject,
    QPersistentModelIndex,
    Qt,
    pyqtSignal,
    pyqtSlot,
)

import dendro.core.settings as _settings
from dendro.core.daemon_locale import severity_message
from dendro.core.i18n import tr
from dendro.core.package_filter_model import (
    MAINTENANCE_CATEGORIES,
    NATURAL_VERSION_SPLIT_PATTERN,
    QUEUED_INSTALLED_STATES,
    SIZE_CONSTRAINT_PATTERN,
    PackageFilterProxyModel,
    SearchToken,
    query_has_explicit_category_filter,
)
from dendro.core.package_types import (
    AvailableUpdateInfo,
    DependencyNode,
    PackageInfo,
    PackageState,
    compare_rpm_evr,
)

# =============================================================================
# Custom Qt User Roles
# =============================================================================


class CustomUserRoles:
    PackageInfoRole: Final[int] = Qt.ItemDataRole.UserRole + 1
    PackageStateRole: Final[int] = Qt.ItemDataRole.UserRole + 2
    IsDependencyRole: Final[int] = Qt.ItemDataRole.UserRole + 3
    IsOrphanRole: Final[int] = Qt.ItemDataRole.UserRole + 4
    RawSizeRole: Final[int] = Qt.ItemDataRole.UserRole + 5
    DependencyNodeRole: Final[int] = Qt.ItemDataRole.UserRole + 6
    IsCycleRole: Final[int] = Qt.ItemDataRole.UserRole + 7
    IsReverseDepRole: Final[int] = Qt.ItemDataRole.UserRole + 8
    IsUserInstalledRole: Final[int] = Qt.ItemDataRole.UserRole + 9
    HasUpdateRole: Final[int] = Qt.ItemDataRole.UserRole + 10
    ParentPillarRole: Final[int] = Qt.ItemDataRole.UserRole + 11
    SubCategoryRole: Final[int] = Qt.ItemDataRole.UserRole + 12
    IsProtectedRole: Final[int] = Qt.ItemDataRole.UserRole + 13
    IsSecurityUpdateRole: Final[int] = Qt.ItemDataRole.UserRole + 14
    AdvisorySeverityRole: Final[int] = Qt.ItemDataRole.UserRole + 15
    AdvisoryIdRole: Final[int] = Qt.ItemDataRole.UserRole + 16
    IsVersionlockedRole: Final[int] = Qt.ItemDataRole.UserRole + 17
    InstallReasonRole: Final[int] = Qt.ItemDataRole.UserRole + 18


# =============================================================================
# TreeItem: Multi-Level Hierarchical Data Node
# =============================================================================


MAX_DEPENDENCY_TREE_DEPTH: Final[int] = 8


class TreeItem:
    __slots__ = (
        "_row",
        "child_items",
        "dependencies_loaded",
        "is_dependency",
        "is_loading_dependencies",
        "is_reverse_dep",
        "parent_item",
        "payload",
    )

    def __init__(
        self,
        data_payload: PackageInfo | DependencyNode | str,
        parent: TreeItem | None = None,
        is_dependency: bool = False,
        is_reverse_dep: bool = False,
        row: int = 0,
    ) -> None:
        self.parent_item: TreeItem | None = parent
        self.child_items: list[TreeItem] = []
        self.payload: PackageInfo | DependencyNode | str = data_payload
        self.is_dependency: bool = bool(is_dependency)
        self.is_reverse_dep: bool = bool(is_reverse_dep)
        self.dependencies_loaded: bool = self.is_dependency
        if isinstance(data_payload, PackageInfo):
            self.dependencies_loaded = not data_payload.has_dependencies
        elif self.is_dependency and isinstance(data_payload, DependencyNode):
            self.dependencies_loaded = (
                self.is_reverse_dep
                or data_payload.is_cycle
                or (not data_payload.is_satisfied)
                or bool(data_payload.sub_dependencies)
            )
        self.is_loading_dependencies: bool = False
        self._row: int = row

    def append_child(self, child: TreeItem) -> None:
        child.parent_item = self
        child._row = len(self.child_items)
        self.child_items.append(child)

    def clear_children(self) -> None:
        """Iteratively detach all descendants so deep trees cannot recurse."""
        stack = list(self.child_items)
        self.child_items.clear()
        while stack:
            node = stack.pop()
            node.parent_item = None
            node.is_loading_dependencies = False
            node._row = 0
            if node.child_items:
                stack.extend(node.child_items)
                node.child_items.clear()

    def child(self, row: int) -> TreeItem | None:
        if 0 <= row < len(self.child_items):
            return self.child_items[row]
        return None

    def child_count(self) -> int:
        return len(self.child_items)

    def row(self) -> int:
        parent = self.parent_item
        if parent is not None:
            siblings = parent.child_items
            if 0 <= self._row < len(siblings) and siblings[self._row] is self:
                return self._row
            for idx, sibling in enumerate(siblings):
                if sibling is self:
                    self._row = idx
                    return idx
            return -1
        return self._row

    def get_root_package_item(self) -> TreeItem | None:
        if self.parent_item is None and not isinstance(self.payload, PackageInfo):
            return None
        curr: TreeItem = self
        while curr.parent_item is not None and curr.parent_item.parent_item is not None:
            curr = curr.parent_item
        return curr

    def depth(self) -> int:
        """Return nesting depth below the invisible root (0 for package rows)."""
        level = 0
        curr = self.parent_item
        while curr is not None and curr.parent_item is not None:
            level += 1
            curr = curr.parent_item
        return level

    def ancestor_names(self) -> tuple[str, ...]:
        """Return package/node names from root package down to this item."""
        chain: list[str] = []
        curr: TreeItem | None = self
        while curr is not None and curr.parent_item is not None:
            if curr.name:
                chain.append(curr.name)
            curr = curr.parent_item
        chain.reverse()
        return tuple(chain)

    @property
    def name(self) -> str:
        if isinstance(self.payload, PackageInfo):
            return self.payload.name
        if isinstance(self.payload, DependencyNode):
            return self.payload.resolved_package_name
        return str(self.payload)

    @property
    def version(self) -> str:
        if isinstance(self.payload, PackageInfo):
            return self.payload.full_version
        if isinstance(self.payload, DependencyNode):
            if self.is_reverse_dep:
                return "dependent"
            # Show the real installed version when it is known. When it is not,
            # show only the requested constraint: "satisfied" is a resolution
            # state, not a version, and it made a filled-in VERSION column read
            # as data where there is none.
            if self.payload.installed_version:
                if self.payload.version_constraint:
                    return (
                        f"{self.payload.installed_version} "
                        f"({self.payload.version_constraint})"
                    )
                return self.payload.installed_version
            return self.payload.version_constraint
        return ""

    @property
    def summary(self) -> str:
        if isinstance(self.payload, PackageInfo):
            return self.payload.summary
        if isinstance(self.payload, DependencyNode):
            if self.is_reverse_dep:
                return tr("Depends on: {requirement}").format(
                    requirement=self.payload.raw_requirement
                )
            if self.payload.is_cycle:
                return tr("Cyclic dependency ({requirement})").format(
                    requirement=self.payload.raw_requirement
                )
            return tr("Required by: {requirement}").format(
                requirement=self.payload.raw_requirement
            )
        return ""

    @property
    def size_str(self) -> str:
        if isinstance(self.payload, PackageInfo):
            return self.payload.human_size
        return ""

    @property
    def state(self) -> PackageState:
        if isinstance(self.payload, PackageInfo):
            return self.payload.state
        if isinstance(self.payload, DependencyNode):
            return (
                PackageState.INSTALLED
                if self.payload.is_satisfied
                else PackageState.MISSING
            )
        return PackageState.AVAILABLE


# =============================================================================
# Status labels & helpers
# =============================================================================

# Every label is painted inside a fixed-width status pill and is upper-cased by
# the delegate, so these are also the strings the tree measures when it decides
# how wide the STATUS column has to be. Keep them short enough to fit without
# eliding ("MISSING DEP" and "TO UPGRADE" are the widest at the default font).
STATUS_LABELS: Final[Mapping[PackageState, str]] = MappingProxyType(
    {
        PackageState.QUEUED_INSTALL: "To Install",
        PackageState.QUEUED_REMOVE: "To Remove",
        PackageState.QUEUED_UPGRADE: "To Upgrade",
        PackageState.QUEUED_REINSTALL: "To Reinstall",
        PackageState.QUEUED_DOWNGRADE: "To Downgrade",
        PackageState.QUEUED_DISTRO_SYNC: "To Sync",
        PackageState.INSTALLED: "Installed",
        PackageState.MISSING: "Missing Dep",
        PackageState.AVAILABLE: "Available",
    }
)

_USER_INSTALL_REASONS: Final[frozenset[str]] = frozenset({"user", "group", "external"})
_GENERIC_REMOTE_REPOS: Final[frozenset[str]] = frozenset(
    {"repositories", "fedora project"}
)
_TARGETED_INSTALLED_QUEUE_STATES: Final[frozenset[PackageState]] = frozenset(
    {
        PackageState.QUEUED_UPGRADE,
        PackageState.QUEUED_REINSTALL,
        PackageState.QUEUED_DOWNGRADE,
        PackageState.QUEUED_DISTRO_SYNC,
    }
)
_BOOL_TRUE_STRINGS: Final[frozenset[str]] = frozenset({"1", "true", "yes", "on"})
_BOOL_FALSE_STRINGS: Final[frozenset[str]] = frozenset({"0", "false", "no", "off"})

_QUEUE_CHANGE_ROLES: Final[list[int]] = [
    Qt.ItemDataRole.DisplayRole,
    Qt.ItemDataRole.ToolTipRole,
    CustomUserRoles.PackageStateRole,
]
_UPGRADE_QUEUE_ROLES: Final[list[int]] = [
    Qt.ItemDataRole.DisplayRole,
    Qt.ItemDataRole.ToolTipRole,
    CustomUserRoles.PackageStateRole,
    CustomUserRoles.HasUpdateRole,
    CustomUserRoles.IsSecurityUpdateRole,
    CustomUserRoles.AdvisorySeverityRole,
    CustomUserRoles.AdvisoryIdRole,
]
_AVAILABLE_UPGRADE_ROLES: Final[list[int]] = [
    CustomUserRoles.HasUpdateRole,
    CustomUserRoles.IsSecurityUpdateRole,
    CustomUserRoles.AdvisorySeverityRole,
    CustomUserRoles.AdvisoryIdRole,
    Qt.ItemDataRole.DisplayRole,
    Qt.ItemDataRole.ToolTipRole,
]

_PAYLOAD_ROLE_ATTRS: Final[Mapping[int, tuple[str, Any]]] = MappingProxyType(
    {
        CustomUserRoles.IsOrphanRole: ("is_orphan", False),
        CustomUserRoles.IsUserInstalledRole: ("is_user_installed", False),
        CustomUserRoles.HasUpdateRole: ("has_update", False),
        CustomUserRoles.RawSizeRole: ("size_bytes", 0),
        CustomUserRoles.IsCycleRole: ("is_cycle", False),
        CustomUserRoles.ParentPillarRole: ("parent_pillar", ""),
        CustomUserRoles.SubCategoryRole: ("sub_category", ""),
        CustomUserRoles.IsProtectedRole: ("is_protected", False),
        CustomUserRoles.IsSecurityUpdateRole: ("is_security_update", False),
        CustomUserRoles.AdvisorySeverityRole: ("advisory_severity", ""),
        CustomUserRoles.AdvisoryIdRole: ("advisory_id", ""),
        CustomUserRoles.IsVersionlockedRole: ("is_versionlocked", False),
        CustomUserRoles.InstallReasonRole: ("install_reason", ""),
    }
)


def _read_bool_setting(settings: Any, key: str, default: bool = False) -> bool:
    """Read a boolean preference safely from ``QSettings`` or a test double.

    PyQt6's ``QSettings.value(..., type=bool)`` can return a ``list[bool]`` when
    an INI entry contains a comma-separated string, or raise ``TypeError`` /
    ``ValueError`` on a malformed variant.
    """
    try:
        raw = settings.value(key, default, type=bool)
    except (TypeError, ValueError):
        return default
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, int):
        return raw != 0
    if isinstance(raw, str):
        folded = raw.strip().casefold()
        if folded in _BOOL_TRUE_STRINGS:
            return True
        if folded in _BOOL_FALSE_STRINGS:
            return False
    return default


def _format_version_with_epoch(version: str, show_epoch: bool) -> str:
    """Include or strip the leading RPM epoch segment consistently."""
    if show_epoch:
        return version if ":" in version else f"0:{version}"
    return version.split(":", 1)[1] if ":" in version else version


def _clear_queued_target(pkg: PackageInfo) -> None:
    """Reset any pinned install/upgrade/downgrade target metadata on ``pkg``."""
    pkg.queued_target_spec = ""
    pkg.queued_target_version = ""
    pkg.queued_target_repo = ""


@dataclass(frozen=True, slots=True)
class QueuedTransactionSpecs:
    """All per-package action selectors currently staged in the tree model."""

    installs: tuple[str, ...] = ()
    removals: tuple[str, ...] = ()
    upgrades: tuple[str, ...] = ()
    reinstalls: tuple[str, ...] = ()
    downgrades: tuple[str, ...] = ()
    distro_syncs: tuple[str, ...] = ()
    install_repo_ids: Mapping[str, tuple[str, ...]] = field(
        default_factory=lambda: MappingProxyType({})
    )
    upgrade_repo_ids: Mapping[str, tuple[str, ...]] = field(
        default_factory=lambda: MappingProxyType({})
    )
    distro_sync_repo_ids: Mapping[str, tuple[str, ...]] = field(
        default_factory=lambda: MappingProxyType({})
    )

    @property
    def total_count(self) -> int:
        return (
            len(self.installs)
            + len(self.removals)
            + len(self.upgrades)
            + len(self.reinstalls)
            + len(self.downgrades)
            + len(self.distro_syncs)
        )


# The two extra states the delegate can paint, which have no PackageState of
# their own: an out-of-date installed package and a reverse dependency.
STATUS_EXTRA_LABELS: Final[tuple[str, ...]] = ("Update", "Required By")

# =============================================================================
# DependencyTreeModel: Primary Tree Presentation Model
# =============================================================================


#: Message ids for the package tree's column headers, in column order.
COLUMN_HEADERS: Final[tuple[str, ...]] = (
    "Package / Capability",
    "Status",
    "Version / Upgrade Path",
    "Size",
    "Summary",
)


class DependencyTreeModel(QAbstractItemModel):
    COL_NAME: Final[int] = 0
    COL_STATUS: Final[int] = 1
    COL_VERSION: Final[int] = 2
    COL_SIZE: Final[int] = 3
    COL_SUMMARY: Final[int] = 4
    COL_COUNT: Final[int] = 5

    queue_state_changed = pyqtSignal()
    fetch_dependencies_requested = pyqtSignal(str, object)

    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self.root_item = TreeItem("ROOT")
        # Name lookup remains for name-only dependency navigation. Mutating
        # actions and inspector synchronization use the full RPM identity map
        # below so multilib or install-only rows cannot collapse into one item.
        self._package_lookup: dict[str, TreeItem] = {}
        self._package_identity_lookup: dict[str, TreeItem] = {}
        self._name_arch_items: dict[str, list[TreeItem]] = {}
        self._package_name_counts: dict[str, int] = {}
        self._package_name_arch_counts: dict[str, int] = {}
        self._show_epoch: bool = _read_bool_setting(
            _settings.get_app_settings(), "show_epoch", False
        )

    def _item_from_index(self, index: QModelIndex) -> TreeItem | None:
        """Return the ``TreeItem`` for ``index`` only when it belongs to ``self``."""
        if (
            not index.isValid()
            or index.model() is not self
            or index.row() < 0
            or index.column() < 0
            or index.column() >= self.COL_COUNT
        ):
            return None
        ptr = index.internalPointer()
        return ptr if isinstance(ptr, TreeItem) else None

    def _is_attached(self, item: TreeItem) -> bool:
        """Return True if ``item`` is currently reachable under ``self.root_item``."""
        curr: TreeItem | None = item
        while curr is not None:
            parent = curr.parent_item
            if parent is None:
                return False
            if parent is self.root_item:
                row = curr.row()
                return (
                    0 <= row < len(self.root_item.child_items)
                    and self.root_item.child_items[row] is curr
                )
            curr = parent
        return False

    def _package_item_from_index(self, index: QModelIndex) -> TreeItem | None:
        """Return an attached top-level ``PackageInfo`` tree item, or ``None``."""
        item = self._item_from_index(index)
        if (
            item is None
            or item.is_dependency
            or item.parent_item is not self.root_item
            or not isinstance(item.payload, PackageInfo)
        ):
            return None
        row = item.row()
        if (
            row < 0
            or row >= len(self.root_item.child_items)
            or self.root_item.child_items[row] is not item
        ):
            return None
        return item

    def _emit_row_span(
        self,
        first_row: int | None,
        last_row: int,
        first_col: int,
        last_col: int,
        roles: list[int],
    ) -> None:
        """Emit one contiguous ``dataChanged`` signal for top-level rows."""
        if first_row is None or last_row < first_row:
            return
        row_count = self.root_item.child_count()
        if row_count <= 0 or first_row >= row_count:
            return
        clamped_last = min(last_row, row_count - 1)
        self.dataChanged.emit(
            self.index(first_row, first_col),
            self.index(clamped_last, last_col),
            roles,
        )

    def _deselect_other_queued_installs(
        self, item: TreeItem, name_arch: str
    ) -> list[int]:
        """Keep at most one ``QUEUED_INSTALL`` candidate per ``name_arch``."""
        extra_rows: list[int] = []
        for other in self._name_arch_items.get(name_arch, ()):
            if other is item or other.parent_item is not self.root_item:
                continue
            payload = other.payload
            if (
                isinstance(payload, PackageInfo)
                and payload.state == PackageState.QUEUED_INSTALL
            ):
                payload.state = PackageState.AVAILABLE
                _clear_queued_target(payload)
                other_row = other.row()
                if other_row >= 0:
                    extra_rows.append(other_row)
        return extra_rows

    @staticmethod
    def _can_expand_item(item: TreeItem) -> bool:
        """Single predicate controlling lazy expansion across Qt view hooks."""
        if item.dependencies_loaded or not item.name.strip():
            return False
        if item.is_dependency:
            return (
                isinstance(item.payload, DependencyNode)
                and not item.is_reverse_dep
                and not item.payload.is_cycle
                and item.payload.is_satisfied
                and item.depth() < MAX_DEPENDENCY_TREE_DEPTH
            )
        if isinstance(item.payload, PackageInfo):
            return bool(item.payload.has_dependencies)
        return False

    def _clear_indexes(self) -> None:
        self.root_item.clear_children()
        self._package_lookup.clear()
        self._package_identity_lookup.clear()
        self._name_arch_items.clear()
        self._package_name_counts.clear()
        self._package_name_arch_counts.clear()

    def set_show_epoch(self, show: bool) -> None:
        """Toggles epoch display and refreshes the version column instantly."""
        enabled = bool(show)
        if self._show_epoch != enabled:
            self._show_epoch = enabled
            row_count = self.root_item.child_count()
            if row_count > 0:
                self._emit_row_span(
                    0,
                    row_count - 1,
                    self.COL_VERSION,
                    self.COL_VERSION,
                    [Qt.ItemDataRole.DisplayRole],
                )

    def clear(self) -> None:
        self.beginResetModel()
        try:
            self._clear_indexes()
        finally:
            self.endResetModel()

    def set_packages(self, packages: Iterable[PackageInfo]) -> None:
        # Materialize before beginResetModel() so a failing caller iterator
        # never wipes existing rows or leaves a reset bracket unbalanced.
        pkg_list = list(packages)
        self.beginResetModel()
        try:
            self._clear_indexes()
            for pkg in pkg_list:
                self._package_name_counts[pkg.name] = (
                    self._package_name_counts.get(pkg.name, 0) + 1
                )
                self._package_name_arch_counts[pkg.name_arch] = (
                    self._package_name_arch_counts.get(pkg.name_arch, 0) + 1
                )

            for idx, pkg in enumerate(pkg_list):
                item = TreeItem(
                    data_payload=pkg,
                    parent=self.root_item,
                    is_dependency=False,
                    row=idx,
                )
                self.root_item.child_items.append(item)
                self._package_lookup[pkg.name] = item
                self._package_identity_lookup[pkg.full_nevra] = item
                self._name_arch_items.setdefault(pkg.name_arch, []).append(item)
        finally:
            self.endResetModel()

    def item_for_package(
        self, package: PackageInfo, *, allow_name_arch_fallback: bool = False
    ) -> TreeItem | None:
        """Return the tree item for this concrete RPM record.

        A bare package name is not a stable identity: RPM permits multiple
        architectures and install-only versions under it. A name-and-arch
        fallback is useful only after a successful ordinary upgrade replaced
        the selected version during a database reload.
        """
        item = self._package_identity_lookup.get(package.full_nevra)
        if item is not None or not allow_name_arch_fallback:
            return item
        candidates = self._name_arch_items.get(package.name_arch)
        if candidates:
            return candidates[0]
        return None

    def update_orphans(self, orphan_nevras: AbstractSet[str] | Iterable[str]) -> None:
        """Update orphan flags from exact installed RPM identities in one batch."""
        targets = (
            orphan_nevras
            if isinstance(orphan_nevras, AbstractSet)
            else frozenset(orphan_nevras)
        )
        first_changed: int | None = None
        last_changed = -1
        for row_idx, item in enumerate(self.root_item.child_items):
            if isinstance(item.payload, PackageInfo):
                is_orphan = item.payload.full_nevra in targets
                if item.payload.is_orphan != is_orphan:
                    item.payload.is_orphan = is_orphan
                    if first_changed is None:
                        first_changed = row_idx
                    last_changed = row_idx

        self._emit_row_span(
            first_changed,
            last_changed,
            0,
            self.COL_COUNT - 1,
            [CustomUserRoles.IsOrphanRole, Qt.ItemDataRole.DisplayRole],
        )

    def update_user_installed(
        self, user_installed_nevras: AbstractSet[str] | Iterable[str]
    ) -> None:
        """Update user-installed flags from exact installed RPM identities."""
        targets = (
            user_installed_nevras
            if isinstance(user_installed_nevras, AbstractSet)
            else frozenset(user_installed_nevras)
        )
        first_changed: int | None = None
        last_changed = -1
        for row_idx, item in enumerate(self.root_item.child_items):
            if isinstance(item.payload, PackageInfo):
                is_user = item.payload.full_nevra in targets
                if item.payload.is_user_installed != is_user:
                    item.payload.is_user_installed = is_user
                    if first_changed is None:
                        first_changed = row_idx
                    last_changed = row_idx

        self._emit_row_span(
            first_changed,
            last_changed,
            0,
            self.COL_COUNT - 1,
            [CustomUserRoles.IsUserInstalledRole, Qt.ItemDataRole.DisplayRole],
        )

    def update_install_reasons(self, reason_map: Mapping[str, str]) -> None:
        """Update normalized DNF5 install reasons from exact installed RPM identities."""
        first_changed: int | None = None
        last_changed = -1
        for row_idx, item in enumerate(self.root_item.child_items):
            if isinstance(item.payload, PackageInfo):
                pkg = item.payload
                new_reason = reason_map.get(pkg.full_nevra, "")
                row_changed = False
                if pkg.install_reason != new_reason:
                    pkg.install_reason = new_reason
                    row_changed = True
                if new_reason:
                    is_user = new_reason in _USER_INSTALL_REASONS
                    if pkg.is_user_installed != is_user:
                        pkg.is_user_installed = is_user
                        row_changed = True
                if row_changed:
                    if first_changed is None:
                        first_changed = row_idx
                    last_changed = row_idx

        self._emit_row_span(
            first_changed,
            last_changed,
            0,
            self.COL_COUNT - 1,
            [
                CustomUserRoles.InstallReasonRole,
                CustomUserRoles.IsUserInstalledRole,
                Qt.ItemDataRole.DisplayRole,
            ],
        )

    def update_versionlocks(self, snapshot: Any) -> None:
        """Update versionlock flags and rule summaries from a parsed VersionlockSnapshot."""
        rules = getattr(snapshot, "rules", None) if snapshot is not None else ()
        empty_snapshot = snapshot is None or (rules is not None and not rules)

        first_changed: int | None = None
        last_changed = -1
        for row_idx, item in enumerate(self.root_item.child_items):
            if not isinstance(item.payload, PackageInfo):
                continue
            pkg = item.payload
            if empty_snapshot:
                locked = False
                summary = ""
            else:
                matching = snapshot.rules_for_package(pkg)
                if matching:
                    locked = bool(snapshot.is_package_locked(pkg))
                    summary = "; ".join(
                        f"{rule.name}: {rule.summary_text()}" for rule in matching
                    )
                else:
                    locked = False
                    summary = ""
            if pkg.is_versionlocked != locked or pkg.versionlock_summary != summary:
                pkg.is_versionlocked = locked
                pkg.versionlock_summary = summary
                if first_changed is None:
                    first_changed = row_idx
                last_changed = row_idx

        self._emit_row_span(
            first_changed,
            last_changed,
            0,
            self.COL_COUNT - 1,
            [
                CustomUserRoles.IsVersionlockedRole,
                Qt.ItemDataRole.DisplayRole,
                Qt.ItemDataRole.ToolTipRole,
            ],
        )

    def update_available_upgrades(
        self, updates_map: Mapping[str, AvailableUpdateInfo], replace: bool = False
    ) -> None:
        """Marks packages with available upgrades safely in a single batch."""
        if not replace and not updates_map:
            return
        first_changed: int | None = None
        last_changed = -1
        for row_idx, item in enumerate(self.root_item.child_items):
            if not isinstance(item.payload, PackageInfo):
                continue
            pkg = item.payload
            up_info = updates_map.get(pkg.name_arch)
            if up_info is not None:
                target_ver = up_info.full_version
                target_repo = up_info.repository
                is_sec = bool(up_info.is_security)
                adv_id = up_info.advisory_id
                adv_sev = up_info.advisory_severity
                if (
                    not pkg.has_update
                    or pkg.available_update_version != target_ver
                    or pkg.available_update_repo != target_repo
                    or pkg.is_security_update != is_sec
                    or pkg.advisory_id != adv_id
                    or pkg.advisory_severity != adv_sev
                ):
                    pkg.has_update = True
                    pkg.available_update_version = target_ver
                    pkg.available_update_repo = target_repo
                    pkg.is_security_update = is_sec
                    pkg.advisory_id = adv_id
                    pkg.advisory_severity = adv_sev
                    if first_changed is None:
                        first_changed = row_idx
                    last_changed = row_idx
            elif replace and (
                pkg.has_update
                or pkg.available_update_version
                or pkg.available_update_repo
                or pkg.is_security_update
                or pkg.advisory_id
                or pkg.advisory_severity
            ):
                pkg.has_update = False
                pkg.available_update_version = ""
                pkg.available_update_repo = ""
                pkg.is_security_update = False
                pkg.advisory_id = ""
                pkg.advisory_severity = ""
                if first_changed is None:
                    first_changed = row_idx
                last_changed = row_idx

        self._emit_row_span(
            first_changed,
            last_changed,
            0,
            self.COL_COUNT - 1,
            _AVAILABLE_UPGRADE_ROLES,
        )

    def queue_upgrade_packages(
        self,
        *,
        name_arches: Iterable[str] | None = None,
        advisory_targets: Mapping[str, tuple[Any, tuple[str, str, str], str]]
        | None = None,
        security_only: bool = False,
    ) -> tuple[int, int]:
        """Batch-queue matching installed packages for upgrade.

        Returns ``(newly_queued, already_queued)``.
        """
        target_set = (
            {s.strip() for s in name_arches if s and s.strip()}
            if name_arches is not None
            else (set(advisory_targets) if advisory_targets is not None else None)
        )
        if target_set is not None and not target_set:
            return 0, 0

        newly_queued = 0
        already_queued = 0
        first_changed: int | None = None
        last_changed = -1

        for row_idx, item in enumerate(self.root_item.child_items):
            if not isinstance(item.payload, PackageInfo):
                continue
            pkg = item.payload
            if security_only and not (pkg.has_update and pkg.is_security_update):
                continue
            if (
                target_set is not None
                and pkg.name_arch not in target_set
                and pkg.name not in target_set
            ):
                continue

            row_changed = False
            if advisory_targets is not None:
                target_entry = advisory_targets.get(pkg.name_arch)
                if target_entry is None:
                    target_entry = advisory_targets.get(pkg.name)
                if target_entry is not None:
                    adv, adv_evr, adv_display_ver = target_entry
                    if (
                        not pkg.has_update
                        and compare_rpm_evr(pkg.evr_tuple, adv_evr) >= 0
                    ):
                        continue
                    if not pkg.has_update:
                        pkg.has_update = True
                        row_changed = True
                    if not pkg.available_update_version and adv_display_ver:
                        pkg.available_update_version = adv_display_ver
                        row_changed = True
                    if not pkg.is_security_update:
                        pkg.is_security_update = True
                        row_changed = True
                    if not pkg.advisory_id and adv.advisory_id:
                        pkg.advisory_id = adv.advisory_id
                        row_changed = True
                    sev = adv.severity.strip()
                    if not pkg.advisory_severity and sev:
                        pkg.advisory_severity = sev
                        row_changed = True

            if pkg.state == PackageState.QUEUED_UPGRADE:
                already_queued += 1
            elif pkg.state == PackageState.INSTALLED:
                pkg.state = PackageState.QUEUED_UPGRADE
                _clear_queued_target(pkg)
                newly_queued += 1
                row_changed = True

            if row_changed:
                if first_changed is None:
                    first_changed = row_idx
                last_changed = row_idx

        if first_changed is not None:
            self._emit_row_span(
                first_changed,
                last_changed,
                0,
                self.COL_COUNT - 1,
                _UPGRADE_QUEUE_ROLES,
            )
            if newly_queued > 0:
                self.queue_state_changed.emit()
        return newly_queued, already_queued

    def hasChildren(self, parent: QModelIndex | None = None) -> bool:
        if parent is None or not parent.isValid():
            return self.root_item.child_count() > 0
        if parent.model() is not self or parent.column() > 0:
            return False

        item = self._item_from_index(parent)
        if item is None:
            return False
        if item.child_count() > 0:
            return True
        return self._can_expand_item(item)

    def canFetchMore(self, parent: QModelIndex) -> bool:
        if not parent.isValid() or parent.model() is not self or parent.column() > 0:
            return False

        item = self._item_from_index(parent)
        if item is None or item.is_loading_dependencies:
            return False
        return self._can_expand_item(item)

    def fetchMore(self, parent: QModelIndex) -> None:
        if not parent.isValid() or parent.model() is not self or parent.column() > 0:
            return

        item = self._item_from_index(parent)
        if item is None or item.is_loading_dependencies:
            return
        if not self._can_expand_item(item):
            return

        item.is_loading_dependencies = True
        pindex = QPersistentModelIndex(parent)
        self.fetch_dependencies_requested.emit(item.name, pindex)

    def _populate_dependency_subtree(
        self,
        parent_item: TreeItem,
        dep_nodes: list[DependencyNode],
        *,
        parent_depth: int,
        active_ids: set[int],
    ) -> None:
        """Populate nested ``DependencyNode.sub_dependencies`` with depth/cycle guards."""
        child_depth = parent_depth + 1
        for dep in dep_nodes:
            node_id = id(dep)
            if node_id in active_ids:
                continue
            child = TreeItem(
                data_payload=dep,
                parent=parent_item,
                is_dependency=True,
                is_reverse_dep=dep.is_reverse,
            )
            parent_item.append_child(child)
            if child_depth >= MAX_DEPENDENCY_TREE_DEPTH:
                child.dependencies_loaded = True
                continue
            if dep.sub_dependencies:
                child.dependencies_loaded = True
                active_ids.add(node_id)
                try:
                    self._populate_dependency_subtree(
                        child,
                        dep.sub_dependencies,
                        parent_depth=child_depth,
                        active_ids=active_ids,
                    )
                finally:
                    active_ids.discard(node_id)

    @pyqtSlot(str, list, object)
    def attach_dependencies(
        self,
        pkg_name: str,
        dependencies: list[DependencyNode],
        target_index: QPersistentModelIndex | None = None,
    ) -> None:
        parent_item: TreeItem | None = None

        if target_index is not None:
            # An explicit persistent index identifies the exact tree instance
            # that requested this asynchronous lookup. Never fall back by name
            # if a model reset invalidated it; that would attach stale data to a
            # freshly reloaded package with the same name.
            if not target_index.isValid() or target_index.model() is not self:
                return
            parent_item = self._item_from_index(QModelIndex(target_index))
        else:
            parent_item = self._package_lookup.get(pkg_name)

        if parent_item is None or not self._is_attached(parent_item):
            return
        parent_row = parent_item.row()
        if parent_row < 0:
            return
        # Only column 0 holds children under Qt's tree-model contract.
        parent_index = self.createIndex(parent_row, 0, parent_item)
        dep_list = list(dependencies)

        if parent_item.child_count() > 0:
            self.beginRemoveRows(parent_index, 0, parent_item.child_count() - 1)
            try:
                parent_item.clear_children()
            finally:
                self.endRemoveRows()
            # Re-verify attachment in case a rowsRemoved slot reset the model.
            if not self._is_attached(parent_item):
                return
            parent_row = parent_item.row()
            if parent_row < 0:
                return
            parent_index = self.createIndex(parent_row, 0, parent_item)

        parent_item.dependencies_loaded = True
        parent_item.is_loading_dependencies = False
        parent_depth = parent_item.depth()

        if not dep_list:
            if isinstance(parent_item.payload, PackageInfo):
                parent_item.payload.has_dependencies = False
            self.dataChanged.emit(parent_index, parent_index)
            return

        if parent_depth >= MAX_DEPENDENCY_TREE_DEPTH:
            self.dataChanged.emit(parent_index, parent_index)
            return

        if isinstance(parent_item.payload, PackageInfo):
            parent_item.payload.has_dependencies = True

        self.beginInsertRows(parent_index, 0, len(dep_list) - 1)
        try:
            self._populate_dependency_subtree(
                parent_item,
                dep_list,
                parent_depth=parent_depth,
                active_ids=set(),
            )
        finally:
            self.endInsertRows()

    def set_packages_queue_state_batch(
        self,
        indexes: Iterable[QModelIndex],
        target_state: PackageState,
        *,
        allowed_from: frozenset[PackageState] | None = None,
    ) -> int:
        """Apply ``target_state`` across many top-level package indexes in one signal."""
        updated = 0
        min_row: int | None = None
        max_row = -1
        seen_rows: set[int] = set()

        for index in indexes:
            item = self._package_item_from_index(index)
            if item is None:
                continue
            row = item.row()
            if row in seen_rows:
                continue
            seen_rows.add(row)
            pkg = item.payload
            if not isinstance(pkg, PackageInfo):
                continue
            if allowed_from is not None and pkg.state not in allowed_from:
                continue
            if pkg.state == target_state:
                continue
            pkg.state = target_state
            if target_state == PackageState.QUEUED_INSTALL:
                (
                    pkg.queued_target_spec,
                    pkg.queued_target_version,
                    pkg.queued_target_repo,
                ) = self._candidate_install_target(pkg)
                for other_row in self._deselect_other_queued_installs(
                    item, pkg.name_arch
                ):
                    min_row = other_row if min_row is None else min(min_row, other_row)
                    max_row = max(max_row, other_row)
            else:
                _clear_queued_target(pkg)
            updated += 1
            min_row = row if min_row is None else min(min_row, row)
            max_row = max(max_row, row)

        if updated > 0 and min_row is not None:
            self._emit_row_span(
                min_row, max_row, 0, self.COL_COUNT - 1, _QUEUE_CHANGE_ROLES
            )
            self.queue_state_changed.emit()
        return updated

    @pyqtSlot(str, list)
    def attach_reverse_dependencies(
        self, root_pkg_name: str, reverse_deps: list[DependencyNode]
    ) -> None:
        self.attach_dependencies(root_pkg_name, reverse_deps, None)

    def reset_loading_state(self, root_pkg_name: str) -> None:
        """Clear the loading flag for top-level package row(s) matching ``root_pkg_name``."""
        count = self._package_name_counts.get(root_pkg_name, 0)
        if count <= 0:
            return
        if count == 1:
            parent_item = self._package_lookup.get(root_pkg_name)
            if parent_item is not None:
                parent_item.is_loading_dependencies = False
            return
        for item in self.root_item.child_items:
            if (
                isinstance(item.payload, PackageInfo)
                and item.payload.name == root_pkg_name
            ):
                item.is_loading_dependencies = False

    @staticmethod
    def _candidate_install_target(pkg: PackageInfo) -> tuple[str, str, str]:
        """Return (spec, version, repo) for a concrete remote install candidate.

        Remote search rows may represent a specific repository/version. Pinning the
        queued install target preserves that selection instead of collapsing back to
        a name+arch selector that lets DNF choose an arbitrary repository.
        """
        full_nevra = pkg.full_nevra.strip()
        if not full_nevra or full_nevra == pkg.name_arch:
            return ("", "", "")
        repo = pkg.repository.strip()
        if not repo or repo.casefold() in _GENERIC_REMOTE_REPOS:
            repo = ""
        return (full_nevra, pkg.evr, repo)

    def reset_loading_state_for_index(
        self, target_index: QPersistentModelIndex
    ) -> None:
        """Clear only the exact asynchronous dependency request's loading flag."""
        if not target_index.isValid() or target_index.model() is not self:
            return
        item = self._item_from_index(QModelIndex(target_index))
        if item is not None:
            item.is_loading_dependencies = False

    def toggle_queue_state(self, index: QModelIndex) -> None:
        item = self._package_item_from_index(index)
        if item is None or not isinstance(item.payload, PackageInfo):
            return

        pkg = item.payload
        current_state = pkg.state
        if current_state in QUEUED_INSTALLED_STATES:
            pkg.state = PackageState.INSTALLED
            _clear_queued_target(pkg)
        elif current_state == PackageState.INSTALLED:
            pkg.state = (
                PackageState.QUEUED_UPGRADE
                if pkg.has_update
                else PackageState.QUEUED_REMOVE
            )
            _clear_queued_target(pkg)
        elif current_state == PackageState.AVAILABLE:
            pkg.state = PackageState.QUEUED_INSTALL
            (
                pkg.queued_target_spec,
                pkg.queued_target_version,
                pkg.queued_target_repo,
            ) = self._candidate_install_target(pkg)
        elif current_state == PackageState.QUEUED_INSTALL:
            pkg.state = PackageState.AVAILABLE
            _clear_queued_target(pkg)
        else:
            return

        extra_rows = (
            self._deselect_other_queued_installs(item, pkg.name_arch)
            if pkg.state == PackageState.QUEUED_INSTALL
            else []
        )
        row = item.row()
        min_row = min((row, *extra_rows))
        max_row = max((row, *extra_rows))
        self._emit_row_span(
            min_row, max_row, 0, self.COL_COUNT - 1, _QUEUE_CHANGE_ROLES
        )
        self.queue_state_changed.emit()

    def set_package_queue_state(
        self,
        index: QModelIndex,
        target_state: PackageState,
        *,
        target_spec: str = "",
        target_version: str = "",
        target_repo: str = "",
    ) -> bool:
        """Explicitly set one package row's queued state and optional target."""
        item = self._package_item_from_index(index)
        if item is None or not isinstance(item.payload, PackageInfo):
            return False

        pkg = item.payload
        row_changed = (
            pkg.state != target_state
            or pkg.queued_target_spec != target_spec
            or pkg.queued_target_version != target_version
            or pkg.queued_target_repo != target_repo
        )
        extra_rows = (
            self._deselect_other_queued_installs(item, pkg.name_arch)
            if target_state == PackageState.QUEUED_INSTALL
            else []
        )
        if not row_changed and not extra_rows:
            return False

        pkg.state = target_state
        pkg.queued_target_spec = target_spec
        pkg.queued_target_version = target_version
        pkg.queued_target_repo = target_repo

        row = item.row()
        changed_rows = [row, *extra_rows] if row_changed else extra_rows
        self._emit_row_span(
            min(changed_rows),
            max(changed_rows),
            0,
            self.COL_COUNT - 1,
            _QUEUE_CHANGE_ROLES,
        )
        self.queue_state_changed.emit()
        return True

    def merge_remote_packages(self, remote_packages: Iterable[PackageInfo]) -> int:
        """
        Merges uninstalled remote repository packages into the root tree on demand.
        Skips candidates whose name-and-architecture is already represented by an
        installed/queued-local row, exact NEVRA duplicates, and same-repository
        alternatives when that repository already has a remote candidate row for
        the name+arch. Distinct repositories for the same name+arch are preserved
        so the user can select a specific repository and version during install.
        """
        available_name_arch_repos: set[tuple[str, str]] = set()
        installed_name_arches: set[str] = set()
        known_full_nevras: set[str] = set(self._package_identity_lookup.keys())
        known_names: set[str] = set(self._package_lookup.keys())
        for item in self.root_item.child_items:
            payload = item.payload
            if not isinstance(payload, PackageInfo):
                continue
            if (
                payload.state == PackageState.INSTALLED
                or payload.state in QUEUED_INSTALLED_STATES
            ):
                installed_name_arches.add(payload.name_arch)
            else:
                repo_key = payload.repository.strip().casefold()
                available_name_arch_repos.add((payload.name_arch, repo_key))

        new_items: list[PackageInfo] = []
        for pkg in remote_packages:
            if not pkg.name.strip():
                continue
            # Remote query records normally carry an architecture. Treat an
            # incomplete record conservatively as name-only rather than adding
            # a second, ambiguous row beside an installed package or sibling.
            if not pkg.arch and pkg.name in known_names:
                continue
            if pkg.name_arch in installed_name_arches:
                continue
            # Avoid colliding with the full_nevra identity map when the same
            # concrete NEVRA is already represented (e.g. a mirror repo).
            if pkg.full_nevra in known_full_nevras:
                continue
            # One remote candidate row per (name_arch, repository). The
            # Versions dialog handles selection among multiple versions within
            # the same repository.
            repo_key = pkg.repository.strip().casefold()
            if (pkg.name_arch, repo_key) in available_name_arch_repos:
                continue
            new_items.append(pkg)
            available_name_arch_repos.add((pkg.name_arch, repo_key))
            known_full_nevras.add(pkg.full_nevra)
            known_names.add(pkg.name)

        if not new_items:
            return 0

        start_row = self.root_item.child_count()
        disambiguated_names: set[str] = set()
        disambiguated_name_arches: set[str] = set()

        self.beginInsertRows(QModelIndex(), start_row, start_row + len(new_items) - 1)
        try:
            for offset, pkg in enumerate(new_items):
                item = TreeItem(
                    data_payload=pkg,
                    parent=self.root_item,
                    is_dependency=False,
                    row=start_row + offset,
                )
                self.root_item.child_items.append(item)
                # Preserve an installed/name navigation target when a search adds
                # an alternate remote architecture under the same package name.
                self._package_lookup.setdefault(pkg.name, item)
                self._package_identity_lookup[pkg.full_nevra] = item
                self._name_arch_items.setdefault(pkg.name_arch, []).append(item)

                prev_name_count = self._package_name_counts.get(pkg.name, 0)
                if prev_name_count == 1:
                    disambiguated_names.add(pkg.name)
                self._package_name_counts[pkg.name] = prev_name_count + 1

                prev_na_count = self._package_name_arch_counts.get(pkg.name_arch, 0)
                if prev_na_count == 1:
                    disambiguated_name_arches.add(pkg.name_arch)
                self._package_name_arch_counts[pkg.name_arch] = prev_na_count + 1
        finally:
            self.endInsertRows()

        if start_row > 0 and (disambiguated_names or disambiguated_name_arches):
            first_changed: int | None = None
            last_changed = -1
            for row_idx in range(min(start_row, self.root_item.child_count())):
                payload = self.root_item.child_items[row_idx].payload
                if isinstance(payload, PackageInfo) and (
                    payload.name in disambiguated_names
                    or payload.name_arch in disambiguated_name_arches
                ):
                    if first_changed is None:
                        first_changed = row_idx
                    last_changed = row_idx
            self._emit_row_span(
                first_changed,
                last_changed,
                self.COL_NAME,
                self.COL_NAME,
                [Qt.ItemDataRole.DisplayRole],
            )
        return len(new_items)

    def clear_all_queued(self) -> None:
        """Discards all staged changes in a single batch."""
        first_changed: int | None = None
        last_changed = -1
        for row_idx, item in enumerate(self.root_item.child_items):
            payload = item.payload
            if not isinstance(payload, PackageInfo):
                continue
            if payload.state in QUEUED_INSTALLED_STATES:
                payload.state = PackageState.INSTALLED
                _clear_queued_target(payload)
            elif payload.state == PackageState.QUEUED_INSTALL:
                payload.state = PackageState.AVAILABLE
                _clear_queued_target(payload)
            else:
                continue
            if first_changed is None:
                first_changed = row_idx
            last_changed = row_idx

        if first_changed is not None:
            self._emit_row_span(
                first_changed,
                last_changed,
                0,
                self.COL_COUNT - 1,
                _QUEUE_CHANGE_ROLES,
            )
            self.queue_state_changed.emit()

    def get_queued_transaction_specs(self) -> QueuedTransactionSpecs:
        """Return exact DNF selectors for every staged action bucket."""
        installs: list[str] = []
        removals: list[str] = []
        upgrades: list[str] = []
        reinstalls: list[str] = []
        downgrades: list[str] = []
        distro_syncs: list[str] = []
        install_repo_ids: dict[str, tuple[str, ...]] = {}
        upgrade_repo_ids: dict[str, tuple[str, ...]] = {}
        distro_sync_repo_ids: dict[str, tuple[str, ...]] = {}

        for item in self.root_item.child_items:
            payload = item.payload
            if not isinstance(payload, PackageInfo):
                continue
            state = payload.state
            target_repo = payload.queued_target_repo.strip()
            if state == PackageState.QUEUED_INSTALL:
                spec = payload.transaction_spec
                installs.append(spec)
                if target_repo:
                    install_repo_ids[spec] = (target_repo,)
            elif state == PackageState.QUEUED_REMOVE:
                removals.append(payload.transaction_spec)
            elif state == PackageState.QUEUED_UPGRADE:
                spec = payload.transaction_spec
                upgrades.append(spec)
                if target_repo:
                    upgrade_repo_ids[spec] = (target_repo,)
            elif state == PackageState.QUEUED_REINSTALL:
                reinstalls.append(payload.transaction_spec)
            elif state == PackageState.QUEUED_DOWNGRADE:
                downgrades.append(payload.transaction_spec)
            elif state == PackageState.QUEUED_DISTRO_SYNC:
                spec = payload.transaction_spec
                distro_syncs.append(spec)
                if target_repo:
                    distro_sync_repo_ids[spec] = (target_repo,)

        return QueuedTransactionSpecs(
            installs=tuple(installs),
            removals=tuple(removals),
            upgrades=tuple(upgrades),
            reinstalls=tuple(reinstalls),
            downgrades=tuple(downgrades),
            distro_syncs=tuple(distro_syncs),
            install_repo_ids=MappingProxyType(install_repo_ids),
            upgrade_repo_ids=MappingProxyType(upgrade_repo_ids),
            distro_sync_repo_ids=MappingProxyType(distro_sync_repo_ids),
        )

    def get_queued_packages(self) -> tuple[list[str], list[str], list[str]]:
        """Return exact DNF selectors staged for install, removal, and upgrade.

        Removal uses the selected record's full NEVRA. Install and upgrade use
        name-and-architecture selectors so DNF may choose the appropriate
        repository version without affecting another installed architecture.
        """
        specs = self.get_queued_transaction_specs()
        return list(specs.installs), list(specs.removals), list(specs.upgrades)

    def queued_removal_packages(self) -> list[PackageInfo]:
        """Return selected removal records for post-transaction cache cleanup."""
        return [
            item.payload
            for item in self.root_item.child_items
            if isinstance(item.payload, PackageInfo)
            and item.payload.state == PackageState.QUEUED_REMOVE
        ]

    def rowCount(self, parent: QModelIndex | None = None) -> int:
        if parent is None or not parent.isValid():
            return self.root_item.child_count()
        if parent.model() is not self or parent.column() > 0:
            return 0
        parent_item = self._item_from_index(parent)
        return parent_item.child_count() if parent_item is not None else 0

    def columnCount(self, parent: QModelIndex | None = None) -> int:
        if parent is not None and parent.isValid() and parent.model() is not self:
            return 0
        return self.COL_COUNT

    def retranslate(self) -> None:
        """Refresh translated headers, cells, tooltips, and loaded dep rows."""
        self.headerDataChanged.emit(Qt.Orientation.Horizontal, 0, self.COL_COUNT - 1)
        row_count = self.root_item.child_count()
        if row_count <= 0:
            return
        self.dataChanged.emit(
            self.index(0, self.COL_NAME),
            self.index(row_count - 1, self.COL_SIZE),
            [Qt.ItemDataRole.DisplayRole, Qt.ItemDataRole.ToolTipRole],
        )
        # Refresh loaded dependency subtrees whose status/summary use tr().
        stack: list[TreeItem] = [
            item for item in self.root_item.child_items if item.child_items
        ]
        while stack:
            parent_item = stack.pop()
            if not parent_item.child_items or not self._is_attached(parent_item):
                continue
            parent_row = parent_item.row()
            if parent_row < 0:
                continue
            parent_index = self.createIndex(parent_row, 0, parent_item)
            self.dataChanged.emit(
                self.index(0, self.COL_STATUS, parent_index),
                self.index(
                    len(parent_item.child_items) - 1, self.COL_SUMMARY, parent_index
                ),
                [Qt.ItemDataRole.DisplayRole],
            )
            stack.extend(
                child for child in parent_item.child_items if child.child_items
            )

    def headerData(
        self,
        section: int,
        orientation: Qt.Orientation,
        role: int = Qt.ItemDataRole.DisplayRole,
    ) -> Any:
        if (
            orientation == Qt.Orientation.Horizontal
            and role == Qt.ItemDataRole.DisplayRole
            and 0 <= section < len(COLUMN_HEADERS)
        ):
            # Translated per call rather than stored translated: the model
            # outlives a language change, and a view asks for the header as it
            # paints.
            return tr(COLUMN_HEADERS[section])
        return None

    def index(
        self, row: int, column: int, parent: QModelIndex | None = None
    ) -> QModelIndex:
        if parent is None:
            parent = QModelIndex()
        if parent.isValid() and (parent.model() is not self or parent.column() > 0):
            return QModelIndex()
        if not self.hasIndex(row, column, parent):
            return QModelIndex()

        parent_item = (
            self.root_item if not parent.isValid() else self._item_from_index(parent)
        )
        if parent_item is None:
            return QModelIndex()

        child_item = parent_item.child(row)
        if child_item is not None:
            return self.createIndex(row, column, child_item)
        return QModelIndex()

    def parent(self, index: QModelIndex | None = None) -> Any:
        if index is None:
            return super().parent()
        child_item = self._item_from_index(index)
        if child_item is None:
            return QModelIndex()

        parent_item = child_item.parent_item
        if parent_item is None or parent_item is self.root_item:
            return QModelIndex()

        parent_row = parent_item.row()
        if parent_row < 0:
            return QModelIndex()
        return self.createIndex(parent_row, 0, parent_item)

    def flags(self, index: QModelIndex) -> Qt.ItemFlag:
        if self._item_from_index(index) is None:
            return Qt.ItemFlag.NoItemFlags
        return Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable

    def _display_data(self, item: TreeItem, col: int) -> Any:
        if col == self.COL_NAME:
            if (
                isinstance(item.payload, PackageInfo)
                and self._package_name_counts.get(item.payload.name, 0) > 1
            ):
                if self._package_name_arch_counts.get(item.payload.name_arch, 0) > 1:
                    return item.payload.full_nevra
                return item.payload.name_arch
            return item.name
        if col == self.COL_STATUS:
            if item.is_reverse_dep:
                return tr("Required By")
            if (
                isinstance(item.payload, PackageInfo)
                and item.payload.has_update
                and item.payload.state == PackageState.INSTALLED
            ):
                return tr("Update")
            # These labels are painted inside a fixed-width status pill and
            # are upper-cased by the delegate. Keep them short enough that
            # the default column never elides them ("MISSING DEP" and
            # "TO UPGRADE" are the widest at the default font).
            return tr(STATUS_LABELS.get(item.state, "Unknown"))
        if col == self.COL_VERSION:
            if not isinstance(item.payload, PackageInfo):
                return item.version
            pkg = item.payload
            curr_v = pkg.format_version(self._show_epoch)
            if pkg.state == PackageState.QUEUED_INSTALL and pkg.queued_target_version:
                return _format_version_with_epoch(
                    pkg.queued_target_version, self._show_epoch
                )
            target_v = ""
            if (
                pkg.state in _TARGETED_INSTALLED_QUEUE_STATES
                and pkg.queued_target_version
            ):
                target_v = pkg.queued_target_version
            elif pkg.has_update and pkg.available_update_version:
                target_v = pkg.available_update_version
            if target_v:
                formatted_target = _format_version_with_epoch(
                    target_v, self._show_epoch
                )
                if formatted_target != curr_v:
                    return f"{curr_v} -> {formatted_target}"
            return curr_v
        if col == self.COL_SIZE:
            return item.size_str
        if col == self.COL_SUMMARY:
            return item.summary
        return None

    def _tooltip_data(self, item: TreeItem, col: int) -> str | None:
        pkg = item.payload
        if not isinstance(pkg, PackageInfo):
            return None
        has_security_update = bool(pkg.has_update and pkg.is_security_update)
        if col == self.COL_NAME and pkg.is_versionlocked and not has_security_update:
            summary = pkg.versionlock_summary.strip()
            if summary:
                return tr("Versionlocked (DNF5): {rules}").format(rules=summary)
            return tr("Versionlocked (DNF5 /etc/dnf/versionlock.toml)")
        if col in (self.COL_NAME, self.COL_STATUS) and has_security_update:
            sev_raw = pkg.advisory_severity.strip()
            adv_id = pkg.advisory_id.strip()
            if sev_raw and sev_raw.casefold() != "none" and adv_id:
                return tr("Security update ({severity}): {advisory_id}").format(
                    severity=severity_message(sev_raw),
                    advisory_id=adv_id,
                )
            if adv_id:
                return tr("Security update: {advisory_id}").format(advisory_id=adv_id)
            return tr("Security update")
        if (
            col in (self.COL_NAME, self.COL_VERSION, self.COL_STATUS)
            and pkg.state == PackageState.QUEUED_INSTALL
            and (pkg.queued_target_spec or pkg.queued_target_repo)
        ):
            repo_name = pkg.queued_target_repo or pkg.repository or tr("Unknown")
            return tr("Queued build: {spec} (from {repo})").format(
                spec=pkg.transaction_spec,
                repo=repo_name,
            )
        return None

    def data(self, index: QModelIndex, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        item = self._item_from_index(index)
        if item is None:
            return None

        col = index.column()
        if role == Qt.ItemDataRole.DisplayRole:
            return self._display_data(item, col)
        if role == Qt.ItemDataRole.ToolTipRole:
            return self._tooltip_data(item, col)
        if role == CustomUserRoles.PackageStateRole:
            return item.state
        if role == CustomUserRoles.IsDependencyRole:
            return item.is_dependency
        if role == CustomUserRoles.IsReverseDepRole:
            return item.is_reverse_dep
        if role == CustomUserRoles.PackageInfoRole:
            return item.payload if isinstance(item.payload, PackageInfo) else None
        if role == CustomUserRoles.DependencyNodeRole:
            return item.payload if isinstance(item.payload, DependencyNode) else None

        attr_spec = _PAYLOAD_ROLE_ATTRS.get(role)
        if attr_spec is not None:
            attr_name, default = attr_spec
            return getattr(item.payload, attr_name, default)
        return None


__all__ = (
    "COLUMN_HEADERS",
    "MAINTENANCE_CATEGORIES",
    "MAX_DEPENDENCY_TREE_DEPTH",
    "NATURAL_VERSION_SPLIT_PATTERN",
    "QUEUED_INSTALLED_STATES",
    "SIZE_CONSTRAINT_PATTERN",
    "STATUS_EXTRA_LABELS",
    "STATUS_LABELS",
    "AvailableUpdateInfo",
    "CustomUserRoles",
    "DependencyNode",
    "DependencyTreeModel",
    "PackageFilterProxyModel",
    "PackageInfo",
    "PackageState",
    "QueuedTransactionSpecs",
    "SearchToken",
    "TreeItem",
    "query_has_explicit_category_filter",
)
