# dendro/core/package_filter_model.py
"""Filter and natural-sorting proxy model for Dendro's package tree."""

from __future__ import annotations

import fnmatch
import math
import re
from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Final, cast

from PyQt6.QtCore import QModelIndex, QObject, QSortFilterProxyModel, Qt

from dendro.core.package_types import PackageInfo, PackageState
from dendro.core.taxonomy import category_matches, category_spec

if TYPE_CHECKING:
    from dendro.core.models import CustomUserRoles, DependencyTreeModel, TreeItem

# Precompiled regular expressions for sorting and size parsing.
# Anchors use \A/\Z (not ^/$) and re.ASCII so trailing newlines and non-ASCII
# Unicode digits (e.g. Arabic-Indic digits or superscripts) cannot slip through.
SIZE_CONSTRAINT_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"\A([><]=?|=)\s*([0-9]+(?:\.[0-9]+)?)\s*([kmgtp]?b?)\Z",
    re.ASCII,
)
NATURAL_VERSION_SPLIT_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"([0-9]+)",
    re.ASCII,
)
MAINTENANCE_CATEGORIES: Final[frozenset[str]] = frozenset(
    {"queued", "updates_available", "orphans"}
)

#: Queued states representing already-installed packages staged for mutation.
QUEUED_INSTALLED_STATES: Final[frozenset[PackageState]] = frozenset(
    {
        PackageState.QUEUED_REMOVE,
        PackageState.QUEUED_UPGRADE,
        PackageState.QUEUED_REINSTALL,
        PackageState.QUEUED_DOWNGRADE,
        PackageState.QUEUED_DISTRO_SYNC,
    }
)
#: All package states representing a staged transaction action.
QUEUED_STATES: Final[frozenset[PackageState]] = QUEUED_INSTALLED_STATES | frozenset(
    {PackageState.QUEUED_INSTALL}
)
#: Package states whose underlying RPM is currently installed on the system.
INSTALLED_STATES: Final[frozenset[PackageState]] = QUEUED_INSTALLED_STATES | frozenset(
    {PackageState.INSTALLED}
)

_MAX_SIZE_INT_DIGITS: Final[int] = 30
_MAX_SIZE_FRAC_DIGITS: Final[int] = 20
_MAX_REMOTE_QUERY_CACHE_ENTRIES: Final[int] = 64

_SIZE_UNIT_MULTIPLIERS: Final[Mapping[str, int]] = MappingProxyType(
    {
        "": 1,
        "b": 1,
        "k": 1024,
        "kb": 1024,
        "m": 1024**2,
        "mb": 1024**2,
        "g": 1024**3,
        "gb": 1024**3,
        "t": 1024**4,
        "tb": 1024**4,
        "p": 1024**5,
        "pb": 1024**5,
    }
)

_CATEGORY_FILTER_KEYS: Final[frozenset[str]] = frozenset(
    {"cat", "category", "sub", "subcategory", "pillar", "parent"}
)
_TYPE_GUI_VALUES: Final[frozenset[str]] = frozenset({"gui", "desktop", "app"})
_TYPE_CLI_VALUES: Final[frozenset[str]] = frozenset({"cli", "terminal", "tool"})
_TYPE_SERVICE_VALUES: Final[frozenset[str]] = frozenset(
    {"service", "daemon", "systemd"}
)
_TYPE_LIB_VALUES: Final[frozenset[str]] = frozenset({"lib", "library"})

_STATUS_UPDATE_VALUES: Final[frozenset[str]] = frozenset(
    {"update", "upgradable", "upgrade"}
)
_STATUS_USER_VALUES: Final[frozenset[str]] = frozenset(
    {"user", "userinstalled", "manual"}
)
_STATUS_DEP_VALUES: Final[frozenset[str]] = frozenset({"dep", "dependency"})
_STATUS_AVAILABLE_VALUES: Final[frozenset[str]] = frozenset({"available", "remote"})
_STATUS_LOCKED_VALUES: Final[frozenset[str]] = frozenset({"locked", "versionlocked"})
_STATUS_LAYERED_ORIGINS: Final[frozenset[str]] = frozenset({"layered", "local"})
_DEP_INSTALL_REASONS: Final[frozenset[str]] = frozenset({"dependency", "weak"})

_SECURITY_TRUE_VALUES: Final[frozenset[str]] = frozenset({"yes", "true", "1", "only"})
_SECURITY_FALSE_VALUES: Final[frozenset[str]] = frozenset({"no", "false", "0"})
_VALID_SEVERITY_VALUES: Final[frozenset[str]] = frozenset(
    {"critical", "important", "high", "moderate", "medium", "low", "none"}
)
_SEVERITY_FILTER_ALIASES: Final[Mapping[str, str]] = MappingProxyType(
    {
        "medium": "moderate",
        "high": "important",
    }
)
_CAPABILITY_GLOB_CHARS: Final[tuple[str, ...]] = ("*", "?", "[")

_cached_tree_model_types: (
    tuple[type[DependencyTreeModel], type[CustomUserRoles], type[TreeItem]] | None
) = None


def _tree_model_types() -> tuple[
    type[DependencyTreeModel], type[CustomUserRoles], type[TreeItem]
]:
    """Resolve tree model classes on first use to prevent import-time cycles."""
    global _cached_tree_model_types
    cached = _cached_tree_model_types
    if cached is not None:
        return cached
    from dendro.core.models import CustomUserRoles, DependencyTreeModel, TreeItem

    cached = (DependencyTreeModel, CustomUserRoles, TreeItem)
    _cached_tree_model_types = cached
    return cached


def _coerce_size_bytes(value: Any) -> int:
    """Coerce a model size-role value to an integer without raising during sort."""
    if value is None or isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value) if math.isfinite(value) else 0
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return 0


def query_has_explicit_category_filter(search_term: str) -> bool:
    """Return True when ``search_term`` includes a non-empty category/pillar token."""
    for raw_token in search_term.strip().split():
        if ":" not in raw_token:
            continue
        key, value = raw_token.split(":", 1)
        if value and key.lower() in _CATEGORY_FILTER_KEYS:
            return True
    return False


@dataclass(frozen=True, slots=True)
class SearchToken:
    """One search expression pre-parsed once per user query."""

    key: str | None
    value: str
    normalized_value: str
    size_constraint: tuple[str, int] | None = None


def _matches_type_filter(pkg: PackageInfo, val_lower: str) -> bool:
    """Evaluate a ``type:`` / ``interface:`` search predicate against ``pkg``."""
    if val_lower in _TYPE_GUI_VALUES:
        return bool(pkg.is_desktop_app)
    if val_lower in _TYPE_CLI_VALUES:
        return bool(pkg.is_cli_tool)
    if val_lower in _TYPE_SERVICE_VALUES:
        return bool(pkg.is_systemd_service)
    if val_lower in _TYPE_LIB_VALUES:
        return bool(pkg.is_library or pkg.is_c_lib)
    if val_lower == "c_lib":
        return bool(pkg.is_c_lib)
    return False


def _matches_status_filter(pkg: PackageInfo, val_lower: str) -> bool:
    """Evaluate a ``status:`` search predicate against ``pkg``."""
    if val_lower in _STATUS_UPDATE_VALUES:
        return bool(pkg.has_update)
    if val_lower == "orphan":
        return bool(pkg.is_orphan)
    if val_lower in _STATUS_USER_VALUES:
        return bool(pkg.is_user_installed)
    if val_lower == "queued":
        return pkg.state in QUEUED_STATES
    if val_lower in _STATUS_AVAILABLE_VALUES:
        return pkg.state == PackageState.AVAILABLE
    if val_lower in _STATUS_LOCKED_VALUES:
        return bool(pkg.is_versionlocked)
    if val_lower == "layered":
        return pkg.ostree_origin in _STATUS_LAYERED_ORIGINS
    if val_lower == "override":
        return pkg.ostree_origin == "override"
    if val_lower == "base":
        return pkg.ostree_origin == "base"

    is_installed = pkg.state in INSTALLED_STATES
    if val_lower == "installed":
        return is_installed
    if val_lower == "weak":
        return is_installed and pkg.install_reason == "weak"
    if val_lower == "group":
        return is_installed and pkg.install_reason == "group"
    if val_lower in _STATUS_DEP_VALUES:
        if not is_installed:
            return False
        if pkg.install_reason:
            return pkg.install_reason in _DEP_INSTALL_REASONS
        return not pkg.is_user_installed and not pkg.ostree_origin
    return False


class PackageFilterProxyModel(QSortFilterProxyModel):
    MAINTENANCE_CATEGORIES: Final[frozenset[str]] = MAINTENANCE_CATEGORIES
    MAX_REMOTE_QUERY_CACHE_ENTRIES: Final[int] = _MAX_REMOTE_QUERY_CACHE_ENTRIES

    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self.setDynamicSortFilter(True)
        self.setFilterCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)
        self.setSortCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)
        self.setAutoAcceptChildRows(False)
        self._category: str = "user_apps"
        self._search_term: str = ""
        self._normalized_search_term: str = ""
        self._search_all_packages: bool = True
        # Splitting once per query avoids allocating/parsing the same tokens for
        # every visible tree row during filtering.
        self._search_tokens: tuple[SearchToken, ...] = ()
        # Remote whatprovides/whatrequires lookups can match files or virtual
        # capabilities absent from cached summaries; keep a bounded LRU of
        # authoritative remote query hits visible for their query.
        self._remote_query_matches: dict[str, set[str]] = {}

    def record_remote_query_matches(
        self, query: str, packages: Iterable[PackageInfo]
    ) -> None:
        """Remember ``name_arch`` keys matched remotely by ``query``."""
        norm = query.strip().casefold()
        if not norm:
            return
        matched = {pkg.name_arch for pkg in packages if pkg.name_arch}
        if not matched:
            return
        existing = self._remote_query_matches.get(norm)
        if existing is not None and matched <= existing:
            # Refresh LRU recency without forcing an unnecessary refilter.
            del self._remote_query_matches[norm]
            self._remote_query_matches[norm] = existing
            return
        with self._row_filter_change():
            if existing is None:
                entry = set(matched)
            else:
                existing.update(matched)
                del self._remote_query_matches[norm]
                entry = existing
            self._remote_query_matches[norm] = entry
            while len(self._remote_query_matches) > self.MAX_REMOTE_QUERY_CACHE_ENTRIES:
                oldest_key = next(iter(self._remote_query_matches))
                del self._remote_query_matches[oldest_key]

    def clear_remote_query_matches(self) -> None:
        """Discard cached remote query matches and refresh active filtering."""
        if not self._remote_query_matches:
            return
        with self._row_filter_change():
            self._remote_query_matches.clear()

    @property
    def category_filter(self) -> str:
        """Currently active sidebar/category identifier."""
        return self._category

    @property
    def search_query(self) -> str:
        """Currently active trimmed search bar query."""
        return self._search_term

    @property
    def search_all_packages(self) -> bool:
        """Whether searches on regular categories expand across all packages."""
        return self._search_all_packages

    def effective_search_scope_all(self) -> bool:
        """Return True when the active filter evaluates across all categories."""
        if not self._search_term:
            return self._category == "all"
        if self._category == "all":
            return True
        if self._category in self.MAINTENANCE_CATEGORIES:
            return False
        return self._search_all_packages

    def set_search_all_packages(self, search_all: bool) -> None:
        enabled = bool(search_all)
        if enabled == self._search_all_packages:
            return
        with self._row_filter_change():
            self._search_all_packages = enabled

    def _begin_row_filter_change(self) -> bool:
        # Qt 6.10+ pairs beginFilterChange() with endFilterChange(Direction.Rows);
        # keep the Qt < 6.10 invalidateFilter() fallback for older runtimes.
        if (
            hasattr(self, "beginFilterChange")
            and hasattr(self, "endFilterChange")
            and hasattr(QSortFilterProxyModel, "Direction")
        ):
            self.beginFilterChange()
            return True
        return False

    def _end_row_filter_change(self, scoped: bool) -> None:
        if scoped:
            direction_cls = getattr(QSortFilterProxyModel, "Direction", None)
            end_filter = getattr(self, "endFilterChange", None)
            if direction_cls is not None and callable(end_filter):
                end_filter(direction_cls.Rows)
                return
        self.invalidateFilter()

    @contextmanager
    def _row_filter_change(self) -> Iterator[None]:
        """Always pair begin/end filter-change notifications on row filters."""
        scoped = self._begin_row_filter_change()
        try:
            yield
        finally:
            self._end_row_filter_change(scoped)

    def refresh_filter(self) -> None:
        """Re-evaluate row filtering after source-model metadata changes."""
        with self._row_filter_change():
            pass

    def set_category_filter(self, category: str) -> None:
        normalized = category.strip().lower()
        if normalized == self._category:
            return
        with self._row_filter_change():
            self._category = normalized

    def set_search_query(self, search_term: str) -> None:
        normalized = search_term.strip()
        if normalized == self._search_term:
            return
        tokens = tuple(self._parse_search_token(token) for token in normalized.split())
        normalized_fold = normalized.casefold()
        with self._row_filter_change():
            self._search_term = normalized
            self._normalized_search_term = normalized_fold
            self._search_tokens = tokens

    def _parse_search_token(self, token: str) -> SearchToken:
        if ":" not in token:
            return SearchToken(None, token, token.lower())
        key, value = token.split(":", 1)
        normalized_key = key.lower()
        return SearchToken(
            normalized_key,
            value,
            value.lower(),
            self._parse_size_constraint(value) if normalized_key == "size" else None,
        )

    def _matches_category(self, pkg: PackageInfo) -> bool:
        """Use the same registry predicate as sidebar counts and search filters."""
        return category_matches(pkg, self._category)

    @staticmethod
    def _parse_size_constraint(val_str: str) -> tuple[str, int] | None:
        match = SIZE_CONSTRAINT_PATTERN.match(val_str.strip(" \t").lower())
        if not match:
            return None
        op, num_str, unit = match.groups()
        multiplier = _SIZE_UNIT_MULTIPLIERS.get(unit)
        if multiplier is None:
            return None

        int_part, _, frac_part = num_str.partition(".")
        int_digits = int_part.lstrip("0") or "0"
        # Reject absurdly large digit counts before integer conversion so user
        # input never hits Python's int-string limit or allocates huge ints.
        if len(int_digits) > _MAX_SIZE_INT_DIGITS:
            return None
        frac_digits = frac_part[:_MAX_SIZE_FRAC_DIGITS].rstrip("0")
        scale = 10 ** len(frac_digits)
        scaled_value = int(int_digits) * scale + (
            int(frac_digits) if frac_digits else 0
        )
        return op, (scaled_value * multiplier) // scale

    def _matches_capability_filter(
        self,
        root_pkg: PackageInfo,
        val_lower: str,
        *,
        kind: str,
        token_key: str = "",
    ) -> bool:
        """Match local/cached capabilities or authoritative remote query hits."""
        val_fold = val_lower.casefold()
        if not val_fold:
            return False

        name_arch = root_pkg.name_arch
        if name_arch:
            remote_hits = self._remote_query_matches.get(self._normalized_search_term)
            if remote_hits and name_arch in remote_hits:
                return True
            keyed_hits = self._remote_query_matches.get(f"{kind}:{val_fold}")
            if keyed_hits and name_arch in keyed_hits:
                return True
            if token_key and token_key != kind:
                alias_hits = self._remote_query_matches.get(f"{token_key}:{val_fold}")
                if alias_hits and name_arch in alias_hits:
                    return True

        use_glob = any(ch in val_fold for ch in _CAPABILITY_GLOB_CHARS)

        def _entry_matches(entry: str) -> bool:
            low = entry.strip().casefold()
            if not low:
                return False
            if use_glob:
                return fnmatch.fnmatchcase(low, val_fold) or fnmatch.fnmatchcase(
                    low.split(" ", 1)[0], val_fold
                )
            return val_fold in low

        if kind == "provides":
            if _entry_matches(root_pkg.name):
                return True
            if any(_entry_matches(cap) for cap in root_pkg.provides):
                return True
            return any(_entry_matches(f.path) for f in root_pkg.files)

        if kind == "requires":
            if any(_entry_matches(cap) for cap in root_pkg.requires):
                return True
            return any(_entry_matches(cap) for cap in root_pkg.requires_pre)

        return False

    def _matches_structured_token(
        self, token: SearchToken, root_pkg: PackageInfo
    ) -> bool:
        """Evaluate one ``key:value`` search token against ``root_pkg``."""
        key = token.key
        if key is None:
            return True

        # Keep incomplete filter prefixes non-destructive while the header
        # offers completion. A non-empty invalid expression, however, must
        # never silently behave like no filter at all.
        if not token.value:
            return True

        val_lower = token.normalized_value

        if key == "size":
            constraint = token.size_constraint
            if constraint is None:
                return False
            op, target_bytes = constraint
            pkg_size = root_pkg.size_bytes
            if op == ">":
                return pkg_size > target_bytes
            if op == ">=":
                return pkg_size >= target_bytes
            if op == "<":
                return pkg_size < target_bytes
            if op == "<=":
                return pkg_size <= target_bytes
            return pkg_size == target_bytes

        if key == "repo":
            return val_lower in root_pkg.repository.lower()
        if key == "license":
            return val_lower in root_pkg.license.lower()
        if key == "arch":
            return val_lower == root_pkg.arch.lower()
        if key in ("cat", "category"):
            # Exact registered category IDs share sidebar/filter semantics.
            # Retain substring matching for free-form searches like ``cat:python``.
            if category_spec(val_lower) is not None:
                return category_matches(root_pkg, val_lower)
            return (
                val_lower in root_pkg.primary_category.lower()
                or val_lower in root_pkg.sub_category.lower()
            )
        if key in ("sub", "subcategory"):
            return val_lower in root_pkg.sub_category.lower()
        if key in ("pillar", "parent"):
            return val_lower in root_pkg.parent_pillar.lower()
        if key == "tag":
            return any(val_lower in tag.lower() for tag in root_pkg.secondary_tags)
        if key in ("evidence", "source"):
            return val_lower in root_pkg.classification_evidence.lower()
        if key in ("scope", "metadata"):
            return val_lower in root_pkg.classification_input_scope.lower()
        if key in ("type", "interface"):
            return _matches_type_filter(root_pkg, val_lower)
        if key == "status":
            return _matches_status_filter(root_pkg, val_lower)
        if key == "security":
            has_security_update = bool(
                root_pkg.has_update and root_pkg.is_security_update
            )
            if val_lower in _SECURITY_TRUE_VALUES:
                return has_security_update
            if val_lower in _SECURITY_FALSE_VALUES:
                return not has_security_update
            return False
        if key == "severity":
            if val_lower not in _VALID_SEVERITY_VALUES:
                return False
            if not (root_pkg.has_update and root_pkg.is_security_update):
                return False
            pkg_sev = root_pkg.advisory_severity.strip().casefold() or "none"
            norm_target = _SEVERITY_FILTER_ALIASES.get(val_lower, val_lower)
            norm_pkg_sev = _SEVERITY_FILTER_ALIASES.get(pkg_sev, pkg_sev)
            return norm_pkg_sev == norm_target
        if key in ("provides", "whatprovides"):
            return self._matches_capability_filter(
                root_pkg, val_lower, kind="provides", token_key=key
            )
        if key == "whatrequires":
            return self._matches_capability_filter(
                root_pkg, val_lower, kind="requires", token_key=key
            )
        return False

    def _matches_search(self, item: TreeItem, root_pkg: PackageInfo) -> bool:
        if not self._search_term:
            return True

        for token in self._search_tokens:
            if token.key is not None:
                if not self._matches_structured_token(token, root_pkg):
                    return False
                continue

            term = token.normalized_value
            if (term in item.name.lower()) or (term in item.summary.lower()):
                continue
            if (
                (term in root_pkg.name.lower())
                or (term in root_pkg.summary.lower())
                or (term in root_pkg.description.lower())
                or (term in root_pkg.advisory_id.lower())
                or any(term in tag.lower() for tag in root_pkg.secondary_tags)
            ):
                continue

            ancestor_match = False
            curr = item.parent_item
            while curr is not None and curr.parent_item is not None:
                if (term in curr.name.lower()) or (term in curr.summary.lower()):
                    ancestor_match = True
                    break
                curr = curr.parent_item

            if not ancestor_match:
                return False

        return True

    def filterAcceptsRow(self, source_row: int, source_parent: QModelIndex) -> bool:
        model = cast("DependencyTreeModel | None", self.sourceModel())
        if model is None:
            return False
        if source_parent.isValid() and source_parent.model() is not model:
            return False

        tree_model_cls, _, tree_item_cls = _tree_model_types()
        index_name = model.index(source_row, tree_model_cls.COL_NAME, source_parent)
        if not index_name.isValid():
            return False

        item = index_name.internalPointer()
        if not isinstance(item, tree_item_cls):
            return False

        root_item = item.get_root_package_item()
        if root_item is None or not isinstance(root_item.payload, PackageInfo):
            return False

        root_pkg = root_item.payload

        # When a search query is active and global search scope is enabled,
        # search across all packages except inside dedicated maintenance channels
        # (queued, updates, orphans). Users can toggle scope to the current
        # category explicitly from the header search scope chip.
        is_maintenance_channel = self._category in self.MAINTENANCE_CATEGORIES
        if not (
            self._search_term
            and not is_maintenance_channel
            and self._search_all_packages
        ) and not self._matches_category(root_pkg):
            return False

        return self._matches_search(item, root_pkg)

    @staticmethod
    def _natural_version_keys(version_str: str) -> list[tuple[int, int, str]]:
        """Build comparable natural-sort keys without unbounded integer conversion."""
        keys: list[tuple[int, int, str]] = []
        for component in NATURAL_VERSION_SPLIT_PATTERN.split(version_str or ""):
            if component.isascii() and component.isdigit():
                normalized = component.lstrip("0") or "0"
                # Length then lexical comparison preserves numeric ordering for
                # arbitrarily long RPM version components without hitting
                # Python's integer-string safety limit.
                keys.append((0, len(normalized), normalized))
            else:
                keys.append((1, 0, component.lower()))
        return keys

    def lessThan(self, left: QModelIndex, right: QModelIndex) -> bool:
        if not left.isValid() or not right.isValid():
            return right.isValid() and not left.isValid()

        tree_model_cls, roles_cls, _ = _tree_model_types()
        col = left.column()

        if col == tree_model_cls.COL_SIZE:
            left_size = _coerce_size_bytes(left.data(roles_cls.RawSizeRole))
            right_size = _coerce_size_bytes(right.data(roles_cls.RawSizeRole))
            return left_size < right_size

        if col == tree_model_cls.COL_VERSION:
            left_ver = str(left.data(Qt.ItemDataRole.DisplayRole) or "")
            right_ver = str(right.data(Qt.ItemDataRole.DisplayRole) or "")
            return self._natural_version_keys(left_ver) < self._natural_version_keys(
                right_ver
            )

        left_val = str(left.data(Qt.ItemDataRole.DisplayRole) or "").casefold()
        right_val = str(right.data(Qt.ItemDataRole.DisplayRole) or "").casefold()
        return left_val < right_val


__all__ = (
    "INSTALLED_STATES",
    "MAINTENANCE_CATEGORIES",
    "NATURAL_VERSION_SPLIT_PATTERN",
    "QUEUED_INSTALLED_STATES",
    "QUEUED_STATES",
    "SIZE_CONSTRAINT_PATTERN",
    "PackageFilterProxyModel",
    "SearchToken",
    "query_has_explicit_category_filter",
)
