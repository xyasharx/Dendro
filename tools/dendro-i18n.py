"""Extract and verify Dendro's translatable strings.

Dendro keeps English at the call site, so the source of truth for what needs
translating is the code itself.  This tool walks the syntax tree instead of
grepping, which means it sees strings passed through ``tr()``, collected into
category tables, and built with f-strings, and it never mistakes a CSS block or
a docstring for a user-facing message.

Commands
--------
``list``    Print every translatable source string, one per line.
``check``   Verify each shipped catalog covers the current strings, and report
            missing, extra, and untranslated entries.  Exit status is non-zero
            when a catalog is incomplete, so CI fails on drift.
``stats``   Print per-locale coverage counts.

The checker is deliberately strict about *coverage* (every string must have an
entry) and lenient about *content* (it does not judge translation quality).
Coverage is the failure mode that silently ships English to users; quality is
caught in review.
"""

from __future__ import annotations

import argparse
import ast
import json
import string
import sys
from collections import Counter
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CATALOG_DIR = PROJECT_ROOT / "dendro" / "locales"

#: Call targets whose first positional argument is shown to the user.
_TRANSLATED_CALLS = frozenset(
    {
        # Dendro's own lookup, imported as ``tr``.
        "tr",
        "translate",
        # Plural form used for count-dependent text.
        "tr_plural",
        "translate_plural",
    }
)

#: Methods whose first positional argument is visible text but which are not
#: constructors. ``setWindowTitle`` was missing, so every title written through
#: it was invisible to the extractor and shipped in English in all seven
#: languages.
_TEXT_SETTERS = frozenset(
    {
        "setWindowTitle",
        "setPlaceholderText",
        "setToolTip",
        "setStatusTip",
        "setAccessibleName",
        "setAccessibleDescription",
    }
)

#: Methods whose first positional argument is a *sequence* of visible text.
#: ``setHorizontalHeaderLabels`` takes a list, so a literal list handed to it is
#: a message table written inline. It was missing, so every column header written
#: that way -- 20 of them across four tables, including the inspector's manifest
#: -- was invisible to the extractor and shipped in English in all seven
#: languages. ``fromStrings`` is Qt's equivalent on a ``QStringListModel``.
_TEXT_SETTING_SEQUENCES = frozenset(
    {
        "setHorizontalHeaderLabels",
        "setVerticalHeaderLabels",
        "fromStrings",
    }
)

#: Widget constructors whose first positional argument is visible text.
_TEXT_CONSTRUCTORS = frozenset(
    {
        "QAction",
        "QCheckBox",
        "QDialog",
        "QGroupBox",
        "QLabel",
        "QPushButton",
        "QRadioButton",
        "QToolButton",
    }
)

#: Attribute names on taxonomy/dataclass definitions that hold display text.
_DISPLAY_KEYWORDS = frozenset({"label", "tooltip", "description"})

#: Fragments that mark a literal as code rather than prose.
_NON_PROSE_MARKERS = (
    "image: url(",
    "px;",
    "rgba(",
    "<span",
    "<div",
    "<b>",
    "<svg",
    "<?xml",
    "<!DOCTYPE",
    "<html",
    "://",
    "QSS",
)


#: Strings that are data rather than interface copy: proper names, author
#: credits, and identifiers that must read identically in every language.
_NOT_TRANSLATABLE = frozenset(
    {
        "Yashar &lt;yashar@duck.com&gt;",
        "GNU General Public License v3.0 or later (GPL-3.0-or-later)",
    }
)


def _is_translatable(value: str) -> bool:
    """Return True when ``value`` is prose worth translating."""

    text = value.strip()
    if text in _NOT_TRANSLATABLE:
        return False
    if len(text) < 2:
        return False
    if "\n" in text:
        # Multi-line blocks are stylesheets, markup documents, or docstrings.
        return False
    if any(marker in text for marker in _NON_PROSE_MARKERS):
        return False
    if not any(char.isalpha() for char in text):
        return False
    # Identifiers and dotted paths are internal keys, not messages.
    return not (
        text.startswith(("dendro.", "core.", "ui.", "data/")) or text.endswith("_")
    )


def _keyword_display_strings(node: ast.Call) -> list[str]:
    """Return display text passed by keyword to a spec constructor."""

    return [
        keyword.value.value
        for keyword in node.keywords
        if keyword.arg in _DISPLAY_KEYWORDS
        and isinstance(keyword.value, ast.Constant)
        and isinstance(keyword.value.value, str)
        and _is_translatable(keyword.value.value)
    ]


def _sequence_text(argument: ast.List | ast.Tuple) -> list[str]:
    """Return the translatable literals inside a list or tuple argument."""

    return [
        element.value
        for element in argument.elts
        if isinstance(element, ast.Constant)
        and isinstance(element.value, str)
        and _is_translatable(element.value)
    ]


def _positional_text(argument: ast.expr) -> list[str]:
    """Return ``argument`` itself when it is a translatable literal."""

    if (
        isinstance(argument, ast.Constant)
        and isinstance(argument.value, str)
        and _is_translatable(argument.value)
    ):
        return [argument.value]
    return []


def _positional_display(node: ast.Call) -> list[str]:
    """Return positional display text from a table-entry constructor.

    Taxonomy rows are built positionally (``SidebarSection("apps", "1. Desktop
    Applications", 1)``), so the extractor needs to know which argument slots
    hold text.  The mapping is explicit rather than heuristic: guessing would
    either miss strings or capture identifiers.
    """

    func = node.func
    name = (
        func.attr
        if isinstance(func, ast.Attribute)
        else func.id
        if isinstance(func, ast.Name)
        else ""
    )
    # Argument indices that hold user-facing text, per constructor.
    indexes = _POSITIONAL_TEXT_INDEXES.get(name)
    if not indexes:
        return []
    found = []
    for index in indexes:
        if index < len(node.args):
            argument = node.args[index]
            if (
                isinstance(argument, ast.Constant)
                and isinstance(argument.value, str)
                and _is_translatable(argument.value)
            ):
                found.append(argument.value)
    return found


#: Constructor name -> argument indices holding display text.  Kept in one
#: place so a new taxonomy row shape is a one-line change here.
_POSITIONAL_TEXT_INDEXES = {
    "SidebarSection": (1,),
    "PillarSpec": (1,),
    "_category": (1, 2),
    "CategorySpec": (1, 2),
    "feature_unavailable": (0,),
    # QMessageBox helpers take (parent, title, text).
    "information": (1, 2),
    "warning": (1, 2),
    "critical": (1, 2),
    "question": (1, 2),
}


#: Module-level ``[(key, label), ...]`` tables whose labels are shown in the
#: interface, mapped to the tuple index holding the visible text.
#: ``{table name: column index}`` for tables whose display text is one cell of a
#: row. ``SEARCH_FILTER_ROWS`` is ``(message, shell, has_values)``, so the message
#: is column 0.
_DISPLAY_TABLES = {
    "THEME_DISPLAY_OPTIONS": 1,
    "BACKGROUND_CHECK_INTERVAL_OPTIONS": 1,
    "SEARCH_FILTER_ROWS": 0,
    "_RECENT_SCOPE_OPTIONS": 1,
    "_CAPABILITY_SECTIONS": 1,
}

#: Display tables whose *values* are interface text, keyed by table name and the
#: index of the string inside each row.  A dict's values are read too: they are
#: how a mapping from a fixed vocabulary (a daemon enumerator, a status token)
#: onto a message id is written, and the message ids are easy to forget.
_DISPLAY_DICT_TABLES = frozenset(
    {
        "HISTORY_ACTION_MESSAGES",
        "HISTORY_REASON_MESSAGES",
        "RECENT_CHANGE_MESSAGES",
        "SEVERITY_MESSAGES",
    }
)

#: A flat ``(message, message, ...)`` sequence of interface text.  Empty ids are
#: skipped so a table can align its entries with something else if it needs to.
_TEXT_SEQUENCES = frozenset(
    {
        "_ABOUT_MESSAGES",
        "_PREFERENCES_MESSAGES",
        "_STATS_CARD_MESSAGES",
        "COLUMN_HEADERS",
        "DIFF_COLUMN_HEADERS",
        "RECENT_COLUMN_HEADERS",
    }
)


def _table_display_strings(node: ast.AST) -> list[str]:
    """Return display text stored in a module-level label table."""

    if not isinstance(node, ast.Assign | ast.AnnAssign):
        return []
    target: ast.AST | None = None
    if isinstance(node, ast.Assign) and len(node.targets) == 1:
        target = node.targets[0]
    elif isinstance(node, ast.AnnAssign):
        target = node.target
    if not isinstance(target, ast.Name):
        return []
    value_node = node.value
    if value_node is None:
        return []
    if target.id in _TEXT_SEQUENCES:
        if not isinstance(value_node, ast.Tuple | ast.List):
            return []
        return [
            element.value
            for element in value_node.elts
            if isinstance(element, ast.Constant)
            and isinstance(element.value, str)
            and _is_translatable(element.value)
        ]
    if target.id in _DISPLAY_DICT_TABLES:
        if not isinstance(value_node, ast.Dict):
            return []
        return [
            value.value
            for value in value_node.values
            if isinstance(value, ast.Constant)
            and isinstance(value.value, str)
            and _is_translatable(value.value)
        ]
    if target.id not in _DISPLAY_TABLES:
        return []
    index = _DISPLAY_TABLES[target.id]
    if not isinstance(value_node, ast.List | ast.Tuple):
        return []
    found: list[str] = []
    for row in value_node.elts:
        if not isinstance(row, ast.Tuple) or len(row.elts) <= index:
            continue
        cell = row.elts[index]
        if (
            isinstance(cell, ast.Constant)
            and isinstance(cell.value, str)
            and _is_translatable(cell.value)
        ):
            found.append(cell.value)
    return found


def extract_strings(source: Path) -> set[str]:
    """Return every translatable literal in ``source``."""

    tree = ast.parse(source.read_text(encoding="utf-8"), filename=str(source))
    strings: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            name = (
                func.attr
                if isinstance(func, ast.Attribute)
                else func.id
                if isinstance(func, ast.Name)
                else None
            )
            if name in _TEXT_SETTERS:
                # A literal argument is a message. A variable is not: the
                # ``tr()`` at the call site or a declared message table owns it.
                positional = _positional_text(node.args[0]) if node.args else []
                strings.update(positional)
            if name in _TEXT_SETTING_SEQUENCES:
                # Same rule, but the text arrives as a list or tuple. A variable
                # here is likewise left to the ``tr()`` call or the declared
                # table that owns it.
                for argument in node.args[:1]:
                    if isinstance(argument, ast.List | ast.Tuple):
                        strings.update(_sequence_text(argument))
            if name in _TEXT_CONSTRUCTORS:
                # Constructors take their visible label positionally; this is
                # how most dialog copy reaches the screen.
                positional = _positional_text(node.args[0]) if node.args else []
                strings.update(positional)
            if name in _TRANSLATED_CALLS:
                arity = 2 if name in {"tr_plural", "translate_plural"} else 1
                for argument in node.args[:arity]:
                    if (
                        isinstance(argument, ast.Constant)
                        and isinstance(argument.value, str)
                        and _is_translatable(argument.value)
                    ):
                        strings.add(argument.value)
            strings.update(_keyword_display_strings(node))
            strings.update(_positional_display(node))

        strings.update(_table_display_strings(node))

    return strings


def source_files() -> list[Path]:
    """Return the Python files that contain user-facing text."""

    package_root = PROJECT_ROOT / "dendro"
    files = [package_root / "main.py"]
    for directory in ("ui", "core"):
        files.extend(sorted((package_root / directory).glob("*.py")))
    return [path for path in files if path.is_file()]


def collect() -> list[str]:
    """Return all translatable strings in the project, sorted."""

    found: set[str] = set()
    for path in source_files():
        found |= extract_strings(path)
    return sorted(found)


_FORMATTER = string.Formatter()


def _parse_placeholders(
    text: str,
) -> tuple[Counter[tuple[str, str | None, str | None]] | None, str | None]:
    try:
        fields = [
            (field_name, format_spec, conversion)
            for _, field_name, format_spec, conversion in _FORMATTER.parse(text)
            if field_name is not None
        ]
    except ValueError as exc:
        return None, str(exc)
    return Counter(fields), None


def _load_catalog_checked(locale: str) -> tuple[Any, list[str]]:
    path = CATALOG_DIR / f"{locale}.json"
    duplicates: list[str] = []

    def _pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                duplicates.append(key)
            result[key] = value
        return result

    payload = json.loads(
        path.read_text(encoding="utf-8"), object_pairs_hook=_pairs_hook
    )
    return payload, sorted(set(duplicates))


def _check_plurals(plurals: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(plurals, dict):
        return ["'plurals' must be a JSON object"]
    for key, forms in sorted(plurals.items()):
        if not isinstance(forms, dict) or not forms:
            errors.append(f"{key[:80]!r}: plural forms must be a non-empty object")
            continue
        key_fields, key_err = _parse_placeholders(key)
        for form_name, text in sorted(forms.items()):
            if not isinstance(text, str) or not text.strip():
                errors.append(f"{key[:60]!r}[{form_name}]: must be a non-empty string")
                continue
            val_fields, val_err = _parse_placeholders(text)
            if key_err is None and val_err is not None:
                errors.append(
                    f"{key[:60]!r}[{form_name}]: invalid placeholder syntax ({val_err})"
                )
            elif key_err is None and key_fields != val_fields:
                errors.append(f"{key[:60]!r}[{form_name}]: placeholder mismatch")
    return errors


def load_catalog(locale: str) -> dict:
    path = CATALOG_DIR / f"{locale}.json"
    return json.loads(path.read_text(encoding="utf-8"))


def shipped_locales() -> list[str]:
    return sorted(path.stem for path in CATALOG_DIR.glob("*.json") if path.stem != "en")


def cmd_list(args: argparse.Namespace) -> int:
    for text in collect():
        print(text)
    return 0


def cmd_stats(args: argparse.Namespace) -> int:
    strings = set(collect())
    for locale in shipped_locales():
        messages = load_catalog(locale).get("messages", {})
        covered = len(strings & set(messages))
        percent = (covered / len(strings) * 100) if strings else 0.0
        print(f"{locale:8s} {covered:4d}/{len(strings):4d}  {percent:5.1f}%")
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    strings = set(collect())
    failures = 0
    limit = max(0, int(args.max_report))
    print(f"source strings: {len(strings)}")

    en_path = CATALOG_DIR / "en.json"
    if en_path.is_file():
        try:
            en_payload, en_dups = _load_catalog_checked("en")
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            print(f"en       invalid catalog: {exc}  FAIL")
            failures += 1
        else:
            if (
                not isinstance(en_payload, dict)
                or not isinstance(en_payload.get("messages"), dict)
                or en_dups
            ):
                print("en       invalid structure or duplicate keys  FAIL")
                failures += 1

    for locale in shipped_locales():
        try:
            payload, duplicates = _load_catalog_checked(locale)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            print(f"{locale:8s} invalid catalog: {exc}  FAIL")
            failures += 1
            continue
        if not isinstance(payload, dict) or not isinstance(
            payload.get("messages"), dict
        ):
            print(f"{locale:8s} catalog must contain a 'messages' object  FAIL")
            failures += 1
            continue

        messages = payload["messages"]
        missing = sorted(strings - set(messages))
        extra = sorted(set(messages) - strings)
        invalid_values = sorted(
            key for key, value in messages.items() if not isinstance(value, str)
        )
        empty = sorted(
            key
            for key, value in messages.items()
            if isinstance(value, str) and not value.strip()
        )
        placeholder_errors: list[str] = []
        for key, value in sorted(messages.items()):
            if not isinstance(value, str):
                continue
            key_fields, key_err = _parse_placeholders(key)
            val_fields, val_err = _parse_placeholders(value)
            if key_err is None and val_err is not None:
                placeholder_errors.append(f"{key[:80]!r}: {val_err}")
            elif key_err is None and key_fields != val_fields:
                placeholder_errors.append(f"{key[:80]!r}: placeholder mismatch")

        plural_errors = (
            _check_plurals(payload["plurals"]) if "plurals" in payload else []
        )

        extras: list[str] = []
        if invalid_values:
            extras.append(f"invalid={len(invalid_values)}")
        if duplicates:
            extras.append(f"dups={len(duplicates)}")
        if placeholder_errors:
            extras.append(f"placeholders={len(placeholder_errors)}")
        if plural_errors:
            extras.append(f"plurals={len(plural_errors)}")
        extra_col = f" {' '.join(extras)} " if extras else " "

        has_failure = bool(missing or extra or empty or extras)
        status = "FAIL" if has_failure else "ok"
        print(
            f"{locale:8s} {len(messages):4d} entries  "
            f"missing={len(missing):3d} extra={len(extra):3d} empty={len(empty):3d} "
            f"{extra_col}{status}"
        )

        if has_failure:
            failures += 1
            if not args.quiet:
                for text in missing[:limit]:
                    print(f"    missing: {text[:100]!r}")
                for text in extra[:limit]:
                    print(f"    extra  : {text[:100]!r}")
                for text in empty[:limit]:
                    print(f"    empty  : {text[:100]!r}")
                for text in invalid_values[:limit]:
                    print(f"    invalid: {text[:100]!r}")
                for text in duplicates[:limit]:
                    print(f"    dup    : {text[:100]!r}")
                for text in placeholder_errors[:limit]:
                    print(f"    format : {text[:100]}")
                for text in plural_errors[:limit]:
                    print(f"    plural : {text[:100]}")

    return 1 if failures else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    list_parser = sub.add_parser("list", help="print translatable source strings")
    list_parser.set_defaults(func=cmd_list)

    check_parser = sub.add_parser("check", help="verify catalog coverage")
    check_parser.add_argument("--quiet", action="store_true")
    check_parser.add_argument("--max-report", type=int, default=10)
    check_parser.set_defaults(func=cmd_check)

    stats_parser = sub.add_parser("stats", help="print per-locale coverage")
    stats_parser.set_defaults(func=cmd_stats)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
