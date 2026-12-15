"""Locale resolution and message-catalog lookup for Dendro.

Dendro ships its own message catalogs instead of relying on Qt Linguist ``.qm``
files.  Three constraints drove that decision:

* ``.qm`` needs ``lrelease``, which is a build-only tool in the Qt linguist
  package.  Requiring it would add a toolchain dependency to the RPM build and
  to every contributor's machine.
* English must stay the source of truth in the code.  A catalog layout that
  keeps the English text at the call site stays readable, greppable, and needs
  no extraction step to keep working.
* The catalog must be testable without a GUI, so this module deliberately has
  no Qt import.  :mod:`dendro.ui.i18n` layers Qt's translator hook on top of it.

A catalog is a plain ``.json`` file mapping the English source text to a
translation.  Keys are matched exactly, including punctuation, so a translator
can see precisely which string they are changing.

Lookup order for :func:`resolve_locale`: the requested locale, then its base
language, then English.  A missing key in :func:`translate` falls back to the
source string rather than raising, so an incomplete catalog degrades rather
than breaking the UI.

Plural selection is split out of the message text on purpose.  Languages in the
supported set need different plural boundaries, and English's "one vs many" rule
is wrong for some of them, so :func:`translate_plural` delegates to
:func:`cldr_plural_category` and any multi-form ``plurals`` table in the catalog.

Only the locale-aware formatting helpers (:func:`qt_locale`,
:func:`format_number`, :func:`format_byte_size`) lazily import
``PyQt6.QtCore.QLocale``; catalog lookup itself stays Qt-free.
"""

from __future__ import annotations

import importlib.resources as importlib_resources
import json
import os
import re
import sys
import threading
from contextlib import suppress
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Any, Final

#: Locales Dendro ships a catalog for.  Order is presentation order in
#: Preferences, so the most widely spoken locales come first.
SUPPORTED_LOCALES: Final[tuple[str, ...]] = (
    "en",
    "es",
    "pt_BR",
    "pt_PT",
    "fr",
    "de",
    "hi",
    "ru",
)

#: Sentinel meaning "follow the desktop's locale" rather than pinning one.
SYSTEM_LOCALE: Final[str] = "system"

#: Endonym for each locale, used in the Preferences selector so a speaker can
#: find their language without reading English.  Accents and native scripts are
#: intentional: an endonym spelled in ASCII is the wrong word.
LOCALE_ENDONYMS: Final[dict[str, str]] = {
    "en": "English",
    "es": "Español",
    "pt_BR": "Português (Brasil)",
    "pt_PT": "Português (Portugal)",
    "fr": "Français",
    "de": "Deutsch",
    "hi": "हिन्दी",
    "ru": "Русский",
}

#: Human-readable English name, used where a locale must be described in the
#: surrounding (translated) sentence rather than listed.
LOCALE_NAMES: Final[dict[str, str]] = {
    "en": "English",
    "es": "Spanish",
    "pt_BR": "Brazilian Portuguese",
    "pt_PT": "European Portuguese",
    "fr": "French",
    "de": "German",
    "hi": "Hindi",
    "ru": "Russian",
}

_CATALOG_ENV_VAR: Final[str] = "DENDRO_LOCALE_DIR"
_LOCALE_ID_RE: Final[re.Pattern[str]] = re.compile(
    r"^[A-Za-z]{2,8}(?:_[A-Za-z0-9]{2,8})*$"
)
_MAX_CATALOG_BYTES: Final[int] = 16 * 1024 * 1024
_INT64_MIN: Final[int] = -(1 << 63)
_INT64_MAX: Final[int] = (1 << 63) - 1
_UINT64_MAX: Final[int] = (1 << 64) - 1
_STATE_LOCK: Final = threading.RLock()


class CatalogError(RuntimeError):
    """A shipped catalog is malformed or missing a required key."""


@dataclass(frozen=True, slots=True)
class LocaleResolution:
    """The result of mapping a free-form locale name onto a shipped catalog."""

    requested: str
    #: Locale actually used for lookup, or ``"en"`` when nothing matched.
    locale: str
    #: True when the request could not be honoured and English was used.
    fell_back: bool


def catalog_directory() -> Path:
    """Return the directory holding the shipped ``.json`` catalogs.

    Resolution order lets tests and packagers relocate or override catalogs
    without touching code: ``DENDRO_LOCALE_DIR`` first, then the package-local
    ``dendro/locales`` directory (with bundle, prefix, and system fallbacks),
    and finally ``importlib.resources`` for non-filesystem package loaders.
    """

    override = os.environ.get(_CATALOG_ENV_VAR, "").strip()
    if override:
        return Path(override)

    package_root = Path(__file__).resolve().parent
    dendro_root = package_root.parent
    project_root = package_root.parents[1]
    prefix_share = Path(sys.prefix) / "share" / "dendro" / "locales"
    candidates = (
        # Canonical package-data layout: dendro/locales/
        dendro_root / "locales",
        package_root / "locales",
        # Legacy bundle and checkout layouts
        project_root / "locales",
        project_root / "data" / "locales",
        # Legacy pip data-files or system override locations
        prefix_share,
        Path("/usr/share/dendro/locales"),
    )
    for candidate in candidates:
        if candidate.is_dir():
            return candidate
    with suppress(ModuleNotFoundError, TypeError, ValueError):
        resource = importlib_resources.files("dendro").joinpath("locales")
        if isinstance(resource, (Path, os.PathLike)) and resource.is_dir():
            return Path(resource)
    return candidates[0]


def normalise_locale(raw: str) -> str:
    """Reduce an arbitrary locale tag to a comparable ``ll`` or ``ll_CC`` form.

    Handles the shapes that reach us in practice: ``POSIX`` and ``C`` for an
    unset locale, ``de_DE.UTF-8@euro`` from ``LANG``, and ``pt-BR`` from
    command-line tools that prefer a hyphen.
    """

    value = raw.strip()
    if not value:
        return ""
    # Strip encoding and modifier suffixes before checking POSIX sentinels so
    # values such as ``C.UTF-8`` and ``POSIX.UTF-8`` normalise to empty.
    value = value.split(".", 1)[0].split("@", 1)[0].strip()
    if not value or value.upper() in {"C", "POSIX"}:
        return ""
    parts = [part for part in value.replace("-", "_").split("_") if part]
    if not parts:
        return ""
    language = parts[0].lower()
    if len(parts) == 1:
        return language
    # Skip an ISO 15924 4-letter script subtag when a region follows (e.g. pt-Latn-BR).
    region = (
        parts[2]
        if len(parts) >= 3 and len(parts[1]) == 4 and parts[1].isalpha()
        else parts[1]
    )
    return f"{language}_{region.upper()}"


def resolve_locale(requested: str, system_locale: str = "") -> LocaleResolution:
    """Map a user preference onto a shipped catalog.

    ``requested`` may be :data:`SYSTEM_LOCALE`, an explicit shipped locale, or
    an arbitrary tag.  An unmatched tag falls back to English through the base
    language, so ``es_MX`` resolves to the ``es`` catalog.
    """

    stripped = requested.strip()
    if not stripped or stripped.casefold() == SYSTEM_LOCALE:
        candidate = normalise_locale(system_locale)
        if candidate in SUPPORTED_LOCALES:
            return LocaleResolution(SYSTEM_LOCALE, candidate, False)
        if candidate and candidate.split("_", 1)[0] in SUPPORTED_LOCALES:
            return LocaleResolution(SYSTEM_LOCALE, candidate.split("_", 1)[0], False)
        return LocaleResolution(SYSTEM_LOCALE, "en", bool(candidate))

    candidate = normalise_locale(stripped)
    if candidate in SUPPORTED_LOCALES:
        return LocaleResolution(requested, candidate, False)
    # A specific form such as es_MX is served by its base language.
    base = candidate.split("_", 1)[0]
    if base in SUPPORTED_LOCALES:
        return LocaleResolution(requested, base, False)
    return LocaleResolution(requested, "en", True)


@cache
def _load_catalog(locale: str, directory: str) -> dict[str, Any]:
    if not isinstance(locale, str) or not _LOCALE_ID_RE.match(locale):
        raise CatalogError(f"invalid locale identifier: {locale!r}")
    base_dir = Path(directory).resolve()
    path = (base_dir / f"{locale}.json").resolve()
    if path.parent != base_dir:
        raise CatalogError(f"invalid locale identifier: {locale!r}")
    try:
        size = path.stat().st_size
    except FileNotFoundError:
        if locale == "en":
            # English is the source language and needs no catalog.
            return {}
        raise CatalogError(f"missing translation catalog: {path}") from None
    except OSError as exc:
        raise CatalogError(f"cannot read translation catalog {path}: {exc}") from None
    if size > _MAX_CATALOG_BYTES:
        raise CatalogError(f"translation catalog exceeds size limit: {path}")
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        if locale == "en":
            return {}
        raise CatalogError(f"missing translation catalog: {path}") from None
    except json.JSONDecodeError as exc:
        raise CatalogError(f"invalid JSON in {path}: {exc}") from None
    except (OSError, UnicodeDecodeError, RecursionError) as exc:
        raise CatalogError(f"cannot read translation catalog {path}: {exc}") from None

    if not isinstance(payload, dict):
        raise CatalogError(f"{path} must contain a JSON object")
    messages = payload.get("messages")
    if not isinstance(messages, dict):
        raise CatalogError(f"{path} must contain a 'messages' object")
    return payload


def load_catalog(locale: str) -> dict[str, Any]:
    """Return the parsed catalog for ``locale`` (cached; callers must not mutate it)."""

    with _STATE_LOCK:
        return _load_catalog(locale, str(catalog_directory()))


def catalog_metadata(locale: str) -> dict[str, Any]:
    """Return catalog metadata such as translator notes, without the messages."""

    payload = load_catalog(locale)
    return {key: value for key, value in payload.items() if key != "messages"}


def messages_for(locale: str) -> dict[str, str]:
    """Return the flat message map for ``locale``, empty for English."""

    payload = load_catalog(locale)
    messages = payload.get("messages", {})
    return {key: value for key, value in messages.items() if isinstance(value, str)}


def cldr_plural_category(locale: str, count: int) -> str:
    """Return the CLDR cardinal plural category for ``locale`` and ``count``."""
    n = abs(int(count))
    normalized = normalise_locale(locale)
    lang = normalized.split("_", 1)[0]
    if lang == "ru":
        mod10, mod100 = n % 10, n % 100
        if mod10 == 1 and mod100 != 11:
            return "one"
        if 2 <= mod10 <= 4 and not (12 <= mod100 <= 14):
            return "few"
        if mod10 == 0 or (5 <= mod10 <= 9) or (11 <= mod100 <= 14):
            return "many"
        return "other"
    if lang in {"fr", "hi"} or normalized == "pt_BR":
        return "one" if n in (0, 1) else "other"
    return "one" if n == 1 else "other"


class Translator:
    """Resolve English source text to a translated string.

    Instances are intentionally cheap; :func:`get_translator` caches one per
    process.  Callers use the module-level :func:`translate` in application
    code, and instantiate this directly only when they need a specific locale
    (tests, or rendering a preview of another language).
    """

    __slots__ = (
        "_locale",
        "_messages",
        "_plural_boundary",
        "_plurals",
        "_reverse_messages",
    )

    def __init__(self, locale: str) -> None:
        self._locale = locale
        self._messages = messages_for(locale)
        meta = catalog_metadata(locale)
        raw_boundary = meta.get("plural_boundary", 1)
        self._plural_boundary = (
            raw_boundary
            if isinstance(raw_boundary, int)
            and not isinstance(raw_boundary, bool)
            and raw_boundary >= 1
            else 1
        )
        raw_plurals = meta.get("plurals")
        self._plurals: dict[str, dict[str, str]] = {}
        if isinstance(raw_plurals, dict):
            for key, forms in raw_plurals.items():
                if isinstance(key, str) and isinstance(forms, dict):
                    self._plurals[key] = {
                        form: text
                        for form, text in forms.items()
                        if isinstance(form, str) and isinstance(text, str)
                    }
        self._reverse_messages: dict[str, str] | None = None

    @property
    def locale(self) -> str:
        return self._locale

    @property
    def plural_boundary(self) -> int:
        """Smallest count that takes the plural form in this language."""

        return self._plural_boundary

    def gettext(self, source: str) -> str:
        """Return the translation of ``source``, or ``source`` itself."""

        try:
            return self._messages.get(source, source)
        except TypeError:
            # Unhashable input cannot be a catalog key; never fail a paint pass.
            return source

    def source_for(self, translated: str) -> str:
        """Recover the English catalog key for ``translated`` when uniquely mapped."""
        if not translated or self._locale == "en":
            return translated
        if self._reverse_messages is None:
            reverse: dict[str, str] = {}
            ambiguous: set[str] = set()
            for source_key, target_text in self._messages.items():
                if target_text in ambiguous:
                    continue
                if target_text in reverse and reverse[target_text] != source_key:
                    reverse.pop(target_text, None)
                    ambiguous.add(target_text)
                    continue
                reverse[target_text] = source_key
            self._reverse_messages = reverse
        try:
            return self._reverse_messages.get(translated, translated)
        except TypeError:
            return translated

    def ngettext(self, source: str, plural: str, count: int) -> str:
        """Return the correctly inflected form for ``count``.

        ``source`` is the English singular and ``plural`` the English plural;
        both are catalog keys.  Languages with multi-form CLDR rules (such as
        Russian one/few/many) supply a ``plurals`` entry in their catalog;
        single-boundary languages pick between ``source`` and ``plural``.
        """
        forms = self._plurals.get(source) or self._plurals.get(plural)
        category = cldr_plural_category(self._locale, count)
        if forms:
            translated = forms.get(category) or forms.get("other") or forms.get("one")
            if translated is not None:
                if "{count}" in translated:
                    try:
                        return translated.replace(
                            "{count}", format_number(count, locale=self._locale)
                        )
                    except (ValueError, IndexError):
                        return translated
                return translated

        key = source if category == "one" else plural
        try:
            translated = self._messages.get(key)
        except TypeError:
            return key
        if translated is None:
            return key
        # Catalogs may embed a ``{count}`` placeholder; format defensively so a
        # stray brace in a translation cannot raise during a paint pass.
        if "{count}" in translated:
            try:
                return translated.replace(
                    "{count}", format_number(count, locale=self._locale)
                )
            except (ValueError, IndexError):
                return translated
        return translated


_translators: dict[str, Translator] = {}
_active_locale = "en"


def get_translator(locale: str) -> Translator:
    """Return the cached :class:`Translator` for ``locale``."""

    with _STATE_LOCK:
        translator = _translators.get(locale)
        if translator is None:
            translator = Translator(locale)
            _translators[locale] = translator
        return translator


def set_active_locale(locale: str) -> None:
    """Record the locale used by the module-level convenience functions."""

    global _active_locale
    with _STATE_LOCK:
        _active_locale = locale


def active_locale() -> str:
    """Return the locale currently driving :func:`translate`."""

    with _STATE_LOCK:
        return _active_locale


def translate(source: str) -> str:
    """Translate ``source`` using the active locale."""

    locale = active_locale()
    if locale == "en":
        return source
    return get_translator(locale).gettext(source)


def reverse_translate(text: str, locale: str | None = None) -> str:
    """Recover the English source key for ``text`` in ``locale`` (or active)."""
    target_locale = active_locale() if locale is None else locale
    if not text or target_locale == "en":
        return text
    return get_translator(target_locale).source_for(text)


def translate_plural(source: str, plural: str, count: int) -> str:
    """Translate a count-dependent message using the active locale."""

    locale = active_locale()
    if locale == "en":
        return source if count == 1 else plural
    return get_translator(locale).ngettext(source, plural, count)


#: Short name used at call sites: ``from core.i18n import tr``.
tr = translate

#: Plural counterpart, used for count-dependent messages.
tr_plural = translate_plural


def qt_locale(locale: str | None = None):
    """Return a ``PyQt6.QtCore.QLocale`` matching ``locale`` or the active locale."""
    from PyQt6.QtCore import QLocale

    target = active_locale() if locale is None else locale
    normalized = normalise_locale(target) or "en"
    return QLocale(normalized)


def format_number(value: float, *, locale: str | None = None) -> str:
    """Format a number according to the active locale's grouping and digits."""
    loc = qt_locale(locale)
    if isinstance(value, bool):
        return loc.toString(int(value))
    if isinstance(value, int):
        # PyQt6's QLocale.toString silently wraps >= 2**64 to "0" and raises
        # SystemError below -(2**63); fall back to str() outside 64-bit bounds.
        if _INT64_MIN <= value <= _UINT64_MAX:
            return loc.toString(value)
        return str(value)
    return loc.toString(float(value), "f", 1)


def format_byte_size(
    size_bytes: int,
    *,
    precision: int = 1,
    locale: str | None = None,
) -> str:
    """Format a byte count using Qt's locale-aware IEC/traditional data-size formatter."""
    from PyQt6.QtCore import QLocale

    safe_bytes = min(max(0, int(size_bytes)), _INT64_MAX)
    safe_precision = max(0, int(precision))
    return qt_locale(locale).formattedDataSize(
        safe_bytes,
        safe_precision,
        QLocale.DataSizeFormat.DataSizeTraditionalFormat,
    )


def clear_cache() -> None:
    """Drop cached catalogs and translators.

    Tests and the Preferences language switch both need this: without it a
    changed catalog file would stay stale for the life of the process.
    """

    global _translators
    with _STATE_LOCK:
        _load_catalog.cache_clear()
        _translators = {}


def iter_shipped_locales() -> tuple[str, ...]:
    """Return the locales whose catalog files are actually present."""

    directory = catalog_directory()
    return tuple(
        locale
        for locale in SUPPORTED_LOCALES
        if locale == "en" or (directory / f"{locale}.json").is_file()
    )


__all__ = (
    "LOCALE_ENDONYMS",
    "LOCALE_NAMES",
    "SUPPORTED_LOCALES",
    "SYSTEM_LOCALE",
    "CatalogError",
    "LocaleResolution",
    "Translator",
    "active_locale",
    "catalog_directory",
    "catalog_metadata",
    "cldr_plural_category",
    "clear_cache",
    "format_byte_size",
    "format_number",
    "get_translator",
    "iter_shipped_locales",
    "load_catalog",
    "messages_for",
    "normalise_locale",
    "qt_locale",
    "resolve_locale",
    "reverse_translate",
    "set_active_locale",
    "tr",
    "tr_plural",
    "translate",
    "translate_plural",
)
