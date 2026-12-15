"""QtGui-free regression tests for Component 3 i18n, daemon locale, and CLI tooling."""

from __future__ import annotations

import importlib.util
import json
import threading
from argparse import Namespace
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import ModuleType

import pytest

import dendro.core.daemon_locale as daemon_locale_mod
import dendro.core.i18n as core_i18n
from dendro.core.daemon_locale import daemon_locale
from dendro.core.i18n import (
    SYSTEM_LOCALE,
    CatalogError,
    Translator,
    active_locale,
    catalog_directory,
    clear_cache,
    format_byte_size,
    format_number,
    load_catalog,
    normalise_locale,
    resolve_locale,
    set_active_locale,
    translate,
)

PROJECT_ROOT = Path(__file__).parents[1]


def _load_i18n_tool() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "dendro_i18n_tool_hardening", PROJECT_ROOT / "tools" / "dendro-i18n.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(autouse=True)
def _restore_locale_state():
    yield
    clear_cache()
    set_active_locale("en")


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("C.UTF-8", ""),
        ("c.utf8", ""),
        ("POSIX.UTF-8", ""),
        ("C@euro", ""),
        ("  ", ""),
        ("pt-Latn-BR", "pt_BR"),
        ("de_DE@euro.UTF-8", "de_DE"),
        ("fr-FR", "fr_FR"),
    ],
)
def test_normalise_locale_handles_posix_encodings_and_script_subtags(
    raw: str, expected: str
) -> None:
    assert normalise_locale(raw) == expected


def test_resolve_locale_treats_c_utf8_and_case_insensitive_system_cleanly() -> None:
    res = resolve_locale("SYSTEM", "C.UTF-8")
    assert res.locale == "en"
    assert res.requested == SYSTEM_LOCALE
    assert res.fell_back is False

    res_blank = resolve_locale("   ", "pt-Latn-BR")
    assert res_blank.locale == "pt_BR"
    assert res_blank.fell_back is False


@pytest.mark.parametrize(
    "bad_locale",
    ["", ".", "..", "../de", "de/en", "de\\en", "de.json", "de\x00", "a"],
)
def test_load_catalog_rejects_invalid_and_traversal_locale_ids(
    bad_locale: str,
) -> None:
    with pytest.raises(CatalogError, match="invalid locale identifier"):
        load_catalog(bad_locale)


def test_load_catalog_rejects_symlink_escape_directory_bad_utf8_and_oversized(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    outside = tmp_path / "outside.json"
    outside.write_text(json.dumps({"locale": "xx", "messages": {}}), encoding="utf-8")
    catalog_dir = tmp_path / "locales"
    catalog_dir.mkdir()
    (catalog_dir / "xx.json").symlink_to(outside)
    (catalog_dir / "yy.json").mkdir()
    (catalog_dir / "zz.json").write_bytes(b"\xff\xfe")
    (catalog_dir / "big.json").write_text(
        json.dumps({"locale": "big", "messages": {"k": "v"}}), encoding="utf-8"
    )

    monkeypatch.setenv("DENDRO_LOCALE_DIR", f"  {catalog_dir}  ")
    assert catalog_directory() == catalog_dir
    clear_cache()

    with pytest.raises(CatalogError, match="invalid locale identifier"):
        load_catalog("xx")
    with pytest.raises(CatalogError, match="cannot read translation catalog"):
        load_catalog("yy")
    with pytest.raises(CatalogError, match="cannot read translation catalog"):
        load_catalog("zz")

    monkeypatch.setattr(core_i18n, "_MAX_CATALOG_BYTES", 8)
    clear_cache()
    with pytest.raises(CatalogError, match="size limit"):
        load_catalog("big")


def test_translator_ignores_bool_and_non_positive_plural_boundary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for loc, boundary in (("aa", True), ("bb", False), ("cc", 0), ("dd", -2)):
        (tmp_path / f"{loc}.json").write_text(
            json.dumps({"locale": loc, "plural_boundary": boundary, "messages": {}}),
            encoding="utf-8",
        )
    monkeypatch.setenv("DENDRO_LOCALE_DIR", str(tmp_path))
    clear_cache()
    for loc in ("aa", "bb", "cc", "dd"):
        assert Translator(loc).plural_boundary == 1


def test_concurrent_locale_switching_and_cache_clearing() -> None:
    stop = threading.Event()
    errors: list[BaseException] = []

    def reader() -> None:
        try:
            while not stop.is_set():
                result = translate("System Up to Date")
                assert result in {"System Up to Date", "System ist aktuell"}
                assert active_locale() in {"en", "de"}
        except BaseException as exc:  # pragma: no cover - surfaced below
            errors.append(exc)

    def writer() -> None:
        try:
            for _ in range(40):
                set_active_locale("de")
                clear_cache()
                set_active_locale("en")
        except BaseException as exc:  # pragma: no cover - surfaced below
            errors.append(exc)
        finally:
            stop.set()

    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = [pool.submit(reader) for _ in range(3)]
        futures.append(pool.submit(writer))
        for future in futures:
            future.result()
    assert errors == []


def test_format_number_and_byte_size_handle_64bit_extremes() -> None:
    huge_pos = 1 << 64
    huge_neg = -(1 << 63) - 1
    assert format_number(huge_pos, locale="en") == str(huge_pos)
    assert format_number(huge_neg, locale="en") == str(huge_neg)
    assert format_number((1 << 64) - 1, locale="en") == "18,446,744,073,709,551,615"

    clamped = format_byte_size(1 << 80, locale="en")
    assert clamped == format_byte_size((1 << 63) - 1, locale="en")
    assert format_byte_size(1024, precision=-3, locale="en") == "1 kB"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("pt-BR", "pt_BR.UTF-8"),
        ("pt_BR.UTF-8", "pt_BR.UTF-8"),
        ("pt-PT", "pt_PT.UTF-8"),
        ("pt-Latn-BR", "pt_BR.UTF-8"),
        ("DE", "de_DE.UTF-8"),
        ("de-AT", "de_DE.UTF-8"),
        ("de@euro", "de_DE.UTF-8"),
        ("  fr_CA.UTF-8 ", "fr_FR.UTF-8"),
        ("C.UTF-8", "C.UTF-8"),
        ("en-US", "C.UTF-8"),
    ],
)
def test_daemon_locale_normalises_variants_and_exports_all(
    raw: str, expected: str
) -> None:
    assert daemon_locale(raw) == expected
    assert "daemon_locale" in daemon_locale_mod.__all__
    assert "translate" in core_i18n.__all__


def test_i18n_tool_preserves_docstring_matching_tr_and_extracts_translate_plural(
    tmp_path: Path,
) -> None:
    tool = _load_i18n_tool()
    sample = tmp_path / "sample.py"
    sample.write_text(
        'def close():\n    """Close"""\n    return tr("Close")\n'
        'x = translate_plural("One widget", "{count} widgets", 2)\n',
        encoding="utf-8",
    )
    extracted = tool.extract_strings(sample)
    assert {"Close", "One widget", "{count} widgets"} <= extracted


def test_i18n_tool_cmd_check_catches_structural_and_placeholder_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    tool = _load_i18n_tool()
    src = tmp_path / "mod.py"
    src.write_text('a = tr("Hello {name}")\n', encoding="utf-8")
    cat = tmp_path / "locales"
    cat.mkdir()
    (cat / "en.json").write_text('{"messages": {}, "messages": {}}', encoding="utf-8")
    (cat / "de.json").write_text(
        '{"messages": {"Hello {name}": null}}', encoding="utf-8"
    )
    (cat / "fr.json").write_text(
        '{"messages": {"Hello {name}": "Bonjour {other}"}}', encoding="utf-8"
    )
    (cat / "ru.json").write_text(
        json.dumps(
            {
                "messages": {"Hello {name}": "Привет {name}"},
                "plurals": {"Hello {name}": {"one": "Привет {wrong}"}},
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    (cat / "es.json").write_text("{bad json", encoding="utf-8")

    monkeypatch.setattr(tool, "CATALOG_DIR", cat)
    monkeypatch.setattr(tool, "source_files", lambda: [src])

    rc = tool.cmd_check(Namespace(quiet=False, max_report=-1))
    out = capsys.readouterr().out
    assert rc == 1
    assert "en       invalid structure or duplicate keys  FAIL" in out
    assert "invalid=1" in out
    assert "placeholders=1" in out
    assert "plurals=1" in out
    assert "invalid catalog" in out
    # Negative --max-report is clamped to 0 (no detail lines printed).
    assert "    invalid:" not in out
