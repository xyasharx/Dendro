"""Flatpak manifest contracts that no gate can execute.

CI only runs ``flatpak-builder --show-manifest``, which parses the manifest and
proves nothing about what a build would install. The invariants asserted here are
the ones whose silent decay would either break the build or quietly widen it:

* ``runtime-version``, ``sdk`` and ``base-version`` name one BaseApp branch.
  ``com.riverbankcomputing.PyQt.BaseApp`` 6.11 is built against
  ``org.kde.Platform``/``org.kde.Sdk`` 6.11 and is the newest branch Flathub
  publishes, so the three pins can only move together.
* ``BASEAPP_REMOVE_WEBENGINE`` and ``cleanup-commands: /app/cleanup-BaseApp.sh``
  are a pair: BaseApp 6.11's ``cleanup.sh`` deletes QtWebEngine only when that
  environment variable is set, and only that cleanup script does the deleting.
* Every Python dependency is an offline, ``sha256``-pinned wheel exactly as the
  BaseApp itself installs them (``pip3 install --no-index --no-find-links``).
* The ``dir`` source skips each artifact directory this repository's own tooling
  creates, because flatpak-builder matches ``skip`` entries as exact relative
  paths (``g_file_equal`` in ``builder-flatpak-utils.c``) with no globbing, so an
  unlisted build tree is copied into the next build's source.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = PROJECT_ROOT / "io.github.xyasharx.Dendro.yml"
APP_ID = "io.github.xyasharx.Dendro"
DESKTOP_PATH = PROJECT_ROOT / "data" / f"{APP_ID}.desktop"


def _manifest() -> dict[str, Any]:
    # PyYAML parses the manifest; CI, ``%check`` and the README dev install all
    # provide python3-pyyaml, and the suite forbids pytest.importorskip.
    import yaml

    loaded = yaml.safe_load(MANIFEST_PATH.read_text(encoding="utf-8"))
    assert isinstance(loaded, dict)
    return loaded


def _string_list(value: Any) -> list[str]:
    assert isinstance(value, list)
    return [str(item) for item in value]


def _modules(manifest: dict[str, Any]) -> list[dict[str, Any]]:
    modules = manifest["modules"]
    assert isinstance(modules, list) and modules
    for module in modules:
        assert isinstance(module, dict)
    return modules


def _dendro_module(manifest: dict[str, Any]) -> dict[str, Any]:
    return next(item for item in _modules(manifest) if item["name"] == "dendro")


def _commands(module: dict[str, Any]) -> list[str]:
    return _string_list(module.get("build-commands", []))


def test_runtime_sdk_and_baseapp_pins_name_one_shared_branch() -> None:
    manifest = _manifest()

    assert manifest["id"] == APP_ID
    assert manifest["runtime"] == "org.kde.Platform"
    assert manifest["sdk"] == "org.kde.Sdk"
    assert manifest["base"] == "com.riverbankcomputing.PyQt.BaseApp"

    runtime_version = str(manifest["runtime-version"])
    assert re.fullmatch(r"\d+\.\d+", runtime_version)
    # A BaseApp branch is built against one runtime branch; splitting them fails
    # before any module runs, and CI cannot see it.
    assert str(manifest["base-version"]) == runtime_version


def test_baseapp_cleanup_strips_webengine_only_with_the_env_switch() -> None:
    manifest = _manifest()

    build_options = manifest["build-options"]
    assert isinstance(build_options, dict)
    env = build_options["env"]
    assert isinstance(env, dict)
    assert str(env["BASEAPP_REMOVE_WEBENGINE"]) == "1"
    # BaseApp 6.11 only removes QtWebEngine/PyQtWebEngine from the branch's
    # cleanup-BaseApp.sh, so dropping either half keeps ~250 MB of WebEngine.
    assert _string_list(manifest["cleanup-commands"]) == ["/app/cleanup-BaseApp.sh"]


def test_launcher_command_matches_the_installed_wrapper_and_desktop_entry() -> None:
    manifest = _manifest()
    command = str(manifest["command"])
    joined = "\n".join(_commands(_dendro_module(manifest)))

    assert command == "dendro"
    assert f"cat > /app/bin/{command} <<'EOF'" in joined
    assert f"chmod 0755 /app/bin/{command}" in joined
    assert f'exec python3 -s -m {command} "$@"' in joined
    assert (
        'export PYTHONPATH="/app/share/dendro${PYTHONPATH:+:${PYTHONPATH}}"' in joined
    )

    desktop_exec = next(
        line.removeprefix("Exec=").replace(" %f", "")
        for line in DESKTOP_PATH.read_text(encoding="utf-8").splitlines()
        if line.startswith("Exec=")
    )
    assert desktop_exec == command


def test_python_dependencies_are_offline_hash_pinned_wheels_only() -> None:
    manifest = _manifest()
    manifest_text = MANIFEST_PATH.read_text(encoding="utf-8")

    # No networked resolver and no plain-text transport anywhere in the input set.
    assert "--find-links" not in manifest_text
    assert "http://" not in manifest_text

    installed_wheels: list[str] = []
    for module in _modules(manifest):
        for command in _commands(module):
            if "pip install" not in command:
                continue
            assert "--no-index" in command
            assert "--no-deps" in command
            assert "--no-build-isolation" in command
            assert "--prefix=/app" in command
            wheel = re.fullmatch(r".*\s([A-Za-z0-9_.+-]+\.whl)", command)
            assert wheel is not None, command
            installed_wheels.append(wheel.group(1))
    assert installed_wheels

    pinned_sources: dict[str, dict[str, Any]] = {}
    for module in _modules(manifest):
        sources = module.get("sources", [])
        for source in sources:
            if source.get("type") != "file":
                continue
            url = str(source["url"])
            filename = url.rsplit("/", 1)[-1]
            assert url.startswith("https://files.pythonhosted.org/packages/")
            assert re.fullmatch(r"[0-9a-f]{64}", str(source["sha256"])), filename
            pinned_sources[filename] = source

    assert set(installed_wheels) == set(pinned_sources)


def test_source_skip_covers_every_ignored_build_artifact_directory() -> None:
    manifest = _manifest()
    dir_source = next(
        source
        for source in _dendro_module(manifest)["sources"]
        if source["type"] == "dir"
    )

    assert dir_source["path"] == "."
    skip = _string_list(dir_source["skip"])
    # flatpak-builder compares resolved paths with g_file_equal: patterns would
    # never match anything.
    assert not [entry for entry in skip if "*" in entry or "/" in entry]

    artifact_comment = "# flatpak / appimage / rpm build artifacts"
    directories: set[str] = set()
    capture = False
    for raw_line in (
        (PROJECT_ROOT / ".gitignore").read_text(encoding="utf-8").split("\n")
    ):
        line = raw_line.strip()
        if line.startswith("#"):
            capture = line.lower() == artifact_comment
            continue
        if capture and line.endswith("/") and "*" not in line:
            directories.add(line.rstrip("/"))

    assert directories
    assert directories - set(skip) == set()


def test_every_installed_share_file_exists_and_carries_the_app_id() -> None:
    manifest = _manifest()
    commands = _commands(_dendro_module(manifest))

    # The desktop entry is rewritten in-tree by the sed step below, so only the
    # files that come straight from the checkout have to exist here.
    generated = {
        match.group(1)
        for command in commands
        if (match := re.search(r"> (\S+\.desktop)$", command))
    }
    assert generated == {f"{APP_ID}.desktop"}

    installed = [
        match.groups()
        for command in commands
        if (match := re.fullmatch(r"install -Dm0644 (\S+) (/app/\S+)", command))
    ]
    assert installed
    for source_path, destination in installed:
        assert APP_ID in destination.rsplit("/", 1)[-1]
        if source_path in generated:
            continue
        assert (PROJECT_ROOT / source_path).is_file(), source_path

    destinations = {destination for _, destination in installed}
    assert f"/app/share/applications/{APP_ID}.desktop" in destinations
    assert f"/app/share/metainfo/{APP_ID}.metainfo.xml" in destinations

    metainfo = ET.parse(PROJECT_ROOT / "data" / f"{APP_ID}.metainfo.xml").getroot()
    assert metainfo.findtext("id") == APP_ID

    # The sandbox rewrites the desktop entry: no host RPM MIME claim, no file
    # arguments handed to the wrapper, and the exported icon name is the app ID.
    rewrite = next(command for command in commands if "sed" in command)
    assert "'/^MimeType=/d'" in rewrite
    assert "'s/[[:space:]]*%[fFuU]$//'" in rewrite
    assert f"'s/^Icon=.*/Icon={APP_ID}/'" in rewrite
    assert DESKTOP_PATH.read_text(encoding="utf-8").startswith("[Desktop Entry]")
