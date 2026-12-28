"""AppImage toolchain contracts: input pins, flavors, and assembly order.

CI only syntax-checks ``build_appimage.sh``; the bundle is assembled in the
release workflow from downloaded inputs that no PR ever executes. These tests
hold the recorded decisions in place so a future "bump" cannot quietly undo
them:

* every download is an https URL whose sha256 is recorded next to it, and all
  downloads go through ``download_verified``;
* the CPython archive is python-build-standalone's ``install_only_stripped``
  build of the baseline ``x86_64`` target, taken from a dated release whose tag
  also appears in the asset name;
* appimagetool and the type2 runtime stay on tagged releases - never the moving
  ``continuous`` asset - and the runtime is handed to appimagetool explicitly so
  it cannot fetch a mutable one at packaging time;
* the PyQt6/Qt6/sip wheels carry the interpreter tags the bundled CPython can
  load, and pip runs offline against a ``--require-hashes`` requirements file;
* the XCB helper libraries are Ubuntu 22.04 packages (the same release the
  release workflow builds on) whose sonames are installed *and* ldd-checked.
"""

from __future__ import annotations

import re
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = PROJECT_ROOT / "build_appimage.sh"
SCRIPT = SCRIPT_PATH.read_text(encoding="utf-8")
SHA256_RE = re.compile(r"[0-9a-f]{64}")

_URL_RE = re.compile(r"^readonly (\w+)_URL='([^']+)'$", re.MULTILINE)
_SHA_RE = re.compile(r"^readonly (\w+)_SHA256='([0-9a-f]{64})'$", re.MULTILINE)
_PYTHON_RUNTIME_RE = re.compile(
    r"^https://github\.com/astral-sh/python-build-standalone/releases/download/"
    r"(?P<tag>\d{8})/cpython-(?P<version>\d+\.\d+\.\d+)%2B(?P=tag)"
    r"-x86_64-unknown-linux-gnu-install_only_stripped\.tar\.gz$"
)
_TAGGED_GITHUB_ASSET_RE = re.compile(
    r"^https://github\.com/(?P<repo>[\w.-]+/[\w.-]+)/releases/download/"
    r"(?P<tag>[\w.-]+)/(?P<asset>[\w.-]+)$"
)
_DEB_BUNDLE_RE = re.compile(
    r"^\s*'(?P<soname>[\w.+-]+)\|(?P<url>https://archive\.ubuntu\.com/ubuntu/pool/"
    r"(?P<component>main|universe)/(?P<prefix>[a-z0-9]+)/(?P<source>[\w.+-]+)/"
    r"(?P<filename>[\w.+~-]+\.deb))\|(?P<sha256>[0-9a-f]{64})'$",
    re.MULTILINE,
)


def _pins() -> dict[str, tuple[str, str]]:
    urls = dict(_URL_RE.findall(SCRIPT))
    digests = dict(_SHA_RE.findall(SCRIPT))
    assert urls, "no readonly URL pins found"
    assert set(urls) == set(digests), set(urls) ^ set(digests)
    return {name: (urls[name], digests[name]) for name in urls}


def test_every_download_is_https_hashed_and_goes_through_download_verified() -> None:
    pins = _pins()
    assert {"PYTHON", "APPIMAGETOOL", "APPIMAGE_RUNTIME"} <= set(pins)
    for name, (url, digest) in pins.items():
        assert url.startswith("https://"), name
        assert "http://" not in url, name
        assert SHA256_RE.fullmatch(digest), name

    assert SCRIPT.startswith("#!/usr/bin/env bash")
    assert "set -euo pipefail" in SCRIPT
    # The single hardening point for every fetched input.
    verifier = SCRIPT.split("download_verified() {", 1)[1].split("\n}", 1)[0]
    for flag in ("--fail", "--proto '=https'", "--proto-redir '=https'", "--tlsv1.2"):
        assert flag in verifier, flag
    assert "sha256sum --check --status" in verifier

    # The curl-fetched artifacts go through that helper; the wheels are fetched
    # by pip under --require-hashes instead.
    for name in ("PYTHON", "APPIMAGETOOL", "APPIMAGE_RUNTIME"):
        assert f'download_verified "${name}_URL"' in SCRIPT, name


def test_cpython_archive_is_the_documented_stripped_baseline_build() -> None:
    url, _ = _pins()["PYTHON"]
    match = _PYTHON_RUNTIME_RE.fullmatch(url)
    assert match is not None, url
    # Baseline x86_64 only: v2/v3 archives crash on CPUs older than ~2008/~2013.
    for forbidden in ("x86_64_v2", "x86_64_v3", "x86_64-unknown-linux-gnu-full"):
        assert forbidden not in url
    assert "install_only" in url
    assert "_stripped" in url
    version = match.group("version")
    assert version.startswith("3.")


def test_appimagetool_and_runtime_stay_on_tagged_releases() -> None:
    pins = _pins()
    for name, repo, asset in (
        ("APPIMAGETOOL", "AppImage/appimagetool", "appimagetool-x86_64.AppImage"),
        ("APPIMAGE_RUNTIME", "AppImage/type2-runtime", "runtime-x86_64"),
    ):
        url, _ = pins[name]
        match = _TAGGED_GITHUB_ASSET_RE.fullmatch(url)
        assert match is not None, url
        assert match.group("repo") == repo
        assert match.group("asset") == asset
        assert match.group("tag") not in {"continuous", "old"}, name
        assert re.fullmatch(r"\d+(\.\d+)*", match.group("tag")), name

    # A mutable runtime download at packaging time would sidestep both pins.
    for name, (url, _) in pins.items():
        assert "/download/continuous/" not in url, name
        assert "/releases/download/old/" not in url, name
    assert "--appimage-extract" in SCRIPT
    assert '--runtime-file "$APPIMAGE_RUNTIME"' in SCRIPT
    assert 'APPIMAGETOOL_RUNTIME_FILE="$(pwd)/$APPIMAGE_RUNTIME"' in SCRIPT


def test_pinned_wheels_match_the_bundled_interpreter_and_install_offline() -> None:
    pins = _pins()
    python_version = _PYTHON_RUNTIME_RE.fullmatch(pins["PYTHON"][0]).group("version")
    major, minor, _ = python_version.split(".")
    cp_tag = f"cp{major}{minor}"

    pyqt6_url = pins["PYQT6"][0]
    assert re.fullmatch(
        r".+/pyqt6-\d+\.\d+\.\d+-cp\d+-abi3-manylinux_2_34_x86_64\.whl", pyqt6_url
    ), pyqt6_url
    assert re.fullmatch(
        r".+/pyqt6_qt6-\d+\.\d+\.\d+-py3-none-manylinux_2_34_x86_64\.whl",
        pins["PYQT6_QT6"][0],
    ), pins["PYQT6_QT6"][0]

    # sip ships per-interpreter binaries, so its tag must match the bundled
    # CPython exactly instead of relying on abi3 forward compatibility.
    sip_url = pins["PYQT6_SIP"][0]
    sip_wheel = sip_url.rsplit("/", 1)[-1]
    assert f"-{cp_tag}-{cp_tag}-" in sip_wheel, sip_wheel
    assert sip_wheel.endswith("_x86_64.whl"), sip_wheel

    requirements = SCRIPT.split('cat > "$APPDIR/requirements-appimage.txt" <<EOF', 1)
    assert len(requirements) == 2
    block = requirements[1].split("EOF", 1)[0]
    pinned_lines = [line.strip() for line in block.splitlines() if line.strip()]
    assert len(pinned_lines) == 5
    referenced: set[str] = set()
    for line in pinned_lines:
        match = re.fullmatch(
            r"[\w-]+ @ \$\{(\w+)_URL\} --hash=sha256:\$\{\1_SHA256\}", line
        )
        assert match is not None, line
        referenced.add(match.group(1))
    assert referenced == {
        "PYQT6",
        "PYQT6_QT6",
        "PYQT6_SIP",
        "DEFUSEDXML",
        "JEEPNEY",
    }

    install = SCRIPT.split("-m pip install", 1)[1].split("\n", 6)
    joined = "\n".join(install)
    for flag in (
        "--disable-pip-version-check",
        "--no-cache-dir",
        "--no-deps",
        "--only-binary=:all:",
        "--require-hashes",
        "--requirement",
    ):
        assert flag in joined, flag
    # The bundle's own interpreter installs the wheels, never a host pip.
    assert '"$BUNDLED_PYTHON" -m pip install' in SCRIPT


def test_xcb_helper_libraries_are_pinned_jammy_packages_that_are_verified() -> None:
    bundles = _DEB_BUNDLE_RE.findall(SCRIPT)
    entries = _DEB_BUNDLE_RE.finditer(SCRIPT)
    sonames = [match.group("soname") for match in entries]
    assert len(sonames) == len(bundles) == 9
    assert len(set(sonames)) == len(sonames)

    for match in _DEB_BUNDLE_RE.finditer(SCRIPT):
        # The .deb must actually ship the library the manifest asks for.
        stem = match.group("soname").split(".so.")[0]
        assert match.group("filename").startswith(f"{stem}"), match.group("soname")
        assert SHA256_RE.fullmatch(match.group("sha256"))

    # The bundled libraries are Ubuntu 22.04 (jammy) builds, so the AppImage has
    # to be assembled on that release: a newer runner would ship libraries whose
    # glibc/XCB baseline no longer matches the recorded ABI target.
    release_workflow = (
        PROJECT_ROOT / ".github" / "workflows" / "release.yml"
    ).read_text(encoding="utf-8")
    appimage_job = release_workflow.split("build-appimage:", 1)[1].split(
        "\n  build-", 1
    )[0]
    assert "runs-on: ubuntu-22.04" in appimage_job
    assert "Ubuntu 22.04" in SCRIPT

    for function in ("bundle_qt_xcb_runtime() {", "verify_qt_xcb_runtime() {"):
        body = SCRIPT.split(function, 1)[1].split("\n}", 1)[0]
        assert '"${QT_XCB_RUNTIME_BUNDLES[@]}"' in body, function
    verify_body = SCRIPT.split("verify_qt_xcb_runtime() {", 1)[1].split("\n}", 1)[0]
    assert "ldd" in verify_body
    assert "not found/" in verify_body


def test_builder_keeps_its_output_and_environment_guards() -> None:
    assert "readonly ARCH='x86_64'" in SCRIPT
    assert 'readonly OUTPUT_APPIMAGE="${APP_NAME}-${ARCH}.AppImage"' in SCRIPT
    assert "This build script only supports an %s build host" in SCRIPT
    assert "AppImage creation did not produce a non-empty" in SCRIPT
    assert "Bundled locale catalog count mismatch" in SCRIPT
    assert 'cp -a dendro pyproject.toml "$APPDIR/usr/app/"' in SCRIPT

    apprun = (PROJECT_ROOT / "data" / "AppRun").read_text(encoding="utf-8")
    # Host desktop handoffs need the pre-bundle environment back.
    assert 'export "DENDRO_ORIG_${_dendro_env_var}=${!_dendro_env_var}"' in apprun
    assert 'exec "$PYTHON_BIN" -s -m dendro "$@"' in apprun
    # The entry point must not hardcode the CPython minor version.
    assert re.search(r'"\$\{APPDIR\}"/usr/lib/python3\.\*/site-packages', apprun)
