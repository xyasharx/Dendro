"""Regression tests for Component 31 packaging, CI workflow, and tooling hardening."""

from __future__ import annotations

import ast
import importlib.util
import io
import os
import re
import shutil
import ssl
import stat
import subprocess
import sys
import tomllib
import urllib.request
from datetime import date
from pathlib import Path
from typing import Any

import defusedxml.ElementTree as ET
import pytest

PROJECT_ROOT = Path(__file__).parents[1]

_UPDATER_SPEC = importlib.util.spec_from_file_location(
    "dendro_update_release_pins_c31",
    PROJECT_ROOT / "tools" / "update_release_pins.py",
)
assert _UPDATER_SPEC is not None and _UPDATER_SPEC.loader is not None
updater = importlib.util.module_from_spec(_UPDATER_SPEC)
sys.modules[_UPDATER_SPEC.name] = updater
_UPDATER_SPEC.loader.exec_module(updater)

_TAG_SPEC = importlib.util.spec_from_file_location(
    "dendro_verify_release_tag_c31",
    PROJECT_ROOT / "tools" / "verify_release_tag.py",
)
assert _TAG_SPEC is not None and _TAG_SPEC.loader is not None
verify_tag = importlib.util.module_from_spec(_TAG_SPEC)
sys.modules[_TAG_SPEC.name] = verify_tag
_TAG_SPEC.loader.exec_module(verify_tag)

_SHA_A = "a" * 64
_SHA_B = "b" * 64
_SHA_C = "c" * 64
_SHA_D = "d" * 64
_SHA_E = "e" * 64
_SHA_F = "f" * 64


def _sample_catalog() -> dict[str, Any]:
    return {
        "https://api.github.com/repos/astral-sh/python-build-standalone/releases?per_page=5": [
            {
                "tag_name": "20261201",
                "draft": False,
                "prerelease": False,
                "assets": [
                    {
                        "name": "cpython-3.15.3+20261201-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz",
                        "digest": f"sha256:{_SHA_A}",
                        "browser_download_url": (
                            "https://github.com/astral-sh/python-build-standalone/releases/download/"
                            "20261201/cpython-3.15.3%2B20261201-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz"
                        ),
                    }
                ],
            }
        ],
        "https://api.github.com/repos/actions/python-versions/contents/versions-manifest.json": [
            {
                "version": "3.15.3",
                "stable": True,
                "files": [
                    {"platform": "linux", "platform_version": "22.04", "arch": "x64"},
                    {"platform": "linux", "platform_version": "24.04", "arch": "x64"},
                ],
            }
        ],
        "https://api.github.com/repos/AppImage/appimagetool/releases?per_page=10": [
            {
                "tag_name": "1.9.2",
                "draft": False,
                "prerelease": False,
                "assets": [
                    {
                        "name": "appimagetool-x86_64.AppImage",
                        "digest": f"sha256:{_SHA_B}",
                        "browser_download_url": (
                            "https://github.com/AppImage/appimagetool/releases/download/"
                            "1.9.2/appimagetool-x86_64.AppImage"
                        ),
                    }
                ],
            }
        ],
        "https://api.github.com/repos/AppImage/type2-runtime/releases?per_page=10": [
            {
                "tag_name": "20260101",
                "draft": False,
                "prerelease": False,
                "assets": [
                    {
                        "name": "runtime-x86_64",
                        "digest": f"sha256:{_SHA_C}",
                        "browser_download_url": (
                            "https://github.com/AppImage/type2-runtime/releases/download/"
                            "20260101/runtime-x86_64"
                        ),
                    }
                ],
            }
        ],
        "https://pypi.org/pypi/PyQt6/json": {
            "releases": {
                "6.12.2": [
                    {
                        "filename": "pyqt6-6.12.2-cp310-abi3-manylinux_2_34_x86_64.whl",
                        "url": "https://files.pythonhosted.org/packages/xx/pyqt6-6.12.2-cp310-abi3-manylinux_2_34_x86_64.whl",
                        "digests": {"sha256": _SHA_D},
                    }
                ],
                "6.11.0": [
                    {
                        "filename": "pyqt6-6.11.0-cp310-abi3-manylinux_2_34_x86_64.whl",
                        "url": "https://files.pythonhosted.org/packages/xx/pyqt6-6.11.0-cp310-abi3-manylinux_2_34_x86_64.whl",
                        "digests": {"sha256": _SHA_D},
                    }
                ],
            }
        },
        "https://pypi.org/pypi/PyQt6/6.12.2/json": {
            "info": {"requires_dist": ["PyQt6-sip (>=13.13)", "PyQt6-Qt6 (>=6.12.0)"]},
            "urls": [
                {
                    "filename": "pyqt6-6.12.2-cp310-abi3-manylinux_2_34_x86_64.whl",
                    "url": "https://files.pythonhosted.org/packages/xx/pyqt6-6.12.2-cp310-abi3-manylinux_2_34_x86_64.whl",
                    "digests": {"sha256": _SHA_D},
                }
            ],
        },
        "https://pypi.org/pypi/PyQt6/6.11.0/json": {
            "info": {"requires_dist": ["PyQt6-sip (>=13.13)", "PyQt6-Qt6 (>=6.11.0)"]},
            "urls": [
                {
                    "filename": "pyqt6-6.11.0-cp310-abi3-manylinux_2_34_x86_64.whl",
                    "url": "https://files.pythonhosted.org/packages/xx/pyqt6-6.11.0-cp310-abi3-manylinux_2_34_x86_64.whl",
                    "digests": {"sha256": _SHA_D},
                }
            ],
        },
        "https://pypi.org/pypi/PyQt6-Qt6/json": {
            "releases": {
                "6.12.1": [
                    {
                        "filename": "pyqt6_qt6-6.12.1-py3-none-manylinux_2_34_x86_64.whl",
                        "url": "https://files.pythonhosted.org/packages/xx/pyqt6_qt6-6.12.1-py3-none-manylinux_2_34_x86_64.whl",
                        "digests": {"sha256": _SHA_E},
                    }
                ]
            }
        },
        "https://pypi.org/pypi/PyQt6-sip/json": {
            "releases": {
                "13.13.2": [
                    {
                        "filename": "pyqt6_sip-13.13.2-cp315-cp315-manylinux1_x86_64.manylinux_2_5_x86_64.whl",
                        "url": "https://files.pythonhosted.org/packages/xx/pyqt6_sip-13.13.2-cp315-cp315-manylinux1_x86_64.manylinux_2_5_x86_64.whl",
                        "digests": {"sha256": _SHA_F},
                    }
                ]
            }
        },
        "https://pypi.org/pypi/defusedxml/json": {
            "releases": {
                "0.7.1": [
                    {
                        "filename": "defusedxml-0.7.1-py2.py3-none-any.whl",
                        "url": "https://files.pythonhosted.org/packages/xx/defusedxml-0.7.1-py2.py3-none-any.whl",
                        "digests": {"sha256": _SHA_A},
                    }
                ]
            }
        },
        "https://pypi.org/pypi/jeepney/json": {
            "releases": {
                "0.9.1": [
                    {
                        "filename": "jeepney-0.9.1-py3-none-any.whl",
                        "url": "https://files.pythonhosted.org/packages/xx/jeepney-0.9.1-py3-none-any.whl",
                        "digests": {"sha256": _SHA_B},
                    }
                ]
            }
        },
        "https://pypi.org/pypi/build/json": {
            "releases": {"1.7.0": [{"yanked": False}]}
        },
        "https://pypi.org/pypi/setuptools/json": {
            "releases": {"85.0.0": [{"yanked": False}]}
        },
    }


def _copy_pin_repo(root: Path) -> None:
    (root / ".github" / "workflows").mkdir(parents=True)
    for rel in (
        "pyproject.toml",
        "build_appimage.sh",
        ".github/workflows/release.yml",
        "io.github.xyasharx.Dendro.yml",
    ):
        src = PROJECT_ROOT / rel
        dst = root / rel
        shutil.copy2(src, dst)


# ---------------------------------------------------------------------------
# tools/update_release_pins.py
# ---------------------------------------------------------------------------


def test_https_opener_excludes_non_https_handlers_and_enforces_tls12() -> None:
    opener = updater._build_https_opener()
    handler_types = tuple(type(handler) for handler in opener.handlers)
    assert urllib.request.HTTPHandler not in handler_types
    assert urllib.request.FTPHandler not in handler_types
    assert urllib.request.FileHandler not in handler_types
    assert urllib.request.HTTPSHandler in handler_types

    https_handler = next(
        h for h in opener.handlers if isinstance(h, urllib.request.HTTPSHandler)
    )
    context = getattr(https_handler, "_context", None)
    assert isinstance(context, ssl.SSLContext)
    assert context.minimum_version >= ssl.TLSVersion.TLSv1_2


@pytest.mark.parametrize(
    ("url", "pattern"),
    [
        ("http://pypi.org/pypi/PyQt6/json", "Refusing non-HTTPS"),
        ("file:///etc/passwd", "Refusing non-HTTPS"),
        ("ftp://pypi.org/file", "Refusing non-HTTPS"),
        ("https://user:pass@pypi.org/pypi/PyQt6/json", "embedded credentials"),
        ("https://evil.example/pypi/PyQt6/json", "untrusted host"),
        ("https://pypi.org/pypi/PyQt6/json\r\nX-Injected: 1", "control characters"),
        ("https://pypi.org/pypi/PyQt6/json\x00", "control characters"),
    ],
)
def test_validate_metadata_url_rejects_unsafe_inputs(url: str, pattern: str) -> None:
    with pytest.raises(ValueError, match=pattern):
        updater._validate_metadata_url(url)


def test_redirect_handler_restricts_targets_and_strips_auth_off_api_host() -> None:
    handler = updater._HttpsOnlyRedirectHandler()
    req = urllib.request.Request(
        "https://api.github.com/repos/actions/python-versions/contents/versions-manifest.json",
        headers={
            "Authorization": "Bearer secret-token",
            "Cookie": "session=abc",
            "Proxy-Authorization": "Basic xyz",
        },
    )

    off_host = handler.redirect_request(
        req,
        io.BytesIO(),
        302,
        "Found",
        {},
        "https://raw.githubusercontent.com/actions/python-versions/main/versions-manifest.json",
    )
    assert off_host is not None
    assert not off_host.has_header("Authorization")
    assert not off_host.has_header("Cookie")
    assert not off_host.has_header("Proxy-authorization")

    same_host = handler.redirect_request(
        req,
        io.BytesIO(),
        302,
        "Found",
        {},
        "https://api.github.com/repositories/12345/releases",
    )
    assert same_host is not None
    assert same_host.get_header("Authorization") == "Bearer secret-token"

    for bad_target in (
        "http://api.github.com/downgrade",
        "file:///etc/shadow",
        "https://evil.example/steal",
        "https://user:pw@raw.githubusercontent.com/file",
    ):
        with pytest.raises(ValueError):
            handler.redirect_request(req, io.BytesIO(), 302, "Found", {}, bad_target)


def test_default_fetch_json_rejects_bad_token_and_oversized_response(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "bad\r\ntoken")
    with pytest.raises(ValueError, match="control characters"):
        updater._default_fetch_json("https://api.github.com/repos/x/y/releases")

    monkeypatch.delenv("GITHUB_TOKEN", raising=False)

    class _FakeResponse(io.BytesIO):
        def __enter__(self) -> _FakeResponse:
            return self

        def __exit__(self, *_args: object) -> None:
            self.close()

    class _FakeOpener:
        def open(self, _req: Any, timeout: int) -> _FakeResponse:
            assert timeout == updater._REQUEST_TIMEOUT_SECONDS
            return _FakeResponse(b"x" * (updater._MAX_RESPONSE_BYTES + 1))

    monkeypatch.setattr(updater, "_build_https_opener", lambda: _FakeOpener())
    with pytest.raises(ValueError, match="exceeded"):
        updater._default_fetch_json("https://pypi.org/pypi/PyQt6/json")


def test_release_resolvers_reject_error_dicts_and_unsafe_tags_or_urls() -> None:
    with pytest.raises(ValueError, match="JSON list"):
        updater._resolve_python_runtime({"message": "rate limited"}, set(), set(), (3,))
    with pytest.raises(ValueError, match="JSON list"):
        updater._resolve_github_release_asset(
            {"message": "rate limited"}, repo_prefix="o/r", asset_name="a"
        )

    malicious_releases = [
        "not-a-mapping",
        {
            "tag_name": "../escape",
            "assets": [
                {
                    "name": "a",
                    "digest": f"sha256:{_SHA_A}",
                    "browser_download_url": "https://github.com/o/r/releases/download/../escape/a",
                }
            ],
        },
        {
            "tag_name": "1.0.0",
            "assets": [
                {
                    "name": "a",
                    "digest": f"sha256:{_SHA_A}",
                    "browser_download_url": "https://github.com/o/r/releases/download/1.0.0/a'injected",
                }
            ],
        },
    ]
    with pytest.raises(RuntimeError, match="No immutable GitHub release asset"):
        updater._resolve_github_release_asset(
            malicious_releases, repo_prefix="o/r", asset_name="a"
        )


def test_select_pypi_wheel_rejects_mismatched_and_unsafe_urls() -> None:
    bad_meta = {
        "releases": {
            "1.0.0": [
                {
                    "filename": "pkg-1.0.0-py3-none-any.whl",
                    "url": "https://files.pythonhosted.org/packages/xx/other-1.0.0-py3-none-any.whl",
                    "digests": {"sha256": _SHA_A},
                },
                {
                    "filename": "pkg-1.0.0-py3-none-any.whl",
                    "url": "https://files.pythonhosted.org/packages/x'y/pkg-1.0.0-py3-none-any.whl",
                    "digests": {"sha256": _SHA_A},
                },
            ]
        }
    }
    with pytest.raises(RuntimeError, match="No compatible wheel"):
        updater._select_pypi_wheel(bad_meta, python_major_minor=(3, 15))


def test_satisfies_specifier_compatible_release_post_and_single_segment() -> None:
    assert updater._satisfies_specifier_set("6.12.1", "~=6.12.0.post1")
    assert not updater._satisfies_specifier_set("6.13.0", "~=6.12.0.post1")
    assert not updater._satisfies_specifier_set("6.0.0", "~=6")
    assert updater._satisfies_specifier_set("6.12.5", "~=6.12")
    assert not updater._satisfies_specifier_set("7.0.0", "~=6.12")


def test_resolve_latest_pins_honors_pyqt6_spec_and_caps_probes(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    pyproject = repo / "pyproject.toml"
    pyproject.write_text(
        '[project]\nrequires-python = ">=3.12"\n'
        'dependencies = ["PyQt6>=6.6.0,<6.12.0", "defusedxml>=0.7.1", "jeepney>=0.9.0"]\n',
        encoding="utf-8",
    )
    catalog = _sample_catalog()
    pins = updater.resolve_latest_pins(
        pyproject_path=pyproject, fetch_json=lambda url: catalog[url]
    )
    assert pins.pyqt6.version == "6.11.0"

    # Missing [project] table raises ValueError cleanly.
    bad_pyproject = repo / "bad.toml"
    bad_pyproject.write_text("[build-system]\nrequires = []\n", encoding="utf-8")
    with pytest.raises(ValueError, match=r"\[project\] table"):
        updater.resolve_latest_pins(
            pyproject_path=bad_pyproject, fetch_json=lambda url: catalog[url]
        )

    # Probe cap stops scanning after _MAX_PYQT6_VERSIONS_TO_PROBE versions.
    many_releases = {
        f"6.10.{i}": [
            {
                "filename": f"pyqt6-6.10.{i}-cp310-abi3-manylinux_2_34_x86_64.whl",
                "url": f"https://files.pythonhosted.org/packages/xx/pyqt6-6.10.{i}-cp310-abi3-manylinux_2_34_x86_64.whl",
                "digests": {"sha256": _SHA_D},
            }
        ]
        for i in range(updater._MAX_PYQT6_VERSIONS_TO_PROBE + 10)
    }
    catalog["https://pypi.org/pypi/PyQt6/json"] = {"releases": many_releases}
    probed_urls: list[str] = []

    def _counting_fetch(url: str) -> Any:
        if re.fullmatch(r"https://pypi\.org/pypi/PyQt6/6\.10\.\d+/json", url):
            probed_urls.append(url)
            return {
                "info": {"requires_dist": ["PyQt6-Qt6 (>=99.0)"]},
                "urls": [],
            }
        return catalog[url]

    with pytest.raises(RuntimeError, match="mutually compatible"):
        updater.resolve_latest_pins(
            pyproject_path=pyproject, fetch_json=_counting_fetch
        )
    assert len(probed_urls) == updater._MAX_PYQT6_VERSIONS_TO_PROBE


def test_apply_updates_is_all_or_nothing_and_preserves_exec_mode(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    _copy_pin_repo(repo)
    appimage = repo / "build_appimage.sh"
    release_yml = repo / ".github" / "workflows" / "release.yml"
    flatpak = repo / "io.github.xyasharx.Dendro.yml"
    appimage.chmod(0o755)

    orig_appimage = appimage.read_text(encoding="utf-8")
    orig_release = release_yml.read_text(encoding="utf-8")
    catalog = _sample_catalog()
    pins = updater.resolve_latest_pins(
        pyproject_path=repo / "pyproject.toml", fetch_json=lambda url: catalog[url]
    )

    # Break the last target (Flatpak manifest) -> neither earlier file is mutated.
    flatpak.write_text("id: io.github.xyasharx.Dendro\nmodules: []\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Could not locate defusedxml"):
        updater.apply_updates(repo, pins, write=True)
    assert appimage.read_text(encoding="utf-8") == orig_appimage
    assert release_yml.read_text(encoding="utf-8") == orig_release

    # Restore Flatpak manifest -> write succeeds atomically and preserves 0o755.
    shutil.copy2(PROJECT_ROOT / "io.github.xyasharx.Dendro.yml", flatpak)
    changes = updater.apply_updates(repo, pins, write=True)
    assert changes
    assert stat.S_IMODE(appimage.stat().st_mode) == 0o755
    assert list(repo.glob(".*.tmp")) == []


def test_update_pins_rejects_unsafe_version_and_escapes_markdown() -> None:
    with pytest.raises(ValueError, match="Unsafe version"):
        updater._validate_version_for_pin("1.0.0\\g<1>", "build")
    with pytest.raises(ValueError, match="Unsafe version"):
        updater._validate_version_for_pin("1.0.0'bad", "build")
    with pytest.raises(ValueError, match="Unsafe artifact URL"):
        updater._validate_artifact_for_pin(
            updater.ResolvedArtifact("1.0", "https://example.com/a'b", _SHA_A), "x"
        )

    table = updater.format_markdown_summary(
        [updater.PinChange("comp|1", "old`val", "new\nval|2")]
    )
    assert r"comp\|1" in table
    assert "`old'val`" in table
    assert r"`new val\|2`" in table


def test_update_pins_cli_flags_and_error_exit(tmp_path: Path) -> None:
    with pytest.raises(SystemExit) as exc_info:
        updater.main(["--wr"])
    assert exc_info.value.code == 2

    missing_repo = tmp_path / "empty"
    missing_repo.mkdir()
    result = subprocess.run(
        [
            sys.executable,
            str(PROJECT_ROOT / "tools" / "update_release_pins.py"),
            "--repo-root",
            str(missing_repo),
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert result.returncode == 2
    assert "Release pin update failed" in result.stderr


# ---------------------------------------------------------------------------
# tools/verify_release_tag.py & setup.py
# ---------------------------------------------------------------------------


def test_verify_release_tag_rejects_abbrev_and_control_chars(tmp_path: Path) -> None:
    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text('[project]\nversion = "1.2.3"\n', encoding="utf-8")

    with pytest.raises(SystemExit) as exc_info:
        verify_tag.main(["--ta", "v1.2.3", "--pyproject", str(pyproject)])
    assert exc_info.value.code == 2

    for bad_tag in ("v1.2.3\x00", "v1.2.3\n", "v1.2.3\r"):
        assert verify_tag.main(["--tag", bad_tag, "--pyproject", str(pyproject)]) == 2


def test_setup_py_guards_sys_path_and_dry_run() -> None:
    source = (PROJECT_ROOT / "setup.py").read_text(encoding="utf-8")
    tree = ast.parse(source, filename="setup.py")
    assert "if str(PROJECT_ROOT) not in sys.path:" in source
    class_names = {
        node.name for node in ast.walk(tree) if isinstance(node, ast.ClassDef)
    }
    assert {"BuildPyWithProvenance", "SdistWithProvenance"} <= class_names
    assert source.count("self.dry_run") >= 2
    assert "editable_mode" in source


# ---------------------------------------------------------------------------
# Shell scripts: AppRun, smoke_test_appimage.sh, prepare_appstream_validator.sh,
# build_appimage.sh, .copr/Makefile
# ---------------------------------------------------------------------------


def test_apprun_passes_minus_s_without_setting_pythonnousersite(tmp_path: Path) -> None:
    appdir = tmp_path / "AppDir"
    site_packages = appdir / "usr" / "lib" / "python3.15" / "site-packages"
    (site_packages / "PyQt6" / "Qt6" / "lib").mkdir(parents=True)
    (appdir / "usr" / "bin").mkdir(parents=True)
    apprun = appdir / "AppRun"
    shutil.copy2(PROJECT_ROOT / "data" / "AppRun", apprun)
    apprun.chmod(0o755)

    py_stub = appdir / "usr" / "bin" / "python3"
    py_stub.write_text(
        "#!/usr/bin/env bash\n"
        "printf 'USERSITE=%s\\n' \"${PYTHONNOUSERSITE-UNSET}\"\n"
        "printf 'ARG:%s\\n' \"$@\"\n",
        encoding="utf-8",
    )
    py_stub.chmod(0o755)

    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path)}
    proc = subprocess.run(
        [str(apprun), "--version"],
        env=env,
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    lines = proc.stdout.splitlines()
    assert lines[0] == "USERSITE=UNSET"
    assert lines[1:] == ["ARG:-s", "ARG:-m", "ARG:dendro", "ARG:--version"]


def test_smoke_test_isolates_xdg_and_kills_sigterm_ignoring_appimage(
    tmp_path: Path,
) -> None:
    script = PROJECT_ROOT / "ci" / "smoke_test_appimage.sh"
    work = tmp_path / "smoke"
    fake_bin = work / "bin"
    fake_bin.mkdir(parents=True)

    # Non-executable file is rejected with exit 1.
    non_exec = work / "Dendro.AppImage"
    non_exec.write_text("#!/usr/bin/env bash\n", encoding="utf-8")
    non_exec.chmod(0o644)
    bad = subprocess.run(
        ["bash", str(script), str(non_exec)],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert bad.returncode == 1
    assert "not executable" in bad.stderr

    # Stub Xvfb reports display 77 on fd 3 and sleeps (exec avoids orphan child).
    xvfb = fake_bin / "Xvfb"
    xvfb.write_text(
        "#!/usr/bin/env bash\necho 77 >&3\nexec sleep 60\n",
        encoding="utf-8",
    )
    xvfb.chmod(0o755)

    # Stub AppImage records its XDG dirs & PID, then ignores SIGTERM.
    record = work / "record.txt"
    app = work / "Dendro-stub.AppImage"
    app.write_text(
        "#!/usr/bin/env bash\n"
        f"record={str(record)!r}\n"
        'if [[ "${1:-}" == "--version" ]]; then\n'
        '  echo "dendro 2.27.0"\n'
        "  exit 0\n"
        "fi\n"
        'trap "" TERM\n'
        'printf "%s\\n%s\\n%s\\n" "$$" "$XDG_CONFIG_HOME" "$XDG_CACHE_HOME" > "${record}.tmp"\n'
        'mv "${record}.tmp" "$record"\n'
        "while true; do sleep 0.2; done\n",
        encoding="utf-8",
    )
    app.chmod(0o755)

    # Stub xdotool waits briefly for the app stub to record its PID/XDG, then reports a window.
    xdotool = fake_bin / "xdotool"
    xdotool.write_text(
        "#!/usr/bin/env bash\n"
        f"record={str(record)!r}\n"
        'for _ in $(seq 1 50); do [[ -f "$record" ]] && break; sleep 0.05; done\n'
        "echo 987654\n",
        encoding="utf-8",
    )
    xdotool.chmod(0o755)

    caller_cfg = work / "caller-cfg"
    caller_cache = work / "caller-cache"
    caller_cfg.mkdir()
    caller_cache.mkdir()
    env = {
        "PATH": f"{fake_bin}{os.pathsep}/usr/bin{os.pathsep}/bin",
        "XDG_CONFIG_HOME": str(caller_cfg),
        "XDG_CACHE_HOME": str(caller_cache),
        "TMPDIR": str(work),
    }
    proc = subprocess.run(
        ["bash", str(script), str(app)],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )
    assert proc.returncode == 0, proc.stderr
    assert "window IDs: 987654" in proc.stdout

    stub_pid_str, seen_cfg, seen_cache = record.read_text(encoding="utf-8").splitlines()
    assert seen_cfg != str(caller_cfg)
    assert seen_cache != str(caller_cache)
    # Temp directory must have been cleaned up and SIGTERM-ignoring stub killed.
    assert not Path(seen_cfg).exists()
    stub_pid = int(stub_pid_str)
    with pytest.raises(ProcessLookupError):
        os.kill(stub_pid, 0)


def test_build_appimage_and_copr_makefile_harden_curl_and_locales(
    tmp_path: Path,
) -> None:
    appimage_sh = (PROJECT_ROOT / "build_appimage.sh").read_text(encoding="utf-8")
    copr_mk = (PROJECT_ROOT / ".copr" / "Makefile").read_text(encoding="utf-8")
    for text in (appimage_sh, copr_mk):
        assert "--proto '=https'" in text
        assert "--proto-redir '=https'" in text
        assert "--tlsv1.2" in text
        assert "--connect-timeout" in text
        assert "--max-time" in text
    assert "ls -1 dendro/locales" not in appimage_sh
    assert "trap 'rm -rf rpmbuild' EXIT" in copr_mk

    # Verify download_verified removes a corrupt file when SHA-256 fails.
    fn_match = re.search(r"download_verified\(\) \{.*?\n\}", appimage_sh, re.DOTALL)
    assert fn_match is not None
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    fake_curl = fake_bin / "curl"
    fake_curl.write_text(
        "#!/usr/bin/env bash\n"
        'out=""\n'
        "while (( $# )); do\n"
        '  if [[ "$1" == "--output" ]]; then out="$2"; shift 2; else shift; fi\n'
        "done\n"
        'printf "corrupt" > "$out"\n',
        encoding="utf-8",
    )
    fake_curl.chmod(0o755)
    target = tmp_path / "artifact.bin"
    proc = subprocess.run(
        [
            "bash",
            "-euo",
            "pipefail",
            "-c",
            f"{fn_match.group(0)}\ndownload_verified https://example.com/a {str(target)!r} {_SHA_A}\n",
        ],
        env={"PATH": f"{fake_bin}{os.pathsep}/usr/bin{os.pathsep}/bin"},
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert proc.returncode != 0
    assert not target.exists()


def test_prepare_appstream_validator_hardens_container_flags() -> None:
    script = (PROJECT_ROOT / "ci" / "prepare_appstream_validator.sh").read_text(
        encoding="utf-8"
    )
    for flag in (
        "--network none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--tmpfs /tmp:rw,noexec,nosuid",
    ):
        assert flag in script


# ---------------------------------------------------------------------------
# Workflows, metadata, Flatpak, and requirements consistency
# ---------------------------------------------------------------------------


def test_pages_workflow_link_checker_blocks_traversal_and_checks_srcset(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pages_yml = (PROJECT_ROOT / ".github" / "workflows" / "pages.yml").read_text(
        encoding="utf-8"
    )
    match = re.search(r"<<'PY'\n(.*?)\n\s*PY\b", pages_yml, re.DOTALL)
    assert match is not None
    lines = match.group(1).splitlines()
    indent = min(len(line) - len(line.lstrip()) for line in lines if line.strip())
    code = "\n".join(line[indent:] for line in lines)

    (tmp_path / "secret.txt").write_text("outside", encoding="utf-8")
    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "ok.png").write_bytes(b"ok")
    (docs / "index.html").write_text(
        '<a href="../secret.txt">x</a>'
        '<a href="/abs.png">y</a>'
        '<img srcset="ok.png 1x, missing-2x.png 2x">',
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit) as exc_info:
        exec(compile(code, "pages.yml", "exec"), {})
    message = str(exc_info.value)
    assert "../secret.txt" in message
    assert "/abs.png" in message
    assert "missing-2x.png" in message
    assert "ok.png" not in message


def test_workflows_pin_actions_and_harden_permissions() -> None:
    if importlib.util.find_spec("yaml") is None:
        pytest.skip("PyYAML is not installed")
    import yaml

    workflows_dir = PROJECT_ROOT / ".github" / "workflows"
    sha_pin_re = re.compile(r"^[^@]+@[0-9a-f]{40}$")
    for wf_path in sorted(workflows_dir.glob("*.yml")):
        data = yaml.safe_load(wf_path.read_text(encoding="utf-8"))
        assert isinstance(data, dict), wf_path.name
        assert "concurrency" in data, f"{wf_path.name} missing concurrency"
        for job_name, job in data["jobs"].items():
            assert "timeout-minutes" in job, (
                f"{wf_path.name}:{job_name} missing timeout"
            )
            for step in job.get("steps", []):
                uses = step.get("uses")
                if isinstance(uses, str) and not uses.startswith("./"):
                    assert sha_pin_re.fullmatch(uses), (
                        f"{wf_path.name}:{job_name} unpinned action {uses!r}"
                    )

    release = yaml.safe_load(
        (workflows_dir / "release.yml").read_text(encoding="utf-8")
    )
    assert release["jobs"]["trigger-copr"]["permissions"] == {}
    assert "setup.py" in release[True]["pull_request"]["paths"]
    release_text = (workflows_dir / "release.yml").read_text(encoding="utf-8")
    assert ".release-control/ci/smoke_test_appimage.sh" in release_text
    assert (
        "sha256sum --check Dendro-x86_64.AppImage.sha256 SHA256SUMS.txt" in release_text
    )
    assert "--proto-redir '=https'" in release_text

    ci_text = (workflows_dir / "ci.yml").read_text(encoding="utf-8")
    assert "ci/prepare_appstream_validator.sh" in ci_text
    assert "data/org.dendro.policy" in ci_text

    updater_wf = (workflows_dir / "update-release-pins.yml").read_text(encoding="utf-8")
    assert "`defusedxml` and `jeepney`" in updater_wf
    assert "git diff --cached --quiet" in updater_wf


def test_metainfo_policy_flatpak_and_requirements_invariants() -> None:
    metainfo_path = PROJECT_ROOT / "data" / "io.github.xyasharx.Dendro.metainfo.xml"
    metainfo_text = metainfo_path.read_text(encoding="utf-8")
    assert not re.search(r"[ \t]+$", metainfo_text, re.MULTILINE)
    root = ET.fromstring(metainfo_text)
    releases = [
        (el.attrib["version"], el.attrib["date"])
        for el in root.findall("./releases/release")
    ]
    assert releases
    pyproject = tomllib.loads(
        (PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    )
    assert releases[0][0] == pyproject["project"]["version"]
    assert len({v for v, _ in releases}) == len(releases)
    parsed_dates = [date.fromisoformat(d) for _, d in releases]
    assert parsed_dates == sorted(parsed_dates, reverse=True)

    # Polkit policy is well-formed XML.
    policy_root = ET.parse(PROJECT_ROOT / "data" / "org.dendro.policy").getroot()
    assert policy_root.tag == "policyconfig"

    # Flatpak wheel pins match build_appimage.sh and isolate user-site packages.
    flatpak = (PROJECT_ROOT / "io.github.xyasharx.Dendro.yml").read_text(
        encoding="utf-8"
    )
    appimage = (PROJECT_ROOT / "build_appimage.sh").read_text(encoding="utf-8")
    assert "--no-build-isolation --disable-pip-version-check --no-cache-dir" in flatpak
    assert "exec python3 -s -m dendro" in flatpak
    for var in ("DEFUSEDXML", "JEEPNEY"):
        sha_m = re.search(
            rf"^readonly {var}_SHA256='([0-9a-f]{{64}})'$", appimage, re.MULTILINE
        )
        assert sha_m is not None
        assert sha_m.group(1) in flatpak

    # requirements.txt aligns with pyproject.toml dependency floors.
    req_lines = {
        line.strip()
        for line in (PROJECT_ROOT / "requirements.txt")
        .read_text(encoding="utf-8")
        .splitlines()
        if line.strip() and not line.strip().startswith("#")
    }
    expected_reqs = set(pyproject["project"]["dependencies"]) | set(
        pyproject["project"]["optional-dependencies"]["test"]
    )
    assert expected_reqs <= req_lines

    # dendro.spec has no trailing whitespace and validates Polkit policy.
    spec_text = (PROJECT_ROOT / "dendro.spec").read_text(encoding="utf-8")
    assert not re.search(r"[ \t]+$", spec_text, re.MULTILINE)
    assert "org.dendro.policy" in spec_text
