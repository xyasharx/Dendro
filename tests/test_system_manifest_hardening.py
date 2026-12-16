"""Headless hardening & protocol-level tests for system_manifest and manifest_import."""

from __future__ import annotations

import inspect
import json
import os
import threading
import tomllib
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

import dendro.core.manifest_import as manifest_import
import dendro.core.system_manifest as system_manifest
from dendro.core.dnf5daemon import Dnf5DaemonClient
from dendro.core.dnf5daemon_types import (
    Dnf5DaemonCallError,
    DnfRepository,
    TransactionRequest,
)
from dendro.core.flatpak_inventory import (
    FlatpakEntry,
    FlatpakInventory,
    FlatpakInventoryError,
    load_flatpak_inventory,
)
from dendro.core.flatpak_remotes import FlatpakRemote, load_flatpak_remotes
from dendro.core.host_environment import HostEnvironment
from dendro.core.manifest_import import (
    ManifestComparison,
    ManifestImportError,
    check_manifest_package_availability,
    compare_manifest_to_system,
    enrich_manifest_comparison_with_availability,
    load_manifest_file,
    parse_manifest_document,
)
from dendro.core.package_types import PackageInfo, PackageState
from dendro.core.rpmostree_status import RpmOstreeDeployment, RpmOstreeHostStatus
from dendro.core.system_manifest import (
    COPR_DOWNLOAD_HOST,
    COPR_HOST,
    MAX_PACKAGE_NAME_LENGTH,
    MAX_URL_LENGTH,
    ManifestExportOptions,
    ManifestFlatpakApp,
    ManifestFlatpakRemote,
    ManifestPackageEntry,
    ManifestRepoEntry,
    ManifestRpmOstreeState,
    SystemManifest,
    SystemManifestWorker,
    _emit_toml_table,
    _toml_key,
    build_user_installed_entries,
    classify_manifest_repository,
    clean_manifest_text,
    clean_manifest_url,
    collect_system_manifest,
    default_manifest_filename,
    extract_copr_slug,
    manifest_to_dict,
    render_manifest,
    render_manifest_json,
    render_manifest_kickstart,
    render_manifest_toml,
)
from dendro.core.worker_lifecycle import ShutdownSafeRunnable


def _minimal_manifest(**overrides: Any) -> SystemManifest:
    base: dict[str, Any] = {
        "schema_version": 1,
        "generated_at": "2026-12-15T10:00:00+00:00",
        "dendro_version": "2.27.0",
        "host_os": "Fedora Linux 45",
        "releasever": "45",
        "architecture": "x86_64",
        "environment_kind": "traditional_fedora",
    }
    base.update(overrides)
    return SystemManifest(**base)


def test_public_exports_and_real_interface_signatures() -> None:
    for mod in (system_manifest, manifest_import):
        for name in mod.__all__:
            assert hasattr(mod, name), f"{mod.__name__} missing __all__ symbol {name}"

    assert callable(getattr(Dnf5DaemonClient, "list_repositories", None))
    assert callable(getattr(Dnf5DaemonClient, "close", None))

    list_fd_params = inspect.signature(Dnf5DaemonClient.list_packages_fd).parameters
    captured_kwargs: dict[str, Any] = {}

    class _CapturingClient:
        def list_packages_fd(self, **kwargs: Any) -> tuple[dict[str, Any], ...]:
            captured_kwargs.update(kwargs)
            return ()

        def close(self) -> None:
            return None

    check_manifest_package_availability(["neovim"], client_factory=_CapturingClient)
    assert captured_kwargs
    for key in captured_kwargs:
        assert key in list_fd_params, f"list_packages_fd missing parameter {key!r}"

    remotes_sig = inspect.signature(load_flatpak_remotes)
    remotes_sig.bind(("system", "user"))
    inv_sig = inspect.signature(load_flatpak_inventory)
    inv_sig.bind()

    assert issubclass(SystemManifestWorker, ShutdownSafeRunnable)
    assert callable(getattr(SystemManifestWorker, "cancel", None))
    assert not hasattr(SystemManifestWorker.run, "__pyqtSignature__")

    comparison = compare_manifest_to_system(
        _minimal_manifest(
            user_installed_packages=(
                ManifestPackageEntry(name="neovim", arch="x86_64"),
                ManifestPackageEntry(name="python3.11"),
            )
        )
    )
    request = TransactionRequest.from_values(
        installs=comparison.missing_package_install_specs
    )
    assert request.installs == ("neovim.x86_64", "python3.11")


def test_clean_manifest_text_and_url_validation() -> None:
    assert (
        clean_manifest_text("\x1b[31mred\x1b[0m\u202e\nline\u2028two") == "red line two"
    )
    assert "\ud800" not in clean_manifest_text("a\ud800b")

    valid_urls = (
        "https://download.copr.fedorainfracloud.org/results/atim/starship/fedora-45-x86_64/",
        "https://mirrors.rpmfusion.org/metalink?repo=free-fedora-45&arch=x86_64",
        "https://example.com/fedora/$releasever/$basearch/",
        "http://mirror.local:8080/fedora/",
        "https://[::1]:8443/repo/",
        "  https://dl.flathub.org/repo/  ",
    )
    for url in valid_urls:
        assert clean_manifest_url(url) == url.strip(" \t")

    invalid_urls = (
        "",
        "   ",
        "ftp://example.com/repo/",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "data:text/plain,hi",
        "https://user:secret@example.com/repo/",
        "https://token@example.com/repo/",
        "https://example.com/repo/#frag",
        "https://[::1/repo/",
        "https://example.com:99999/repo/",
        "https://example.com:0/repo/",
        "http:///no-host",
        "-https://example.com/repo/",
        "https://example.com/repo\n%end",
        "https://example.com/repo\r\nX: 1",
        "https://example.com/repo\x00",
        "https://example.com/repo\\path",
        "https://example.com/repo\u202e",
        "https://example.com/has space",
        "https://example.com/" + ("a" * (MAX_URL_LENGTH + 1)),
    )
    for url in invalid_urls:
        assert clean_manifest_url(url) == "", f"expected rejection for {url!r}"


def test_copr_slug_extraction_and_repo_classification() -> None:
    assert (
        extract_copr_slug(
            DnfRepository(
                identifier=f"copr:{COPR_HOST}:group_fedora-llvm-team:llvm-snapshots",
                name="LLVM",
                enabled=True,
                baseurl="",
                repo_file="",
            )
        )
        == "@fedora-llvm-team/llvm-snapshots"
    )

    assert (
        extract_copr_slug(
            DnfRepository(
                identifier=f"copr:{COPR_HOST}:alice:proj:custom:123",
                name="Custom dir",
                enabled=True,
                baseurl="",
                repo_file="",
            )
        )
        == "alice/proj:custom:123"
    )

    assert (
        extract_copr_slug(
            DnfRepository(
                identifier="copr:copr.example.org:alice:tool",
                name="Other hub",
                enabled=True,
                baseurl="",
                repo_file="",
            )
        )
        == "copr.example.org/alice/tool"
    )

    assert (
        extract_copr_slug(
            DnfRepository(
                identifier=f"copr:{COPR_HOST}:group_:empty-group",
                name="Bad group",
                enabled=True,
                baseurl="",
                repo_file="",
            )
        )
        == ""
    )

    assert (
        extract_copr_slug(
            DnfRepository(
                identifier="custom-id",
                name="Starship",
                enabled=True,
                baseurl=f"https://{COPR_DOWNLOAD_HOST}:443/results/atim/starship/fedora-45-x86_64/",
                repo_file="",
            )
        )
        == "atim/starship"
    )

    assert (
        extract_copr_slug(
            DnfRepository(
                identifier="custom-group",
                name="Caddy",
                enabled=True,
                baseurl=f"https://{COPR_HOST}/coprs/g/caddy/caddy/repo/fedora-45/group_caddy-caddy-fedora-45.repo",
                repo_file="",
            )
        )
        == "@caddy/caddy"
    )

    malformed = classify_manifest_repository(
        DnfRepository(
            identifier="broken-ipv6",
            name="Broken",
            enabled=True,
            baseurl="https://[::1/results/atim/starship/",
            repo_file="",
        )
    )
    assert malformed.kind == "third_party"
    assert malformed.copr_slug == ""
    assert malformed.baseurl == ""

    dl_repo = classify_manifest_repository(
        DnfRepository(
            identifier="custom-dl-only",
            name="Custom",
            enabled=True,
            baseurl=f"https://{COPR_DOWNLOAD_HOST}/results/@SonicDE/SonicDE/fedora-45-x86_64/",
            repo_file="",
        )
    )
    assert dl_repo.kind == "copr"
    assert dl_repo.copr_slug == "@SonicDE/SonicDE"


def test_user_installed_entries_and_multilib_dict_rendering() -> None:
    pkgs = (
        PackageInfo(
            name="wine",
            version="10.0",
            release="1.fc45",
            arch="x86_64",
            is_user_installed=True,
            repository="fedora",
            state=PackageState.INSTALLED,
        ),
        PackageInfo(
            name="wine",
            version="10.0",
            release="1.fc45",
            arch="i686",
            is_user_installed=True,
            repository="fedora",
            state=PackageState.QUEUED_UPGRADE,
        ),
        PackageInfo(
            name="vim-enhanced",
            version="9.1",
            release="1.fc45",
            epoch="2",
            arch="x86_64",
            is_user_installed=True,
            repository="updates",
            state=PackageState.INSTALLED,
        ),
        PackageInfo(
            name="not-installed",
            version="1.0",
            release="1.fc45",
            arch="x86_64",
            is_user_installed=True,
            state=PackageState.AVAILABLE,
        ),
        PackageInfo(
            name="queued-install",
            version="1.0",
            release="1.fc45",
            arch="x86_64",
            is_user_installed=True,
            state=PackageState.QUEUED_INSTALL,
        ),
        PackageInfo(
            name="gpg-pubkey",
            version="abc",
            release="1",
            arch="noarch",
            is_user_installed=True,
            state=PackageState.INSTALLED,
        ),
    )
    entries = build_user_installed_entries(pkgs)
    assert [(e.name, e.arch, e.evr) for e in entries] == [
        ("vim-enhanced", "x86_64", "2:9.1-1.fc45"),
        ("wine", "i686", "10.0-1.fc45"),
        ("wine", "x86_64", "10.0-1.fc45"),
    ]
    manifest = _minimal_manifest(user_installed_packages=entries)
    payload = manifest_to_dict(manifest)
    assert payload["rpm"]["user_installed"] == ["vim-enhanced", "wine"]
    assert len(payload["rpm"]["user_installed_details"]) == 3


def test_toml_serializer_hardening_and_nested_array_tables() -> None:
    manifest = _minimal_manifest(
        generated_at="2026-12-15\n[evil]\npwn = true",
        host_os="Fedora\x00\x07\x1b[31m\x7f 45",
        notes=("line1\nline2", "surrogate:\ud800end"),
    )
    rendered = render_manifest_toml(manifest)
    assert "\n[evil]\n" not in rendered
    assert "\\e" not in rendered
    assert "\\x" not in rendered
    assert "\\u0000" in rendered
    assert "\\u001b" in rendered
    assert "\\u007f" in rendered
    parsed = tomllib.loads(rendered)
    assert "evil" not in parsed
    assert parsed["generated_at"] == manifest.generated_at
    assert parsed["host"]["os"] == manifest.host_os
    assert parsed["notes"] == ["line1\nline2", "surrogate:\ufffdend"]

    # Nested dict inside [[array_of_tables]] must attach to the element, not root.
    lines: list[str] = []
    _emit_toml_table(
        lines,
        "",
        {
            "items": [
                {"name": "a", "meta": {"k": "v1"}},
                {"name": "b", "meta": {"k": "v2"}},
            ]
        },
    )
    assert tomllib.loads("\n".join(lines)) == {
        "items": [
            {"name": "a", "meta": {"k": "v1"}},
            {"name": "b", "meta": {"k": "v2"}},
        ]
    }
    assert _toml_key("bad\nkey") == '"bad\\nkey"'

    assert render_manifest(manifest, "ks").startswith("#version=DEVEL\n")
    with pytest.raises(ValueError, match="Unsupported manifest export format"):
        render_manifest(manifest, "yaml")

    bad_json_manifest = _minimal_manifest(schema_version=float("nan"))  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        render_manifest_json(bad_json_manifest)


def test_kickstart_golden_output_and_direct_injection_resistance() -> None:
    golden = _minimal_manifest(
        host_os="Fedora Linux 45 (Silverblue)",
        environment_kind="atomic_ostree",
        generated_at="2026-11-17T12:00:00+00:00",
        user_installed_packages=(
            ManifestPackageEntry(name="neovim", arch="x86_64"),
            ManifestPackageEntry(name="starship", arch="x86_64"),
        ),
        third_party_repos=(
            ManifestRepoEntry(
                id="copr:copr.fedorainfracloud.org:atim:starship",
                name="Starship",
                enabled=True,
                kind="copr",
                copr_slug="atim/starship",
                baseurl="https://download.copr.fedorainfracloud.org/results/atim/starship/fedora-45-x86_64/",
            ),
            ManifestRepoEntry(
                id="rpmfusion-free",
                name="RPM Fusion Free",
                enabled=True,
                kind="third_party",
                metalink="https://mirrors.rpmfusion.org/metalink?repo=free-fedora-45&arch=x86_64",
            ),
        ),
        rpm_ostree=ManifestRpmOstreeState(
            booted_version="45.20261117.0",
            origin="fedora/45/x86_64/silverblue",
            layered_packages=("distrobox", "virt-manager"),
            requested_local_packages=("custom-local-1.0-1.fc45.x86_64",),
            overridden_packages=("mesa-va-drivers",),
        ),
        flatpak_remotes=(
            ManifestFlatpakRemote(
                name="flathub",
                url="https://dl.flathub.org/repo/",
                scope="system",
            ),
        ),
        flatpak_apps=(
            ManifestFlatpakApp(
                application_id="org.gnome.Builder",
                branch="stable",
                origin="flathub",
                installation="system",
            ),
        ),
    )
    ks_golden = render_manifest_kickstart(golden)
    assert "#version=DEVEL" in ks_golden
    assert "# COPR enable command: dnf5 copr enable -y atim/starship" in ks_golden
    assert (
        "repo --name=copr:copr.fedorainfracloud.org:atim:starship "
        "--baseurl=https://download.copr.fedorainfracloud.org/results/atim/starship/fedora-45-x86_64/"
        in ks_golden
    )
    assert (
        "repo --name=rpmfusion-free "
        "--metalink='https://mirrors.rpmfusion.org/metalink?repo=free-fedora-45&arch=x86_64'"
        in ks_golden
    )
    assert "# rpm-ostree install distrobox virt-manager" in ks_golden
    assert "# Local layered RPM packages: custom-local-1.0-1.fc45.x86_64" in ks_golden
    assert "%packages\nneovim\nstarship\n%end" in ks_golden
    assert (
        "# flatpak remote-add --system --if-not-exists flathub https://dl.flathub.org/repo/"
        in ks_golden
    )
    assert (
        "# flatpak install --system -y --noninteractive flathub org.gnome.Builder//stable"
        in ks_golden
    )

    hostile = _minimal_manifest(
        host_os="Fedora\u2028%post\nid",
        generated_at="2026\r\n%post",
        user_installed_packages=(
            ManifestPackageEntry(name="@development-tools"),
            ManifestPackageEntry(name="-firefox"),
            ManifestPackageEntry(name="%end"),
            ManifestPackageEntry(name="vim\n%post\nid"),
            ManifestPackageEntry(name="foo*"),
            ManifestPackageEntry(name="gpg-pubkey"),
            ManifestPackageEntry(name="htop"),
        ),
        third_party_repos=(
            ManifestRepoEntry(
                id="-evil",
                name="Evil",
                enabled=True,
                kind="third_party",
                baseurl="https://example.com/a",
            ),
            ManifestRepoEntry(
                id="bad-url",
                name="Bad",
                enabled=True,
                kind="copr",
                copr_slug="atim/starship\n%post\nid",
                baseurl="https://example.com/a\n%post",
            ),
            ManifestRepoEntry(
                id="cred-url",
                name="Cred",
                enabled=True,
                kind="third_party",
                baseurl="https://user:pw@example.com/repo",
            ),
            ManifestRepoEntry(
                id="dup-repo",
                name="First",
                enabled=True,
                kind="third_party",
                baseurl="https://example.com/first",
            ),
            ManifestRepoEntry(
                id="DUP-REPO",
                name="Second",
                enabled=True,
                kind="third_party",
                baseurl="https://example.com/second",
            ),
        ),
        rpm_ostree=ManifestRpmOstreeState(
            layered_packages=("--reboot", "ok-pkg", "bad\n%post"),
        ),
        flatpak_remotes=(
            ManifestFlatpakRemote(
                name="flathub",
                url="https://dl.flathub.org/repo/",
                disabled=True,
            ),
            ManifestFlatpakRemote(
                name="bad\n%post",
                url="https://dl.flathub.org/repo/",
            ),
            ManifestFlatpakRemote(
                name="file-remote",
                url="file:///etc/passwd",
            ),
        ),
        flatpak_apps=(
            ManifestFlatpakApp(
                application_id="org.example.App\n%post",
                branch="stable",
                origin="flathub",
            ),
            ManifestFlatpakApp(
                application_id="org.example.App",
                branch="stable\n%post",
                origin="flathub",
            ),
            ManifestFlatpakApp(
                application_id="org.example.App",
                branch="stable",
                origin="-bad-origin",
            ),
        ),
    )
    ks_hostile = render_manifest_kickstart(hostile)
    assert "\n%post" not in ks_hostile
    assert "\u2028" not in ks_hostile
    assert "%packages\nhtop\n%end" in ks_hostile
    assert "@development-tools" not in ks_hostile
    assert "-firefox" not in ks_hostile
    assert "user:pw" not in ks_hostile
    assert "file:///etc/passwd" not in ks_hostile
    assert "--reboot" not in ks_hostile
    assert "# rpm-ostree install ok-pkg" in ks_hostile
    assert ks_hostile.count("repo --name=") == 1
    assert "# %post --erroronfail" not in ks_hostile


def test_default_manifest_filename_sanitizes_hostname(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(os, "uname", lambda: SimpleNamespace(nodename=".."))
    assert default_manifest_filename("json").startswith("dendro-manifest-fedora-")

    monkeypatch.setattr(os, "uname", lambda: SimpleNamespace(nodename="a" * 200))
    name = default_manifest_filename("toml")
    assert name.endswith(".toml")
    assert len(name) < 120


def test_collect_system_manifest_errors_close_and_cancellation() -> None:
    events: list[str] = []

    class _FailingClient:
        def list_repositories(self) -> tuple[DnfRepository, ...]:
            events.append("list_repos")
            raise Dnf5DaemonCallError("Repo error", "daemon \x1b[31mdown\x1b[0m")

        def close(self) -> None:
            events.append("close")
            raise OSError("socket already closed")

    def _failing_remotes(_scopes: Any) -> tuple[FlatpakRemote, ...]:
        events.append("remotes")
        raise FlatpakInventoryError("remotes unavailable")

    def _none_inventory() -> None:
        events.append("inventory")

    manifest = collect_system_manifest(
        environment=HostEnvironment.traditional(),
        dnf_client_factory=_FailingClient,
        flatpak_remotes_loader=_failing_remotes,
        flatpak_inventory_loader=_none_inventory,
        releasever_override="45",
        generated_at="2026-12-15\n[evil]",
    )
    assert events == ["list_repos", "close", "remotes", "inventory"]
    assert len(manifest.notes) == 2
    assert "\x1b" not in manifest.notes[0]
    assert "\n" not in manifest.generated_at

    # Mid-flight cancellation skips subsequent backends and still closes DNF5 client.
    cancel = threading.Event()
    calls: list[str] = []

    class _CancellingClient:
        def list_repositories(self) -> tuple[DnfRepository, ...]:
            calls.append("list_repos")
            cancel.set()
            return ()

        def close(self) -> None:
            calls.append("close")

    cancelled_manifest = collect_system_manifest(
        packages=(
            PackageInfo(
                name="vim", is_user_installed=True, state=PackageState.INSTALLED
            ),
        ),
        rpmostree_status=RpmOstreeHostStatus(
            booted=RpmOstreeDeployment(
                deployment_id="d1",
                osname="fedora",
                checksum="abc",
                version="45.1",
                booted=True,
                origin="fedora/45/x86_64/silverblue",
                layered_packages=frozenset({"distrobox"}),
            )
        ),
        environment=HostEnvironment.traditional(),
        dnf_client_factory=_CancellingClient,
        flatpak_remotes_loader=lambda _s: (
            calls.append("remotes") or ()  # type: ignore[func-returns-value]
        ),
        flatpak_inventory_loader=lambda: calls.append("inventory"),
        cancel_event=cancel,
    )
    assert calls == ["list_repos", "close"]
    assert cancelled_manifest.user_installed_packages == ()
    assert cancelled_manifest.rpm_ostree is None
    assert cancelled_manifest.notes == ()

    # Programming/import errors are not swallowed by collect_system_manifest.
    with pytest.raises(TypeError, match="bad signature"):
        collect_system_manifest(
            environment=HostEnvironment.traditional(),
            dnf_client_factory=lambda: (_ for _ in ()).throw(
                TypeError("bad signature")
            ),
        )


def test_system_manifest_worker_lifecycle_and_deleted_qobject() -> None:
    loaded: list[object] = []
    failed: list[str] = []
    cancel_in_flight: list[bool] = []

    class _EmptyClient:
        def list_repositories(self) -> tuple[DnfRepository, ...]:
            return ()

        def close(self) -> None:
            return None

    worker = SystemManifestWorker(
        environment=HostEnvironment.traditional(),
        dnf_client_factory=_EmptyClient,
        flatpak_remotes_loader=lambda _s: (),
        flatpak_inventory_loader=lambda: FlatpakInventory(entries=()),
    )
    worker.signals.loaded.connect(loaded.append)
    worker.signals.failed.connect(failed.append)
    worker.run()
    assert len(loaded) == 1 and isinstance(loaded[0], SystemManifest)
    assert failed == []

    # Failure emits sanitized error without ANSI escapes.
    failed.clear()
    err_worker = SystemManifestWorker(
        environment=HostEnvironment.traditional(),
        dnf_client_factory=lambda: (_ for _ in ()).throw(
            RuntimeError("\x1b[31mboom\x1b[0m\nline")
        ),
        flatpak_remotes_loader=lambda _s: (),
        flatpak_inventory_loader=lambda: None,
    )
    err_worker.signals.failed.connect(failed.append)
    err_worker.run()
    assert failed == ["RuntimeError: boom line"]

    # Mid-flight cancellation stops remaining loaders and suppresses signals.
    loaded.clear()
    failed.clear()
    mid_worker = SystemManifestWorker(
        environment=HostEnvironment.traditional(),
        dnf_client_factory=_EmptyClient,
        flatpak_remotes_loader=lambda _s: (mid_worker.cancel(), ())[1],
        flatpak_inventory_loader=lambda: cancel_in_flight.append(True),
    )
    mid_worker.signals.loaded.connect(loaded.append)
    mid_worker.signals.failed.connect(failed.append)
    mid_worker.run()
    assert cancel_in_flight == []
    assert loaded == []
    assert failed == []

    # Deleted-QObject RuntimeError is suppressed; unrelated RuntimeError propagates.
    deleted_worker = SystemManifestWorker(
        environment=HostEnvironment.traditional(),
        dnf_client_factory=_EmptyClient,
        flatpak_remotes_loader=lambda _s: (),
        flatpak_inventory_loader=lambda: None,
    )
    deleted_worker.signals = SimpleNamespace(  # type: ignore[assignment]
        loaded=SimpleNamespace(
            emit=lambda _v: (_ for _ in ()).throw(
                RuntimeError(
                    "wrapped C/C++ object of type SystemManifestSignals has been deleted"
                )
            )
        ),
        failed=SimpleNamespace(emit=lambda _v: None),
    )
    deleted_worker.run()

    other_worker = SystemManifestWorker(
        environment=HostEnvironment.traditional(),
        dnf_client_factory=_EmptyClient,
        flatpak_remotes_loader=lambda _s: (),
        flatpak_inventory_loader=lambda: None,
    )
    other_worker.signals = SimpleNamespace(  # type: ignore[assignment]
        loaded=SimpleNamespace(
            emit=lambda _v: (_ for _ in ()).throw(RuntimeError("unrelated failure"))
        ),
        failed=SimpleNamespace(emit=lambda _v: None),
    )
    with pytest.raises(RuntimeError, match="unrelated failure"):
        other_worker.run()


def test_parse_manifest_document_strict_validation_and_sanitization(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for section in ("host", "rpm", "flatpak", "rpm_ostree"):
        for bad_value in ([], False, "", 0, "oops"):
            with pytest.raises(ManifestImportError, match="must be an object"):
                parse_manifest_document(
                    json.dumps({"schema_version": 1, section: bad_value}),
                    format_hint="json",
                )

    for bad_text in (
        "null",
        '{"schema_version": true}',
        '{"schema_version": null}',
        '{"schema_version": 1, "x": NaN}',
        '{"schema_version": 1, "x": Infinity}',
        '{"schema_version": 1, "x": -Infinity}',
        "[" * 2000 + "]" * 2000,
        '{"schema_version": 1, "host": {"os": "bad\ud800"}}',
    ):
        with pytest.raises(ManifestImportError):
            parse_manifest_document(bad_text, format_hint="json")

    with pytest.raises(ManifestImportError, match="unknown format"):
        parse_manifest_document("null")

    with pytest.raises(ManifestImportError, match="unsupported format"):
        parse_manifest_document("schema_version: 1", format_hint="yaml")

    with pytest.raises(ManifestImportError):
        parse_manifest_document("schema_version = 1", format_hint="json")

    with pytest.raises(ManifestImportError):
        parse_manifest_document('{"schema_version": 1}', format_hint="toml")

    with pytest.raises(ManifestImportError):
        parse_manifest_document(123)  # type: ignore[arg-type]

    monkeypatch.setattr(manifest_import, "MAX_MANIFEST_BYTES", 64)
    with pytest.raises(ManifestImportError, match="too large"):
        parse_manifest_document("é" * 40)

    monkeypatch.setattr(manifest_import, "MAX_MANIFEST_ITEMS_PER_SECTION", 3)
    monkeypatch.setattr(manifest_import, "MAX_MANIFEST_BYTES", 8 * 1024 * 1024)
    with pytest.raises(ManifestImportError, match="too large"):
        parse_manifest_document(
            json.dumps(
                {"schema_version": 1, "rpm": {"user_installed": ["a", "b", "c", "d"]}}
            )
        )
    monkeypatch.setattr(manifest_import, "MAX_MANIFEST_ITEMS_PER_SECTION", 100_000)

    toml_doc = """
schema_version = 1
generated_at = 2026-12-15T12:30:00Z

[rpm]
user_installed = ["*", "foo*", "-y", "vim\\n", "gpg-pubkey", "htop", "htop", "neovim"]

[[rpm.user_installed_details]]
name = "neovim"
arch = "x86_64"

[[rpm.user_installed_details]]
name = "bad-arch"
arch = "x86_64*"

[[rpm.third_party_repos]]
id = "rpmfusion-free"
baseurl = "https://user:pw@example.com/repo"
urls = ["file:///etc/passwd", "https://example.com/ok", "https://example.com/ok"]
kind = "unknown-kind"

[[rpm.third_party_repos]]
id = "RPMFUSION-FREE"
baseurl = "https://example.com/dup"
"""
    parsed = parse_manifest_document(toml_doc, format_hint="toml")
    assert parsed.generated_at == "2026-12-15T12:30:00+00:00"
    assert [(p.name, p.arch) for p in parsed.user_installed_packages] == [
        ("neovim", "x86_64"),
        ("htop", ""),
    ]
    assert len(parsed.third_party_repos) == 1
    assert parsed.third_party_repos[0].baseurl == "https://example.com/ok"
    assert parsed.third_party_repos[0].urls == ("https://example.com/ok",)
    assert parsed.third_party_repos[0].kind == "third_party"

    # Non-string scalars/objects are ignored rather than stringified.
    non_str = parse_manifest_document(
        json.dumps(
            {
                "schema_version": 1,
                "host": {"os": {"nested": 1}, "releasever": True},
                "rpm": {
                    "user_installed": [
                        True,
                        123,
                        {"name": "a" * (MAX_PACKAGE_NAME_LENGTH + 5)},
                    ]
                },
                "flatpak": {
                    "remotes": [{"name": "flathub", "scope": "USER", "url": 42}],
                    "apps": [{"application_id": ["x"]}],
                },
            }
        )
    )
    assert non_str.host_os == ""
    assert non_str.releasever == ""
    assert non_str.user_installed_packages == ()
    assert non_str.flatpak_apps == ()
    assert non_str.flatpak_remotes[0].scope == "user"
    assert non_str.flatpak_remotes[0].url == ""


def test_load_manifest_file_bounded_regular_file_checks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(ManifestImportError, match="No manifest file"):
        load_manifest_file("")
    with pytest.raises(ManifestImportError, match="No manifest file"):
        load_manifest_file(None)  # type: ignore[arg-type]
    with pytest.raises(ManifestImportError, match="NUL byte"):
        load_manifest_file(str(tmp_path / "bad\x00.json"))
    with pytest.raises(ManifestImportError, match="not a regular file"):
        load_manifest_file(tmp_path)

    bad_utf8 = tmp_path / "bad-utf8.json"
    bad_utf8.write_bytes(b"\xff\xfe\xfd")
    with pytest.raises(ManifestImportError, match="valid UTF-8"):
        load_manifest_file(bad_utf8)

    target = tmp_path / "real.json"
    target.write_text('{"schema_version": 1}', encoding="utf-8")
    link = tmp_path / "link.json"
    link.symlink_to(target)
    assert load_manifest_file(link).schema_version == 1

    # Named pipe (FIFO) must fail immediately without blocking.
    fifo = tmp_path / "pipe.json"
    os.mkfifo(fifo)
    with pytest.raises(ManifestImportError, match="not a regular file"):
        load_manifest_file(fifo)

    # Simulate a growing-file TOCTOU where fstat reports 10 bytes but read returns more.
    growing = tmp_path / "growing.json"
    growing.write_text(
        '{"schema_version": 1, "pad": "' + ("x" * 120) + '"}', encoding="utf-8"
    )
    real_fstat = os.fstat

    def _small_fstat(fd: int) -> Any:
        st = real_fstat(fd)
        return os.stat_result(
            (
                st.st_mode,
                st.st_ino,
                st.st_dev,
                st.st_nlink,
                st.st_uid,
                st.st_gid,
                10,
                st.st_atime,
                st.st_mtime,
                st.st_ctime,
            )
        )

    monkeypatch.setattr(manifest_import, "MAX_MANIFEST_BYTES", 64)
    monkeypatch.setattr(os, "fstat", _small_fstat)
    with pytest.raises(ManifestImportError, match="too large"):
        load_manifest_file(growing)


def test_compare_and_availability_hardening() -> None:
    manifest = _minimal_manifest(
        user_installed_packages=(
            ManifestPackageEntry(name="vim", arch="x86_64"),
            ManifestPackageEntry(name="vim", arch="x86_64"),
            ManifestPackageEntry(name=""),
        ),
        third_party_repos=(
            ManifestRepoEntry(
                id="rpmfusion-free", name="RF", enabled=True, kind="third_party"
            ),
            ManifestRepoEntry(
                id="RPMFUSION-FREE", name="RF2", enabled=True, kind="third_party"
            ),
        ),
    )
    cmp = compare_manifest_to_system(
        manifest,
        installed_packages=(
            PackageInfo(name="vim", arch="x86_64", state=PackageState.INSTALLED),
        ),
        current_repositories=(
            DnfRepository(
                identifier="rpmfusion-free",
                name="RF",
                enabled=False,
                baseurl="https://example.com",
                repo_file="",
            ),
        ),
    )
    assert cmp.installed_package_names == ("vim.x86_64",)
    assert cmp.missing_package_names == ()
    assert [r.id for r in cmp.missing_repos] == ["rpmfusion-free"]

    # Long name.arch (158 + 1 + 6 = 165 > 160), modern arches, dotted names,
    # glob blocking, case sensitivity, and chunking.
    long_name = "a" * 158
    long_spec = f"{long_name}.x86_64"
    seen_chunks: list[tuple[str, ...]] = []
    seen_latest_limits: list[int | None] = []

    class _ChunkClient:
        def __init__(self) -> None:
            self.closed = False

        def list_packages_fd(self, **kwargs: Any) -> list[Any]:
            seen_chunks.append(tuple(kwargs["patterns"]))
            seen_latest_limits.append(kwargs.get("latest_limit"))
            return [
                {"name": long_name, "arch": "x86_64"},
                {"name": "python3.11", "arch": "x86_64"},
                {"name": "pkg-loong", "arch": "loongarch64"},
                {"name": "pkg-v3", "arch": "x86_64_v3"},
                {"name": "Foo", "arch": "x86_64"},
                "not-a-mapping",
                {"name": 123, "arch": "x86_64"},
            ]

        def close(self) -> None:
            self.closed = True
            raise OSError("close failure ignored")

    avail, unavail, err = check_manifest_package_availability(
        [
            long_spec,
            "python3.11",
            "pkg-loong.loongarch64",
            "pkg-v3.x86_64_v3",
            "Foo.x86_64",
            "foo.x86_64",
            "*",
            "foo*",
            "foo?",
            "[a-z]",
            "-y",
            "gpg-pubkey",
            "vim\x1b[31m",
        ],
        client_factory=_ChunkClient,
        chunk_size=2,
    )
    assert err == ""
    assert seen_latest_limits == [1, 1, 1]
    assert seen_chunks == [
        (long_spec, "python3.11"),
        ("pkg-loong.loongarch64", "pkg-v3.x86_64_v3"),
        ("Foo.x86_64", "foo.x86_64"),
    ]
    assert avail == (
        long_spec,
        "python3.11",
        "pkg-loong.loongarch64",
        "pkg-v3.x86_64_v3",
        "Foo.x86_64",
    )
    assert unavail == (
        "foo.x86_64",
        "*",
        "foo*",
        "foo?",
        "[a-z]",
        "-y",
        "gpg-pubkey",
        "vim",
    )

    # All-invalid specs must not open a DNF5 client at all.
    called = False

    def _never_called() -> Any:
        nonlocal called
        called = True
        raise AssertionError("must not open client")

    assert check_manifest_package_availability(
        ["*", "-y"], client_factory=_never_called
    ) == (
        (),
        ("*", "-y"),
        "",
    )
    assert not called

    # Pre-cancelled avoids opening a DNF5 client.
    pre_cancel = threading.Event()
    pre_cancel.set()
    a, u, e = check_manifest_package_availability(
        ["vim"], client_factory=_never_called, cancel_event=pre_cancel
    )
    assert (a, u) == ((), ()) and "cancelled" in e.casefold()

    # Mid-stream cancellation on final chunk returning () must report cancelled.
    mid_cancel = threading.Event()
    closed_flag = False

    class _MidCancelClient:
        def list_packages_fd(self, **_kwargs: Any) -> tuple[dict[str, Any], ...]:
            mid_cancel.set()
            return ()

        def close(self) -> None:
            nonlocal closed_flag
            closed_flag = True

    base_cmp = ManifestComparison(
        manifest=manifest,
        missing_package_names=("vim",),
        missing_package_install_specs=("vim",),
        available_missing_package_names=("stale",),
        unavailable_package_names=("stale2",),
    )
    enriched = enrich_manifest_comparison_with_availability(
        base_cmp, client_factory=_MidCancelClient, cancel_event=mid_cancel
    )
    assert closed_flag is True
    assert enriched.availability_checked is False
    assert "cancelled" in enriched.availability_error.casefold()
    assert enriched.available_missing_package_names == ()
    assert enriched.unavailable_package_names == ()

    # OSError / TimeoutError reported cleanly; TypeError propagates loudly.
    class _TimeoutClient:
        def list_packages_fd(self, **_kwargs: Any) -> tuple[dict[str, Any], ...]:
            raise TimeoutError("timed out")

        def close(self) -> None:
            return None

    _, _, t_err = check_manifest_package_availability(
        ["vim"], client_factory=_TimeoutClient
    )
    assert "TimeoutError" in t_err and "timed out" in t_err

    class _BuggyClient:
        def list_packages_fd(self, **_kwargs: Any) -> tuple[dict[str, Any], ...]:
            raise TypeError("unexpected keyword")

        def close(self) -> None:
            return None

    with pytest.raises(TypeError, match="unexpected keyword"):
        check_manifest_package_availability(["vim"], client_factory=_BuggyClient)

    with pytest.raises(TypeError, match="chunk_size"):
        check_manifest_package_availability(["vim"], chunk_size=True)


def test_export_options_flatpak_filtering_and_between_chunk_cancel(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    long_app_id = "org.example." + ("a" * 200)
    manifest = collect_system_manifest(
        packages=(
            PackageInfo(
                name="neovim",
                version="0.11.0",
                release="1.fc45",
                arch="x86_64",
                is_user_installed=True,
                state=PackageState.INSTALLED,
            ),
        ),
        repositories=(
            DnfRepository(
                identifier="rpmfusion-free",
                name="RF",
                enabled=True,
                baseurl="https://example.com/rf",
                repo_file="",
            ),
            DnfRepository(
                identifier="RPMFUSION-FREE",
                name="RF dup",
                enabled=True,
                baseurl="https://example.com/rf2",
                repo_file="",
            ),
            DnfRepository(
                identifier="",
                name="Empty id",
                enabled=True,
                baseurl="https://example.com/empty",
                repo_file="",
            ),
            DnfRepository(
                identifier="fedora",
                name="Fedora",
                enabled=True,
                baseurl="https://example.com/fedora",
                repo_file="",
            ),
            DnfRepository(
                identifier="FEDORA",
                name="Fedora dup",
                enabled=True,
                baseurl="https://example.com/fedora2",
                repo_file="",
            ),
        ),
        environment=HostEnvironment.traditional(),
        flatpak_remotes_loader=lambda _s: (
            FlatpakRemote(
                name="flathub",
                title="Flathub",
                url="https://dl.flathub.org/repo/",
                installation="USER",
                enabled=True,
                subset="",
                filter_path="",
                options=(),
            ),
        ),
        flatpak_inventory_loader=lambda: FlatpakInventory(
            entries=(
                FlatpakEntry(
                    kind="app",
                    name="Long App",
                    application_id=long_app_id,
                    version="1.0",
                    branch="stable",
                    arch="x86_64",
                    origin="flathub",
                    installation="user",
                    ref=f"app/{long_app_id}/x86_64/stable",
                    installed_size_text="1 MB",
                    installed_size_bytes=1_000_000,
                    runtime="",
                ),
                FlatpakEntry(
                    kind="runtime",
                    name="Runtime",
                    application_id="org.example.Platform",
                    version="1",
                    branch="1",
                    arch="x86_64",
                    origin="flathub",
                    installation="user",
                    ref="runtime/org.example.Platform/x86_64/1",
                    installed_size_text="10 MB",
                    installed_size_bytes=10_000_000,
                    runtime="",
                ),
            )
        ),
        releasever_override="45",
        generated_at="2026-12-15T12:00:00+00:00",
    )
    assert manifest.stock_repo_ids == ("fedora",)
    assert [r.id for r in manifest.third_party_repos] == ["rpmfusion-free"]
    assert manifest.flatpak_remotes[0].scope == "user"
    assert [a.application_id for a in manifest.flatpak_apps] == [long_app_id]

    minimal = ManifestExportOptions(
        include_user_rpms=False,
        include_third_party_repos=False,
        include_rpm_ostree=False,
        include_flatpaks=False,
    )
    minimal_data = tomllib.loads(render_manifest_toml(manifest, minimal))
    assert minimal_data["rpm"]["user_installed"] == []
    assert minimal_data["rpm"]["third_party_repos"] == []
    assert "rpm_ostree" not in minimal_data
    assert "flatpak" not in minimal_data

    # Between-chunk cancellation stops before querying remaining chunks.
    cancel = threading.Event()
    chunks_seen: list[tuple[str, ...]] = []

    class _BetweenChunkClient:
        def list_packages_fd(self, **kwargs: Any) -> list[dict[str, str]]:
            chunks_seen.append(tuple(kwargs["patterns"]))
            cancel.set()
            return [{"name": "a", "arch": "x86_64"}]

        def close(self) -> None:
            return None

    a, u, e = check_manifest_package_availability(
        ["a", "b", "c"],
        client_factory=_BetweenChunkClient,
        cancel_event=cancel,
        chunk_size=1,
    )
    assert chunks_seen == [("a",)]
    assert (a, u) == ((), ())
    assert "cancelled" in e.casefold()

    # Post-return cancellation in enrich_manifest_comparison_with_availability clears partial lists.
    late_cancel = threading.Event()
    monkeypatch.setattr(
        manifest_import,
        "check_manifest_package_availability",
        lambda *_a, **_kw: (late_cancel.set(), (("a",), ("b",), ""))[1],
    )
    base_cmp = ManifestComparison(
        manifest=manifest,
        missing_package_names=("a", "b"),
        missing_package_install_specs=("a", "b"),
    )
    enriched = enrich_manifest_comparison_with_availability(
        base_cmp, cancel_event=late_cancel
    )
    assert enriched.availability_checked is False
    assert "cancelled" in enriched.availability_error.casefold()
    assert enriched.available_missing_package_names == ()
    assert enriched.unavailable_package_names == ()

    # Empty missing_package_names marks checked immediately without calling client.
    empty_cmp = enrich_manifest_comparison_with_availability(
        ManifestComparison(manifest=manifest),
        client_factory=lambda: (_ for _ in ()).throw(AssertionError("unused")),
    )
    assert empty_cmp.availability_checked is True
    assert empty_cmp.availability_error == ""
