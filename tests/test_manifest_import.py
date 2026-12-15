"""Tests for preview-only manifest import/compare (no DNF mutation, no Qt)."""

from __future__ import annotations

import json
from typing import ClassVar

import pytest

from dendro.core.dnf5daemon_types import Dnf5DaemonError, DnfRepository
from dendro.core.flatpak_inventory import FlatpakEntry, FlatpakInventory
from dendro.core.flatpak_remotes import FlatpakRemote
from dendro.core.host_environment import HostEnvironment, HostEnvironmentKind
from dendro.core.manifest_import import (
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
    ManifestPackageEntry,
    SystemManifest,
    collect_system_manifest,
    render_manifest_json,
    render_manifest_toml,
)


def _sample_manifest(*, atomic: bool = False) -> SystemManifest:
    packages = (
        PackageInfo(
            name="neovim",
            version="0.11.0",
            release="1.fc45",
            arch="x86_64",
            is_user_installed=True,
            repository="fedora",
            state=PackageState.INSTALLED,
        ),
        PackageInfo(
            name="starship",
            version="1.22.0",
            release="1.fc45",
            arch="x86_64",
            is_user_installed=True,
            repository="copr:copr.fedorainfracloud.org:atim:starship",
            state=PackageState.INSTALLED,
        ),
        PackageInfo(
            name="glibc",
            version="2.41",
            release="1.fc45",
            arch="x86_64",
            is_user_installed=False,
            state=PackageState.INSTALLED,
        ),
    )
    repos = (
        DnfRepository(
            identifier="fedora",
            name="Fedora 45 - x86_64",
            enabled=True,
            baseurl="https://mirrors.fedoraproject.org/metalink?repo=fedora-45",
            repo_file="/etc/yum.repos.d/fedora.repo",
        ),
        DnfRepository(
            identifier="rpmfusion-free",
            name="RPM Fusion for Fedora 45 - Free",
            enabled=True,
            baseurl="https://mirrors.rpmfusion.org/metalink?repo=free-fedora-45&arch=x86_64",
            repo_file="/etc/yum.repos.d/rpmfusion-free.repo",
        ),
        DnfRepository(
            identifier="copr:copr.fedorainfracloud.org:atim:starship",
            name="Copr repo for starship owned by atim",
            enabled=True,
            baseurl="https://download.copr.fedorainfracloud.org/results/atim/starship/fedora-45-x86_64/",
            repo_file="/etc/yum.repos.d/_copr:copr.fedorainfracloud.org:atim:starship.repo",
        ),
    )
    rpmostree_status = (
        RpmOstreeHostStatus(
            booted=RpmOstreeDeployment(
                deployment_id="dep-1",
                osname="fedora",
                checksum="abc",
                version="45.20261117.0",
                booted=True,
                origin="fedora/45/x86_64/silverblue",
                requested_packages=frozenset({"distrobox"}),
                layered_packages=frozenset({"distrobox"}),
            )
        )
        if atomic
        else None
    )
    env = (
        HostEnvironment(
            kind=HostEnvironmentKind.ATOMIC_OSTREE,
            os_pretty_name="Fedora Linux 45 (Silverblue)",
            usr_read_only=True,
            ostree_booted=True,
        )
        if atomic
        else HostEnvironment.traditional()
    )
    remotes = (
        FlatpakRemote(
            name="flathub",
            title="Flathub",
            url="https://dl.flathub.org/repo/",
            installation="system",
            enabled=True,
            subset="",
            filter_path="",
            options=("system",),
        ),
    )
    apps = FlatpakInventory(
        entries=(
            FlatpakEntry(
                kind="app",
                name="GNOME Builder",
                application_id="org.gnome.Builder",
                version="49.0",
                branch="stable",
                arch="x86_64",
                origin="flathub",
                installation="system",
                ref="app/org.gnome.Builder/x86_64/stable",
                installed_size_text="120 MB",
                installed_size_bytes=120_000_000,
                runtime="org.gnome.Platform/x86_64/49",
            ),
        )
    )
    return collect_system_manifest(
        packages=packages,
        rpmostree_status=rpmostree_status,
        repositories=repos,
        environment=env,
        flatpak_remotes_loader=lambda _scopes: remotes,
        flatpak_inventory_loader=lambda: apps,
        releasever_override="45",
        generated_at="2026-11-17T12:00:00+00:00",
    )


def test_manifest_import_round_trips_json_and_toml() -> None:
    manifest = _sample_manifest(atomic=True)

    loaded_json = parse_manifest_document(
        render_manifest_json(manifest), source_name="manifest.json"
    )
    loaded_toml = parse_manifest_document(
        render_manifest_toml(manifest), source_name="manifest.toml"
    )

    assert loaded_json.schema_version == 1
    assert [pkg.name for pkg in loaded_json.user_installed_packages] == [
        "neovim",
        "starship",
    ]
    assert [repo.id for repo in loaded_toml.third_party_repos] == [
        "copr:copr.fedorainfracloud.org:atim:starship",
        "rpmfusion-free",
    ]
    assert loaded_toml.rpm_ostree is not None
    assert loaded_toml.rpm_ostree.layered_packages == ("distrobox",)
    assert [app.application_id for app in loaded_json.flatpak_apps] == [
        "org.gnome.Builder"
    ]


def test_manifest_import_rejects_invalid_documents(tmp_path) -> None:
    bad_version = tmp_path / "bad-version.json"
    bad_version.write_text(json.dumps({"schema_version": 999}), encoding="utf-8")
    with pytest.raises(ManifestImportError, match=r"schema.version"):
        load_manifest_file(str(bad_version))

    bad_shape = tmp_path / "bad-shape.json"
    bad_shape.write_text(json.dumps(["not", "an", "object"]), encoding="utf-8")
    with pytest.raises(ManifestImportError):
        parse_manifest_document(
            bad_shape.read_text(encoding="utf-8"), format_hint="json"
        )

    kickstart = tmp_path / "manifest.ks"
    kickstart.write_text("%packages\nvim\n%end\n", encoding="utf-8")
    with pytest.raises(ManifestImportError, match="Kickstart"):
        load_manifest_file(str(kickstart))

    oversized = tmp_path / "big.json"
    oversized.write_text("{" + (" " * (8 * 1024 * 1024 + 10)) + "}", encoding="utf-8")
    with pytest.raises(ManifestImportError, match="too large"):
        load_manifest_file(str(oversized))


def test_manifest_import_rejects_malformed_payloads() -> None:
    with pytest.raises(ManifestImportError):
        parse_manifest_document("{not json", format_hint="json")
    with pytest.raises(ManifestImportError):
        parse_manifest_document("not = [toml", format_hint="toml")
    with pytest.raises(ManifestImportError, match="Kickstart"):
        parse_manifest_document(
            "#version=DEVEL\n%packages\nvim\n%end\n", source_name="m.ks"
        )


def test_compare_manifest_reports_missing_items_without_mutation() -> None:
    manifest = _sample_manifest(atomic=False)
    installed = (
        PackageInfo(
            name="neovim",
            version="0.11.1",
            release="1.fc45",
            arch="x86_64",
            is_user_installed=True,
            state=PackageState.INSTALLED,
        ),
        PackageInfo(
            name="bash",
            version="5.2",
            release="1.fc45",
            arch="x86_64",
            is_user_installed=False,
            state=PackageState.INSTALLED,
        ),
    )
    current_repos = (
        DnfRepository(
            identifier="fedora",
            name="Fedora",
            enabled=True,
            baseurl="https://example.invalid/fedora",
            repo_file="/etc/yum.repos.d/fedora.repo",
        ),
        DnfRepository(
            identifier="rpmfusion-free",
            name="RPM Fusion Free",
            enabled=True,
            baseurl="https://example.invalid/rpmfusion",
            repo_file="/etc/yum.repos.d/rpmfusion-free.repo",
        ),
    )

    comparison = compare_manifest_to_system(
        manifest,
        installed_packages=installed,
        current_repositories=current_repos,
        current_flatpak_app_ids=(),
        current_flatpak_remote_names=("flathub",),
    )

    assert comparison.installed_package_names == ("neovim.x86_64",)
    assert comparison.missing_package_names == ("starship.x86_64",)
    assert comparison.missing_package_install_specs == ("starship.x86_64",)
    assert [repo.id for repo in comparison.missing_repos] == [
        "copr:copr.fedorainfracloud.org:atim:starship"
    ]
    assert comparison.present_repo_ids == ("rpmfusion-free",)
    assert [app.application_id for app in comparison.missing_flatpak_apps] == [
        "org.gnome.Builder"
    ]
    assert comparison.present_flatpak_remotes == ("flathub",)


def test_compare_manifest_respects_name_arch_and_installed_state() -> None:
    manifest = SystemManifest(
        schema_version=1,
        generated_at="",
        dendro_version="",
        host_os="",
        releasever="",
        architecture="",
        environment_kind="",
        user_installed_packages=(
            ManifestPackageEntry(
                name="foo", arch="x86_64", evr="1-1", from_repo="repo"
            ),
            ManifestPackageEntry(name="foo", arch="i686", evr="1-1", from_repo="repo"),
            ManifestPackageEntry(name="bar", arch="", evr="2-1", from_repo="repo"),
        ),
    )
    installed = (
        PackageInfo(
            name="foo",
            version="1",
            release="1",
            arch="x86_64",
            state=PackageState.INSTALLED,
        ),
        PackageInfo(
            name="bar",
            version="2",
            release="1",
            arch="x86_64",
            state=PackageState.AVAILABLE,
        ),
    )

    comparison = compare_manifest_to_system(manifest, installed_packages=installed)

    assert comparison.installed_package_names == ("foo.x86_64",)
    assert comparison.missing_package_names == ("foo.i686", "bar")
    assert comparison.missing_package_install_specs == ("foo.i686", "bar")


class _FakeAvailabilityClient:
    instances: ClassVar[list[_FakeAvailabilityClient]] = []

    def __init__(self) -> None:
        self.closed = False
        self.calls: list[dict[str, object]] = []
        _FakeAvailabilityClient.instances.append(self)

    def list_packages_fd(self, **kwargs):
        self.calls.append(dict(kwargs))
        patterns = tuple(kwargs.get("patterns") or ())
        return [
            {"name": "starship", "arch": "x86_64", "evr": "1.0-1.fc45"}
            for pattern in patterns
            if str(pattern).casefold() in {"starship", "starship.x86_64"}
        ]

    def close(self) -> None:
        self.closed = True

    def resolve(self, *args, **kwargs):  # pragma: no cover - should never be called
        raise AssertionError("availability check must not resolve transactions")

    def install(self, *args, **kwargs):  # pragma: no cover - should never be called
        raise AssertionError("availability check must not install packages")


def test_availability_enrichment_is_read_only_and_reports_missing() -> None:
    _FakeAvailabilityClient.instances.clear()
    manifest = SystemManifest(
        schema_version=1,
        generated_at="",
        dendro_version="",
        host_os="",
        releasever="",
        architecture="",
        environment_kind="",
        user_installed_packages=(
            ManifestPackageEntry(name="starship", arch="x86_64", evr="1-1"),
            ManifestPackageEntry(name="missingpkg", arch="x86_64", evr="1-1"),
        ),
    )
    comparison = compare_manifest_to_system(manifest, installed_packages=())

    enriched = enrich_manifest_comparison_with_availability(
        comparison,
        client_factory=_FakeAvailabilityClient,
    )

    assert enriched.availability_checked is True
    assert enriched.availability_error == ""
    assert enriched.available_missing_package_names == ("starship.x86_64",)
    assert enriched.unavailable_package_names == ("missingpkg.x86_64",)
    assert len(_FakeAvailabilityClient.instances) == 1
    client = _FakeAvailabilityClient.instances[0]
    assert client.closed is True
    assert len(client.calls) == 1
    call = client.calls[0]
    assert call["scope"] == "available"
    assert call["load_available_repos"] is True
    assert call["load_system_repo"] is False


def test_availability_enrichment_reports_dnf_errors_without_raising() -> None:
    class _BrokenClient:
        def list_packages_fd(self, **_kwargs):
            raise Dnf5DaemonError("DNF5 unavailable", "dbus not running")

        def close(self) -> None:
            return None

    manifest = SystemManifest(
        schema_version=1,
        generated_at="",
        dendro_version="",
        host_os="",
        releasever="",
        architecture="",
        environment_kind="",
        user_installed_packages=(
            ManifestPackageEntry(name="vim", arch="x86_64", evr="1-1"),
        ),
    )
    comparison = compare_manifest_to_system(manifest, installed_packages=())

    enriched = enrich_manifest_comparison_with_availability(
        comparison,
        client_factory=_BrokenClient,
    )

    assert enriched.availability_checked is False
    assert "dbus not running" in enriched.availability_error
    assert enriched.available_missing_package_names == ()
    assert enriched.unavailable_package_names == ()


def test_check_manifest_package_availability_uses_name_and_name_arch() -> None:
    class _Client:
        def __init__(self) -> None:
            self.closed = False

        def list_packages_fd(self, **kwargs):
            assert kwargs["patterns"] == ("foo.x86_64", "bar", "baz.i686")
            return [
                {"name": "foo", "arch": "x86_64"},
                {"name": "bar", "arch": "noarch"},
            ]

        def close(self) -> None:
            self.closed = True

    client = _Client()
    available, unavailable, error = check_manifest_package_availability(
        ["foo.x86_64", "bar", "baz.i686"],
        client_factory=lambda: client,
    )

    assert error == ""
    assert available == ("foo.x86_64", "bar")
    assert unavailable == ("baz.i686",)
    assert client.closed is True


def test_availability_does_not_match_wrong_arch() -> None:
    class _Client:
        def list_packages_fd(self, **_kwargs):
            return [{"name": "foo", "arch": "x86_64"}]

        def close(self) -> None:
            return None

    available, unavailable, error = check_manifest_package_availability(
        ["foo.i686", "foo.x86_64", "foo"],
        client_factory=_Client,
    )

    assert error == ""
    assert available == ("foo.x86_64", "foo")
    assert unavailable == ("foo.i686",)
