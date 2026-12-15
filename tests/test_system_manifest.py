"""Tests for Reproducible System Manifest collection and JSON/TOML/Kickstart export."""

from __future__ import annotations

import json
import os
import tomllib

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtWidgets import QApplication

from dendro.core.dnf5daemon_types import DnfRepository
from dendro.core.flatpak_inventory import FlatpakEntry, FlatpakInventory
from dendro.core.flatpak_remotes import FlatpakRemote
from dendro.core.host_environment import HostEnvironment, HostEnvironmentKind
from dendro.core.package_types import PackageInfo, PackageState
from dendro.core.rpmostree_status import RpmOstreeDeployment, RpmOstreeHostStatus
from dendro.core.system_manifest import (
    ManifestExportOptions,
    classify_manifest_repository,
    collect_system_manifest,
    manifest_to_dict,
    render_manifest_json,
    render_manifest_kickstart,
    render_manifest_toml,
)
from dendro.ui.manifest_export_dialog import SystemManifestDialog


def _sample_manifest(*, atomic: bool = False) -> object:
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
        PackageInfo(
            name="gpg-pubkey",
            version="abc123",
            release="1",
            arch="noarch",
            is_user_installed=True,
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
            metalink="https://mirrors.fedoraproject.org/metalink?repo=fedora-45",
        ),
        DnfRepository(
            identifier="updates",
            name="Fedora 45 - x86_64 - Updates",
            enabled=True,
            baseurl="https://mirrors.fedoraproject.org/metalink?repo=updates-released-f45",
            repo_file="/etc/yum.repos.d/fedora-updates.repo",
            metalink="https://mirrors.fedoraproject.org/metalink?repo=updates-released-f45",
        ),
        DnfRepository(
            identifier="copr:copr.fedorainfracloud.org:atim:starship",
            name="Copr repo for starship owned by atim",
            enabled=True,
            baseurl="https://download.copr.fedorainfracloud.org/results/atim/starship/fedora-45-x86_64/",
            repo_file="/etc/yum.repos.d/_copr:copr.fedorainfracloud.org:atim:starship.repo",
            baseurls=(
                "https://download.copr.fedorainfracloud.org/results/atim/starship/fedora-45-x86_64/",
            ),
        ),
        DnfRepository(
            identifier="rpmfusion-free",
            name="RPM Fusion for Fedora 45 - Free",
            enabled=True,
            baseurl="https://mirrors.rpmfusion.org/metalink?repo=free-fedora-45&arch=x86_64",
            repo_file="/etc/yum.repos.d/rpmfusion-free.repo",
            metalink="https://mirrors.rpmfusion.org/metalink?repo=free-fedora-45&arch=x86_64",
        ),
        DnfRepository(
            identifier="disabled-third-party",
            name="Disabled Repo",
            enabled=False,
            baseurl="https://example.invalid/repo",
            repo_file="/etc/yum.repos.d/disabled.repo",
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
                requested_packages=frozenset({"distrobox", "virt-manager"}),
                layered_packages=frozenset({"distrobox", "virt-manager"}),
                overridden_packages=frozenset({"mesa-va-drivers"}),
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
            FlatpakEntry(
                kind="runtime",
                name="GNOME Application Platform",
                application_id="org.gnome.Platform",
                version="49",
                branch="49",
                arch="x86_64",
                origin="flathub",
                installation="system",
                ref="runtime/org.gnome.Platform/x86_64/49",
                installed_size_text="800 MB",
                installed_size_bytes=800_000_000,
                runtime="",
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


def test_classify_copr_and_stock_repositories() -> None:
    copr_group = classify_manifest_repository(
        DnfRepository(
            identifier="copr:copr.fedorainfracloud.org:group_fedora-llvm-team:llvm-snapshots",
            name="LLVM Snapshots",
            enabled=True,
            baseurl="https://copr.fedorainfracloud.org/results/@fedora-llvm-team/llvm-snapshots/",
            repo_file="/etc/yum.repos.d/_copr.repo",
        )
    )
    assert copr_group.kind == "copr"
    assert copr_group.copr_slug == "@fedora-llvm-team/llvm-snapshots"


def test_manifest_json_toml_and_kickstart_outputs() -> None:
    manifest = _sample_manifest(atomic=True)

    assert [pkg.name for pkg in manifest.user_installed_packages] == [
        "neovim",
        "starship",
    ]
    assert [repo.id for repo in manifest.third_party_repos] == [
        "copr:copr.fedorainfracloud.org:atim:starship",
        "rpmfusion-free",
    ]
    assert manifest.rpm_ostree is not None
    assert manifest.rpm_ostree.layered_packages == ("distrobox", "virt-manager")

    # 1. JSON round-trip
    json_payload = json.loads(render_manifest_json(manifest))
    assert json_payload["rpm"]["user_installed"] == ["neovim", "starship"]
    assert json_payload["rpm"]["user_installed_details"][0] == {
        "name": "neovim",
        "arch": "x86_64",
        "evr": "0.11.0-1.fc45",
        "from_repo": "fedora",
    }
    assert json_payload["rpm_ostree"]["layered_packages"] == [
        "distrobox",
        "virt-manager",
    ]
    assert len(json_payload["flatpak"]["apps"]) == 1
    assert json_payload["flatpak"]["apps"][0]["application_id"] == "org.gnome.Builder"

    # 2. TOML 1.0 round-trip via stdlib tomllib
    toml_text = render_manifest_toml(manifest)
    parsed_toml = tomllib.loads(toml_text)
    assert parsed_toml == manifest_to_dict(manifest)

    # 3. Kickstart syntax and section coverage
    ks_text = render_manifest_kickstart(manifest)
    assert "#version=DEVEL" in ks_text
    assert "# COPR enable command: dnf5 copr enable -y atim/starship" in ks_text
    assert (
        "repo --name=copr:copr.fedorainfracloud.org:atim:starship "
        "--baseurl=https://download.copr.fedorainfracloud.org/results/atim/starship/fedora-45-x86_64/"
        in ks_text
    )
    assert (
        "repo --name=rpmfusion-free "
        "--metalink='https://mirrors.rpmfusion.org/metalink?repo=free-fedora-45&arch=x86_64'"
        in ks_text
    )
    assert "# rpm-ostree install distrobox virt-manager" in ks_text
    assert "%packages\nneovim\nstarship\n%end" in ks_text
    assert (
        "# flatpak remote-add --system --if-not-exists flathub https://dl.flathub.org/repo/"
        in ks_text
    )
    assert (
        "# flatpak install --system -y --noninteractive flathub org.gnome.Builder//stable"
        in ks_text
    )

    # Toggling options excludes disabled sections cleanly
    minimal = ManifestExportOptions(
        include_user_rpms=False,
        include_third_party_repos=False,
        include_rpm_ostree=False,
        include_flatpaks=False,
    )
    minimal_toml = tomllib.loads(render_manifest_toml(manifest, minimal))
    assert minimal_toml["rpm"]["user_installed"] == []
    assert minimal_toml["rpm"]["third_party_repos"] == []
    assert "rpm_ostree" not in minimal_toml
    assert "flatpak" not in minimal_toml


def test_kickstart_and_toml_sanitize_untrusted_newlines_and_directives() -> None:
    crafted_repo = DnfRepository(
        identifier="evil\n%post\nrm -rf /",
        name="Crafted\nRepo",
        enabled=True,
        baseurl="https://example.com/repo\n%end",
        repo_file="/etc/yum.repos.d/crafted.repo",
    )
    crafted_pkg = PackageInfo(
        name="badpkg\n%end\nmalicious",
        is_user_installed=True,
        state=PackageState.INSTALLED,
    )
    manifest = collect_system_manifest(
        packages=(crafted_pkg,),
        repositories=(crafted_repo,),
        environment=HostEnvironment.flatpak(),
        releasever_override="45",
    )
    ks_text = render_manifest_kickstart(manifest)
    assert "rm -rf" not in ks_text
    assert "malicious" not in ks_text
    # Ensure valid TOML even with hostile control chars in metadata.
    parsed = tomllib.loads(render_manifest_toml(manifest))
    assert parsed["schema_version"] == 1


def test_manifest_export_dialog_switches_formats_copies_and_saves(
    qtbot, monkeypatch, tmp_path
) -> None:
    manifest = _sample_manifest(atomic=True)
    dialog = SystemManifestDialog(
        host_environment=HostEnvironment(
            kind=HostEnvironmentKind.ATOMIC_OSTREE, usr_read_only=True
        ),
        initial_manifest=manifest,
    )
    qtbot.addWidget(dialog)

    # Default JSON
    assert json.loads(dialog.preview_edit.toPlainText())["schema_version"] == 1
    assert "2 user RPMs" in dialog.summary_label.text()

    # Switch to TOML
    idx_toml = dialog.format_selector.findData("toml")
    dialog.format_selector.setCurrentIndex(idx_toml)
    assert tomllib.loads(dialog.preview_edit.toPlainText())["schema_version"] == 1

    # Switch to Kickstart
    idx_ks = dialog.format_selector.findData("kickstart")
    dialog.format_selector.setCurrentIndex(idx_ks)
    assert "%packages" in dialog.preview_edit.toPlainText()

    # Copy to clipboard
    dialog.copy_btn.click()
    assert "%packages" in QApplication.clipboard().text()

    # Save manifest to file
    out_file = tmp_path / "backup.ks"
    monkeypatch.setattr(
        "dendro.ui.manifest_export_dialog.QFileDialog.getSaveFileName",
        lambda *_a, **_kw: (str(out_file), "Kickstart File (*.ks)"),
    )
    dialog.save_btn.click()
    assert out_file.read_text(encoding="utf-8") == dialog.preview_edit.toPlainText()


def test_main_window_opens_manifest_dialog_with_loaded_packages(
    qtbot, monkeypatch, tmp_path
) -> None:
    from dendro.ui.main_window import MainWindow

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setattr(MainWindow, "_load_packages", lambda self: None)

    window = MainWindow(host_environment=HostEnvironment.traditional())
    qtbot.addWidget(window)
    monkeypatch.setattr(window.thread_pool, "start", lambda *_a, **_kw: None)
    window._all_packages_cache = [
        PackageInfo(
            name="tmux",
            version="3.5",
            release="1.fc45",
            arch="x86_64",
            is_user_installed=True,
            repository="updates",
            state=PackageState.INSTALLED,
        )
    ]

    opened: list[tuple[int, str]] = []
    monkeypatch.setattr(
        SystemManifestDialog,
        "exec",
        lambda self: (
            opened.append((len(self._packages), self.preview_edit.toPlainText())),
            0,
        )[1],
    )
    window._open_manifest_export_dialog()
    assert len(opened) == 1
    assert opened[0][0] == 1
    assert '"tmux"' in opened[0][1]
    window.close()


def test_manifest_dialog_import_compare_and_build_plan(
    qtbot, monkeypatch, tmp_path
) -> None:
    manifest = _sample_manifest(atomic=False)
    source = tmp_path / "manifest.json"
    source.write_text(render_manifest_json(manifest), encoding="utf-8")

    installed = (
        PackageInfo(
            name="neovim",
            version="0.11.1",
            release="1.fc45",
            arch="x86_64",
            is_user_installed=True,
            state=PackageState.INSTALLED,
        ),
    )

    class _DialogAvailabilityClient:
        def list_packages_fd(self, **kwargs):
            patterns = tuple(kwargs.get("patterns") or ())
            if any("starship" in str(p).lower() for p in patterns):
                return [{"name": "starship", "arch": "x86_64", "evr": "1.0-1"}]
            return []

        def close(self) -> None:
            return None

    # Run workers synchronously for deterministic UI assertions.
    def _run_sync(_scope, _thread_pool, worker, raise_on_error=True):
        worker.run()
        return True

    monkeypatch.setattr(
        "dendro.ui.manifest_export_dialog.start_scoped_worker",
        _run_sync,
    )

    dialog = SystemManifestDialog(
        packages=installed,
        host_environment=HostEnvironment.traditional(),
        initial_manifest=collect_system_manifest(
            packages=installed,
            repositories=(),
            flatpak_remotes_loader=lambda _scopes: (),
            flatpak_inventory_loader=lambda: FlatpakInventory(entries=()),
            releasever_override="45",
        ),
        dnf_client_factory=_DialogAvailabilityClient,
    )
    qtbot.addWidget(dialog)

    monkeypatch.setattr(
        "dendro.ui.manifest_export_dialog.QFileDialog.getOpenFileName",
        lambda *_a, **_kw: (str(source), "JSON Manifest (*.json)"),
    )

    requested: list[list[str]] = []
    dialog.install_plan_requested.connect(requested.append)

    dialog.import_btn.click()

    assert dialog._comparison is not None
    assert "starship" in dialog.preview_edit.toPlainText()
    assert not dialog.build_plan_btn.isHidden()
    assert dialog.build_plan_btn.isEnabled()

    from PyQt6.QtWidgets import QMessageBox as _QMB

    monkeypatch.setattr(
        "dendro.ui.manifest_export_dialog.QMessageBox.question",
        lambda *_a, **_kw: _QMB.StandardButton.Yes,
    )
    dialog.build_plan_btn.click()

    assert requested == [["starship.x86_64"]]
    dialog.close()


def test_manifest_dialog_import_error_is_reported(qtbot, monkeypatch, tmp_path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")

    def _run_sync(_scope, _thread_pool, worker, raise_on_error=True):
        worker.run()
        return True

    monkeypatch.setattr(
        "dendro.ui.manifest_export_dialog.start_scoped_worker",
        _run_sync,
    )
    monkeypatch.setattr(
        "dendro.ui.manifest_export_dialog.QFileDialog.getOpenFileName",
        lambda *_a, **_kw: (str(bad), "JSON Manifest (*.json)"),
    )

    dialog = SystemManifestDialog(
        packages=(),
        host_environment=HostEnvironment.traditional(),
        initial_manifest=_sample_manifest(atomic=False),
    )
    qtbot.addWidget(dialog)

    dialog.import_btn.click()

    assert not dialog.feedback_label.isHidden()
    assert "Could not import manifest" in dialog.feedback_label.text()
    assert dialog._comparison is None
    dialog.close()
