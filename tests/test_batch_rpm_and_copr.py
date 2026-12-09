"""Tests for 2.4: Batch multi-selection, GUI .rpm open/drag-drop, GPG notice, and COPR shorthand."""

from __future__ import annotations

import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest
from PyQt6.QtCore import QMimeData, QPointF, Qt, QUrl
from PyQt6.QtGui import QDragEnterEvent, QDropEvent, QGuiApplication
from PyQt6.QtWidgets import QAbstractItemView, QMenu, QMessageBox

from dendro.core.backend import (
    PackageCapabilities,
    PackageInfo,
    PackageState,
    RpmSignatureReport,
    RpmSignatureState,
)
from dendro.core.host_environment import HostEnvironment
from dendro.core.models import DependencyTreeModel
from dendro.core.repository_addition import (
    RepositoryConfigDownloadError,
    resolve_copr_shorthand,
    resolve_repository_input,
)
from dendro.core.rpm_inspection import (
    LocalRpmInspectionResult,
    parse_rpmkeys_output,
    verify_rpm_file_signature,
)
from dendro.main import _normalize_rpm_cli_path
from dendro.ui.header import HeaderBar
from dendro.ui.host_dialogs import LocalRpmInstallDialog
from dendro.ui.repo_dialog import RepoManagerDialog


def _pkg(
    name: str,
    *,
    state: PackageState = PackageState.AVAILABLE,
    has_update: bool = False,
    is_protected: bool = False,
) -> PackageInfo:
    return PackageInfo(
        name=name,
        version="1.0",
        release="1.fc45",
        arch="x86_64",
        summary=f"{name} summary",
        state=state,
        has_update=has_update,
        available_update_version="1.1-1.fc45" if has_update else "",
        is_protected=is_protected,
    )


def test_parse_rpmkeys_output_states() -> None:
    trusted = parse_rpmkeys_output(
        "foo.rpm: digests signatures OK\n    Header RSA/SHA256 Signature, key ID abc123def456: OK",
        "",
        0,
    )
    assert trusted.state == RpmSignatureState.TRUSTED
    assert trusted.is_trusted is True
    assert trusted.requires_caution is False
    assert "abc123def456" in trusted.key_ids

    untrusted = parse_rpmkeys_output(
        "foo.rpm: Header V4 RSA/SHA256 Signature, key ID f00ba7: NOKEY\nfoo.rpm: digests SIGNATURES NOT OK",
        "",
        1,
    )
    assert untrusted.state == RpmSignatureState.UNTRUSTED_OR_MISSING_KEY
    assert untrusted.requires_caution is True
    assert "f00ba7" in untrusted.key_ids

    unsigned = parse_rpmkeys_output(
        "foo.rpm: digests OK\n    Header RSA/SHA256 Signature: NOTFOUND",
        "",
        0,
    )
    assert unsigned.state == RpmSignatureState.UNSIGNED
    assert unsigned.requires_caution is True

    bad = parse_rpmkeys_output(
        "foo.rpm: Header RSA/SHA256 Signature: BAD",
        "",
        1,
    )
    assert bad.state == RpmSignatureState.INVALID_OR_TAMPERED
    assert bad.requires_caution is True


def test_parse_rpmkeys_output_rpm6_fingerprints_and_multisig() -> None:
    v4_fp = "771B18D3D7BAA28734333C424344591E1964C5FC"
    trusted_rpm6_v4 = parse_rpmkeys_output(
        (
            "/tmp/hello-2.0-1.x86_64.rpm:\n"
            f"    Header OpenPGP V4 EdDSA/SHA512 signature, key fingerprint: {v4_fp}: OK\n"
            "    Header SHA256 digest: OK\n"
            "    Payload SHA256 digest: OK\n"
        ),
        "",
        0,
    )
    assert trusted_rpm6_v4.state == RpmSignatureState.TRUSTED
    assert trusted_rpm6_v4.key_ids == (v4_fp.lower(),)

    v6_fp = "036824F0AC60AED6F1A3256F88190469F6D7255E3D8E41C577233AA03E0BB9D3"
    trusted_rpm6_v6 = parse_rpmkeys_output(
        (
            "/build/attrtest-1.0-1.noarch.rpm:\n"
            f"    Header OpenPGP V6 MLDSA87+Ed448/SHA512 signature, key fingerprint {v6_fp}: OK\n"
            "    Header SHA3-256 digest: OK\n"
            "    Payload SHA3-256 digest: OK\n"
        ),
        "",
        0,
    )
    assert trusted_rpm6_v6.state == RpmSignatureState.TRUSTED
    assert trusted_rpm6_v6.key_ids == (v6_fp.lower(),)

    not_trusted_with_colons = parse_rpmkeys_output(
        (
            "/tmp/hello.rpm:\n"
            f"    Header OpenPGP V4 RSA/SHA512 signature, key fingerprint: {v4_fp}: NOTTRUSTED (policy error: RSA2048 rejected)\n"
            "    Header SHA256 digest: OK\n"
        ),
        (
            "error: Verifying a signature using certificate 771B18D3D7BAA28734333C424344591E1964C5FC (test):\n"
            "  1. Certificate 4344591E1964C5FC invalid: policy violation\n"
        ),
        1,
    )
    assert not_trusted_with_colons.state == RpmSignatureState.UNTRUSTED_OR_MISSING_KEY
    assert not_trusted_with_colons.key_ids == (v4_fp.lower(),)

    multisig_missing_key = parse_rpmkeys_output(
        (
            "/tmp/hello.rpm:\n"
            "    Header OpenPGP V4 EdDSA/SHA512 signature, key ID b0645aec757bf69e: NOKEY\n"
            f"    Header OpenPGP V4 ECDSA/SHA512 signature, key fingerprint: {v4_fp}: OK\n"
            "    Header SHA256 digest: OK\n"
        ),
        "",
        1,
    )
    assert multisig_missing_key.state == RpmSignatureState.UNTRUSTED_OR_MISSING_KEY
    assert multisig_missing_key.key_ids == ("b0645aec757bf69e", v4_fp.lower())

    second_fp = "152bb32fd9ca982797e835cfb0645aec757bf69e"
    multisig_policy_transition = parse_rpmkeys_output(
        (
            "/tmp/hello.rpm:\n"
            f"    Header OpenPGP V4 EdDSA/SHA512 signature, key fingerprint: {second_fp}: OK\n"
            f"    Header OpenPGP V4 RSA/SHA512 signature, key fingerprint: {v4_fp}: NOTTRUSTED\n"
            "    Header SHA256 digest: OK\n"
        ),
        "",
        0,
    )
    assert multisig_policy_transition.state == RpmSignatureState.TRUSTED
    assert multisig_policy_transition.key_ids == (second_fp, v4_fp.lower())


def test_parse_rpmkeys_output_digest_only_and_not_ok_summaries() -> None:
    digest_only_sig_filename = parse_rpmkeys_output(
        (
            "/tmp/my-sig-tool-v4-1.0.rpm:\n"
            "    Header SHA256 digest: OK\n"
            "    Payload SHA256 digest: OK\n"
        ),
        "",
        0,
    )
    assert digest_only_sig_filename.state == RpmSignatureState.UNSIGNED
    assert digest_only_sig_filename.requires_caution is True

    digest_only_summary = parse_rpmkeys_output(
        "/tmp/unsigned-pkg.rpm: digests OK\n",
        "",
        0,
    )
    assert digest_only_summary.state == RpmSignatureState.UNSIGNED
    assert digest_only_summary.requires_caution is True

    signatures_not_ok_only = parse_rpmkeys_output(
        "/tmp/unsigned-or-missing.rpm: digests SIGNATURES NOT OK\n",
        "",
        1,
    )
    assert signatures_not_ok_only.state == RpmSignatureState.INVALID_OR_TAMPERED
    assert signatures_not_ok_only.requires_caution is True

    bad_digest_with_colons = parse_rpmkeys_output(
        (
            "/tmp/corrupt.rpm:\n"
            "    Header SHA256 digest: BAD (Expected aa:bb != cc:dd)\n"
        ),
        "",
        1,
    )
    assert bad_digest_with_colons.state == RpmSignatureState.INVALID_OR_TAMPERED


def test_verify_rpm_file_signature_enforces_signature_level_and_parses_rpm6(
    tmp_path: Path,
) -> None:
    rpm_file = tmp_path / "sample.rpm"
    rpm_file.write_bytes(b"rpm-placeholder")
    v4_fp = "771b18d3d7baa28734333c424344591e1964c5fc"
    fake_proc = subprocess.CompletedProcess(
        args=["rpmkeys"],
        returncode=0,
        stdout=(
            f"{rpm_file}:\n"
            f"    Header OpenPGP V4 EdDSA/SHA512 signature, key fingerprint: {v4_fp}: OK\n"
            "    Header SHA256 digest: OK\n"
        ),
        stderr="",
    )
    with patch(
        "dendro.core.rpm_inspection.subprocess.run", return_value=fake_proc
    ) as run_mock:
        report = verify_rpm_file_signature(str(rpm_file))

    assert report.state == RpmSignatureState.TRUSTED
    assert report.key_ids == (v4_fp,)
    run_mock.assert_called_once()
    called_cmd = run_mock.call_args.args[0]
    assert called_cmd == [
        "rpmkeys",
        "-Kv",
        "--define",
        "_pkgverify_level all",
        "--",
        str(rpm_file),
    ]


def test_normalize_rpm_cli_path_handles_file_uris_and_rejects_bad_inputs(
    tmp_path: Path,
) -> None:
    rpm_path = tmp_path / "my package.rpm"
    rpm_path.write_bytes(b"")
    uri = rpm_path.as_uri()
    assert _normalize_rpm_cli_path(uri) == str(rpm_path)
    assert _normalize_rpm_cli_path(str(rpm_path)) == str(rpm_path)
    assert _normalize_rpm_cli_path("https://example.org/foo.rpm") == (
        "https://example.org/foo.rpm"
    )


def test_desktop_entry_advertises_rpm_mime_and_file_arg() -> None:
    desktop = Path("data/io.github.xyasharx.Dendro.desktop").read_text(encoding="utf-8")
    assert "Exec=dendro %f" in desktop
    assert "Icon=dendro" in desktop
    assert "application/x-rpm" in desktop
    assert "application/x-redhat-package-manager" in desktop


def test_copr_shorthand_resolution_and_validation(tmp_path: Path) -> None:
    url, slug = resolve_copr_shorthand("copr:atim/starship", releasever="44")
    assert slug == "atim/starship"
    assert (
        url
        == "https://copr.fedorainfracloud.org/coprs/atim/starship/repo/fedora-44/atim-starship-fedora-44.repo"
    )

    grp_url, grp_slug = resolve_copr_shorthand("@kdesig/kde-beta", releasever="rawhide")
    assert grp_slug == "@kdesig/kde-beta"
    assert (
        grp_url
        == "https://copr.fedorainfracloud.org/coprs/g/kdesig/kde-beta/repo/fedora-rawhide/group_kdesig-kde-beta-fedora-rawhide.repo"
    )

    bare_url, bare_slug = resolve_repository_input(
        "solopasha/hyprland", releasever="43"
    )
    assert bare_slug == "solopasha/hyprland"
    assert bare_url.startswith(
        "https://copr.fedorainfracloud.org/coprs/solopasha/hyprland/"
    )

    https_url, none_slug = resolve_repository_input(
        "https://example.org/custom/test.repo", releasever="43"
    )
    assert none_slug is None
    assert https_url == "https://example.org/custom/test.repo"

    for invalid in (
        "copr://owner/proj",
        "owner/../proj",
        "owner/proj/extra",
        "http://example.org/test.repo",
        "  atim/starship",
    ):
        with pytest.raises(RepositoryConfigDownloadError):
            resolve_repository_input(invalid, releasever="44")


def test_repo_dialog_expands_copr_shorthand_with_resolved_confirmation(
    qtbot, monkeypatch
) -> None:
    dlg = RepoManagerDialog()
    qtbot.addWidget(dlg)
    emitted_urls: list[str] = []
    dlg.repo_add_requested.connect(emitted_urls.append)

    prompts: list[str] = []

    def _fake_question(_parent, _title, text, *_args, **_kwargs):
        prompts.append(text)
        return QMessageBox.StandardButton.Yes

    monkeypatch.setattr(QMessageBox, "question", _fake_question)
    with patch(
        "dendro.ui.repo_dialog.resolve_repository_input",
        return_value=(
            "https://copr.fedorainfracloud.org/coprs/atim/starship/repo/fedora-44/atim-starship-fedora-44.repo",
            "atim/starship",
        ),
    ):
        dlg.repo_address_input.setText("copr:atim/starship")
        dlg._on_add_repo_clicked()

    assert len(prompts) == 1
    assert "atim/starship" in prompts[0]
    assert "https://copr.fedorainfracloud.org/coprs/atim/starship/" in prompts[0]
    assert emitted_urls == [
        "https://copr.fedorainfracloud.org/coprs/atim/starship/repo/fedora-44/atim-starship-fedora-44.repo"
    ]


@pytest.mark.parametrize(
    ("sig_state", "expected_tone"),
    [
        (RpmSignatureState.TRUSTED, "verified"),
        (RpmSignatureState.UNTRUSTED_OR_MISSING_KEY, "warning"),
        (RpmSignatureState.UNSIGNED, "unsigned"),
        (RpmSignatureState.INVALID_OR_TAMPERED, "error"),
        (RpmSignatureState.UNAVAILABLE, "neutral"),
    ],
)
def test_local_rpm_install_dialog_renders_signature_tone_and_provides_count(
    qtbot, sig_state: RpmSignatureState, expected_tone: str
) -> None:
    report = RpmSignatureReport(
        state=sig_state,
        summary=f"Signature verdict: {sig_state.value}",
        details=("Header OpenPGP detail line",),
        key_ids=("deadbeef01",),
    )
    info = LocalRpmInspectionResult(
        file_path="/tmp/demo-1.0-1.fc45.x86_64.rpm",
        name="demo",
        version="1.0",
        release="1.fc45",
        arch="x86_64",
        summary="Demo package",
        description="Demo package description",
        license="MIT",
        url="https://example.org",
        size_bytes=2048,
        requires=["glibc"],
        capabilities=PackageCapabilities(
            provides=("demo = 1.0", "libdemo.so.1"),
            requires=("glibc",),
        ),
        signature_report=report,
    )
    dlg = LocalRpmInstallDialog(info, host_environment=HostEnvironment.traditional())
    qtbot.addWidget(dlg)
    assert hasattr(dlg, "signature_notice_label")
    assert dlg.signature_notice_label.property("sigTone") == expected_tone
    assert "deadbeef01" in dlg.signature_notice_label.toolTip()
    assert hasattr(dlg, "provides_count_label")
    assert "2" in dlg.provides_count_label.text()


def test_header_open_rpm_button_and_flatpak_disable(qtbot) -> None:
    header = HeaderBar()
    qtbot.addWidget(header)
    clicks: list[bool] = []
    header.open_rpm_clicked.connect(lambda: clicks.append(True))

    header.configure_host_environment(HostEnvironment.traditional())
    assert header.open_rpm_action in header.packages_menu.actions()
    assert header.open_rpm_action.isEnabled() is True
    header.open_rpm_action.trigger()
    assert clicks == [True]

    header.configure_host_environment(HostEnvironment.flatpak())
    assert header.open_rpm_action.isEnabled() is False


def test_batch_selection_model_bar_actions_and_drag_drop(
    qtbot, monkeypatch, tmp_path: Path
) -> None:
    from dendro.ui import main_window as mw_mod

    monkeypatch.setattr(mw_mod.PackageQueryWorker, "run", lambda self: None)
    monkeypatch.setattr(
        mw_mod, "_window_host_environment", lambda _w: HostEnvironment.traditional()
    )
    window = mw_mod.MainWindow()
    qtbot.addWidget(window)
    window.show()

    assert (
        window.tree_view.selectionMode()
        == QAbstractItemView.SelectionMode.ExtendedSelection
    )

    p1 = _pkg("alpha", state=PackageState.AVAILABLE)
    p2 = _pkg("beta", state=PackageState.AVAILABLE)
    p3 = _pkg("gamma", state=PackageState.INSTALLED, has_update=True)
    p4 = _pkg("systemd", state=PackageState.INSTALLED, is_protected=True)
    window.proxy_model.set_category_filter("all")
    window.tree_model.set_packages([p1, p2, p3, p4])

    # Batch model method directly updates multiple packages cleanly
    model: DependencyTreeModel = window.tree_model
    idx1 = model.createIndex(0, 0, model.item_for_package(p1))
    idx2 = model.createIndex(1, 0, model.item_for_package(p2))
    assert (
        model.set_packages_queue_state_batch([idx1, idx2], PackageState.QUEUED_INSTALL)
        == 2
    )
    assert p1.state == PackageState.QUEUED_INSTALL
    assert p2.state == PackageState.QUEUED_INSTALL

    # Select all 4 rows in proxy view and verify BatchSelectionBar becomes visible with exact counts
    sel_model = window.tree_view.selectionModel()
    assert sel_model is not None
    sel_model.clearSelection()
    for row in range(window.proxy_model.rowCount()):
        sel_model.select(
            window.proxy_model.index(row, 0),
            sel_model.SelectionFlag.Select | sel_model.SelectionFlag.Rows,
        )
    window._sync_batch_selection_bar()
    assert window.batch_bar.isVisible() is True
    assert window.batch_unqueue_btn.isVisible() is True
    assert window.batch_upgrade_btn.isVisible() is True
    assert window.batch_remove_btn.isVisible() is True

    # Batch upgrade button upgrades gamma
    window.batch_upgrade_btn.click()
    assert p3.state == PackageState.QUEUED_UPGRADE

    # Context menu includes multi-selection batch actions
    actions_seen: list[str] = []
    orig_exec = QMenu.exec
    try:
        QMenu.exec = lambda self_menu, _pos=None: actions_seen.extend(
            a.text() for a in self_menu.actions()
        )
        pos = window.tree_view.visualRect(window.proxy_model.index(0, 0)).center()
        window._on_tree_context_menu(pos)
    finally:
        QMenu.exec = orig_exec
    assert any("Copy 4 Package Names" in t for t in actions_seen)
    assert any("Queue Removal" in t for t in actions_seen)

    # Batch clear queue restores alpha & beta to AVAILABLE and gamma to INSTALLED
    window._batch_clear_queued()
    assert p1.state == PackageState.AVAILABLE
    assert p2.state == PackageState.AVAILABLE
    assert p3.state == PackageState.INSTALLED

    # Batch install button now becomes visible for alpha & beta and queues both
    window._sync_batch_selection_bar()
    assert window.batch_install_btn.isVisible() is True
    window.batch_install_btn.click()
    assert p1.state == PackageState.QUEUED_INSTALL
    assert p2.state == PackageState.QUEUED_INSTALL

    # Clear selection button clears selection and hides BatchSelectionBar
    window.batch_clear_selection_btn.click()
    assert window.batch_bar.isVisible() is False

    # Re-select for remaining checks
    for row in range(window.proxy_model.rowCount()):
        sel_model.select(
            window.proxy_model.index(row, 0),
            sel_model.SelectionFlag.Select | sel_model.SelectionFlag.Rows,
        )
    window._sync_batch_selection_bar()

    # Batch copy writes selected names to clipboard
    window._batch_copy_names()
    clipboard_names = QGuiApplication.clipboard().text().splitlines()
    assert set(clipboard_names) == {"alpha", "beta", "gamma", "systemd"}

    # Protected package warning blocks removal when user clicks No
    monkeypatch.setattr(
        QMessageBox,
        "warning",
        lambda *_args, **_kwargs: QMessageBox.StandardButton.No,
    )
    window._batch_queue_packages(PackageState.QUEUED_REMOVE)
    assert p4.state == PackageState.INSTALLED

    # Drag and drop .rpm calls open_local_rpm while non-.rpm files are ignored
    opened_rpms: list[str] = []
    monkeypatch.setattr(window, "open_local_rpm", opened_rpms.append)

    txt_file = tmp_path / "notes.txt"
    txt_file.write_text("hello", encoding="utf-8")
    mime_bad = QMimeData()
    mime_bad.setUrls([QUrl.fromLocalFile(str(txt_file))])
    drag_bad = QDragEnterEvent(
        window.rect().center(),
        Qt.DropAction.CopyAction,
        mime_bad,
        Qt.MouseButton.LeftButton,
        Qt.KeyboardModifier.NoModifier,
    )
    window.dragEnterEvent(drag_bad)
    assert not drag_bad.isAccepted()

    rpm_file = tmp_path / "sample.rpm"
    rpm_file.write_bytes(b"\xed\xab\xee\xdb")
    mime_good = QMimeData()
    mime_good.setUrls([QUrl.fromLocalFile(str(rpm_file))])
    drag_good = QDragEnterEvent(
        window.rect().center(),
        Qt.DropAction.CopyAction,
        mime_good,
        Qt.MouseButton.LeftButton,
        Qt.KeyboardModifier.NoModifier,
    )
    window.dragEnterEvent(drag_good)
    assert drag_good.isAccepted()

    drop_good = QDropEvent(
        QPointF(window.rect().center()),
        Qt.DropAction.CopyAction,
        mime_good,
        Qt.MouseButton.LeftButton,
        Qt.KeyboardModifier.NoModifier,
    )
    window.dropEvent(drop_good)
    assert opened_rpms == [str(rpm_file)]
    window.close()
