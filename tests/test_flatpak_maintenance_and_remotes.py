"""Regression coverage for 2.5 Flatpak unused runtime cleanup, update-all, remotes, and install."""

from __future__ import annotations

import contextlib
import inspect
import subprocess

import pytest

from dendro.core import flatpak_maintenance as fm
from dendro.core import flatpak_remotes as fr
from dendro.core.flatpak_common import FLATPAK_BINARY, FlatpakUninstallError
from dendro.core.flatpak_inventory import (
    FlatpakEntry,
    FlatpakInventory,
    FlatpakInventoryError,
)
from dendro.core.operation_gate import HostOperationGate
from dendro.ui.flatpak_dialog import FlatpakInventoryDialog
from dendro.ui.flatpak_remotes_widget import _AddRemoteDialog

UNUSED_LINE_USER = (
    "GNOME Application Platform\torg.gnome.Platform\t47\t47\tx86_64\tflathub\tuser\t"
    "org.gnome.Platform/x86_64/47\t612.4 MB\t"
)
UNUSED_LINE_SYS = (
    "Freedesktop Platform\torg.freedesktop.Platform\t24.08\t24.08\tx86_64\tfedora\tsystem\t"
    "org.freedesktop.Platform/x86_64/24.08\t420.0 MB\t"
)
REMOTES_USER = (
    "flathub\tFlathub\thttps://dl.flathub.org/repo/\t-\t-\tuser\thttps://flathub.org\n"
)
REMOTES_SYS = (
    "fedora\tFedora Flatpaks\toci+https://registry.fedoraproject.org\tverified\t-\tsystem,oci\t-\n"
    "flathub-disabled\tFlathub Filtered\thttps://dl.flathub.org/repo/\tverified\t/etc/flatpak/filter\tsystem,disabled,no-gpg-verify\t-\n"
)
REMOTE_LS_SAMPLE = (
    "Calculator\tPerform arithmetic\torg.gnome.Calculator\t47.0\tstable\tx86_64\tflathub\t"
    "app/org.gnome.Calculator/x86_64/stable\t4.2 MB\t1.5 MB\n"
    "GIMP\tImage editor\torg.gimp.GIMP\t2.10.38\tstable\tx86_64\tflathub\t"
    "app/org.gimp.GIMP/x86_64/stable\t320.0 MB\t95.0 MB\n"
)


def _proc(rc: int = 0, stdout: bytes = b"", stderr: bytes = b""):
    return subprocess.CompletedProcess(
        args=[FLATPAK_BINARY], returncode=rc, stdout=stdout, stderr=stderr
    )


def _version_aware_runner(calls: list[list[str]], *, rc: int = 0, stderr: bytes = b""):
    def _runner(cmd, **_kwargs):
        calls.append(list(cmd))
        if cmd == [FLATPAK_BINARY, "--version"]:
            return _proc(0, stdout=b"Flatpak 1.16.6\n")
        return _proc(rc, stderr=stderr)

    return _runner


# ---------------------------------------------------------------------------
# Unused runtime discovery & cleanup + Update all
# ---------------------------------------------------------------------------


def test_build_maintenance_commands_respect_polkit_and_progress_rules() -> None:
    assert "--noninteractive" not in fm.build_unused_cleanup_command("system")
    assert "--noninteractive" in fm.build_unused_cleanup_command("user")
    assert fm.build_update_all_command("user") == [
        FLATPAK_BINARY,
        "--user",
        "update",
        "-y",
    ]
    assert fm.build_update_all_command("system") == [
        FLATPAK_BINARY,
        "--system",
        "update",
        "-y",
    ]


def test_load_unused_flatpak_runtimes_dedupes_and_sums_sizes() -> None:
    def _runner(cmd, **_kwargs):
        if "--user" in cmd:
            return _proc(0, stdout=UNUSED_LINE_USER.encode("utf-8"))
        if "--system" in cmd:
            return _proc(0, stdout=UNUSED_LINE_SYS.encode("utf-8"))
        return _proc(0)

    preview = fm.load_unused_flatpak_runtimes(
        runner=_runner, in_sandbox=lambda: False, binary_present=lambda: True
    )
    assert len(preview.entries) == 2
    assert preview.scopes == ("user", "system")
    assert preview.total_bytes > 1_000_000_000


def test_maintenance_refuses_inside_flatpak_sandbox() -> None:
    def _fail_runner(*_args, **_kwargs):
        raise AssertionError("subprocess must never run in Flatpak sandbox")

    with pytest.raises(FlatpakInventoryError, match="unavailable in Flatpak"):
        fm.load_unused_flatpak_runtimes(
            runner=_fail_runner, in_sandbox=lambda: True, binary_present=lambda: True
        )
    with pytest.raises(FlatpakUninstallError, match="unavailable in Flatpak"):
        fm.run_flatpak_unused_cleanup(
            ("user",), gate=None, runner=_fail_runner, in_sandbox=lambda: True
        )
    with pytest.raises(FlatpakUninstallError, match="unavailable in Flatpak"):
        fm.run_flatpak_update_all(
            ("system",),
            gate=HostOperationGate(),
            runner=_fail_runner,
            in_sandbox=lambda: True,
        )


def test_system_cleanup_and_update_all_claim_gate_and_verify_version() -> None:
    gate = HostOperationGate()
    calls: list[list[str]] = []
    runner = _version_aware_runner(calls)

    msg = fm.run_flatpak_unused_cleanup(
        ("user", "system"),
        gate=gate,
        runner=runner,
        in_sandbox=lambda: False,
        binary_present=lambda: True,
    )
    assert "user and system" in msg
    assert gate.active is None
    assert [FLATPAK_BINARY, "--system", "uninstall", "-y", "--unused"] in calls

    calls.clear()
    msg2 = fm.run_flatpak_update_all(
        ("system",),
        gate=gate,
        runner=runner,
        in_sandbox=lambda: False,
        binary_present=lambda: True,
    )
    assert "system" in msg2
    assert gate.active is None
    assert [FLATPAK_BINARY, "--system", "update", "-y"] in calls


def test_system_update_all_refuses_when_gate_busy() -> None:
    gate = HostOperationGate()
    gate.claim("dnf", "Installing rpm")
    try:
        with pytest.raises(FlatpakUninstallError, match="Another system operation"):
            fm.run_flatpak_update_all(
                ("system",),
                gate=gate,
                in_sandbox=lambda: False,
                binary_present=lambda: True,
            )
    finally:
        gate.release("dnf")


# ---------------------------------------------------------------------------
# Remotes & App Browser/Install
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_name", ["", "-flathub", "123repo", "a b", "repo/evil", "x" * 70]
)
def test_validate_remote_name_rejects_invalid_values(bad_name: str) -> None:
    with pytest.raises(ValueError):
        fr.validate_remote_name(bad_name)


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "http://dl.flathub.org/repo/flathub.flatpakrepo",
        "file:///etc/passwd",
        "-badflag",
        "https://user:pass@dl.flathub.org/repo/flathub.flatpakrepo",
        "https://dl.flathub.org/repo/flathub.flatpakrepo#frag",
        "https://dl.flathub.org/repo/flathub.flatpakrepo withspace",
    ],
)
def test_validate_remote_url_enforces_strict_https(bad_url: str) -> None:
    with pytest.raises(ValueError):
        fr.validate_remote_url(bad_url)


def test_parse_flatpak_remotes_output_extracts_scope_filter_and_options() -> None:
    user_remotes = fr.parse_flatpak_remotes_output(REMOTES_USER, "user")
    sys_remotes = fr.parse_flatpak_remotes_output(REMOTES_SYS, "system")

    assert len(user_remotes) == 1
    assert user_remotes[0].name == "flathub"
    assert user_remotes[0].enabled is True
    assert user_remotes[0].installation == "user"
    assert user_remotes[0].gpg_verify is True

    assert len(sys_remotes) == 2
    fedora, disabled = sys_remotes
    assert fedora.is_oci is True
    assert fedora.subset == "verified"
    assert fedora.is_filtered is True
    assert disabled.enabled is False
    assert disabled.gpg_verify is False
    assert disabled.filter_path == "/etc/flatpak/filter"


def test_parse_flatpak_remote_ls_output_parses_and_validates_apps() -> None:
    apps = fr.parse_flatpak_remote_ls_output(
        REMOTE_LS_SAMPLE, fallback_origin="flathub"
    )
    assert [a.application_id for a in apps] == ["org.gnome.Calculator", "org.gimp.GIMP"]
    assert apps[0].download_size_text == "1.5 MB"
    assert apps[1].origin == "flathub"


def test_remote_mutations_and_install_respect_gate_and_sandbox() -> None:
    def _fail_runner(*_args, **_kwargs):
        raise AssertionError("subprocess must never run in sandbox")

    with pytest.raises(FlatpakUninstallError, match="unavailable in Flatpak"):
        fr.run_flatpak_add_remote(
            "flathub",
            fr.FLATHUB_REPO_URL,
            gate=None,
            runner=_fail_runner,
            in_sandbox=lambda: True,
        )
    with pytest.raises(FlatpakUninstallError, match="unavailable in Flatpak"):
        fr.run_flatpak_install_app(
            "flathub",
            "org.gnome.Calculator",
            gate=None,
            runner=_fail_runner,
            in_sandbox=lambda: True,
        )

    gate = HostOperationGate()
    calls: list[list[str]] = []
    runner = _version_aware_runner(calls)

    res_add = fr.run_flatpak_add_remote(
        "flathub",
        fr.FLATHUB_REPO_URL,
        scope="system",
        gate=gate,
        runner=runner,
        in_sandbox=lambda: False,
        binary_present=lambda: True,
    )
    assert "system" in res_add
    assert [
        FLATPAK_BINARY,
        "--system",
        "remote-add",
        "--if-not-exists",
        "flathub",
        fr.FLATHUB_REPO_URL,
    ] in calls

    calls.clear()
    res_inst = fr.run_flatpak_install_app(
        "flathub",
        "app/org.gnome.Calculator/x86_64/stable",
        app_display_name="Calculator",
        scope="system",
        gate=gate,
        runner=runner,
        in_sandbox=lambda: False,
        binary_present=lambda: True,
    )
    assert "Calculator" in res_inst
    assert gate.active is None
    assert [
        FLATPAK_BINARY,
        "--system",
        "install",
        "-y",
        "flathub",
        "app/org.gnome.Calculator/x86_64/stable",
    ] in calls
    # Never suppress progress/Polkit prompts on install.
    assert all("--noninteractive" not in c for c in calls)


# ---------------------------------------------------------------------------
# UI Dialog & Remotes Widget integration
# ---------------------------------------------------------------------------


def _sample_entry(kind: str = "app", installation: str = "user") -> FlatpakEntry:
    app_id = "org.gnome.Calculator" if kind == "app" else "org.freedesktop.Platform"
    return FlatpakEntry(
        kind=kind,
        name="Calculator" if kind == "app" else "Freedesktop Platform",
        application_id=app_id,
        version="47.0",
        branch="stable" if kind == "app" else "24.08",
        arch="x86_64",
        origin="flathub",
        installation=installation,
        ref=f"{kind}/{app_id}/x86_64/{'stable' if kind == 'app' else '24.08'}",
        installed_size_text="12.0 MB",
        installed_size_bytes=12_000_000,
        runtime="org.freedesktop.Platform/x86_64/24.08" if kind == "app" else "",
    )


def test_flatpak_dialog_tabs_avoid_mnemonics_and_wire_maintenance_buttons(
    qtbot,
) -> None:
    dialog = FlatpakInventoryDialog()
    qtbot.addWidget(dialog)

    titles = [dialog.tab_widget.tabText(i) for i in range(dialog.tab_widget.count())]
    assert titles == ["Installed", "Remotes and Apps", "Permissions"]
    assert all("&" not in title for title in titles)

    # Empty inventory disables bulk buttons
    assert not dialog.update_all_btn.isEnabled()
    assert not dialog.clean_unused_btn.isEnabled()

    serial = dialog.begin_loading()
    dialog.show_inventory_if_current(
        serial, FlatpakInventory(entries=(_sample_entry(),))
    )

    assert dialog.update_all_btn.isEnabled()
    assert dialog.clean_unused_btn.isEnabled()

    dialog.table.selectRow(0)
    assert dialog.permissions_btn.isEnabled()
    dialog._on_open_permissions_clicked()
    assert dialog.tab_widget.currentIndex() == 2
    assert dialog.permissions_widget.selected_app_id() == "org.gnome.Calculator"


def test_unused_preview_empty_updates_status_without_modal(qtbot) -> None:
    dialog = FlatpakInventoryDialog()
    qtbot.addWidget(dialog)
    serial = dialog.begin_external_action(
        "cleanup_preview", "Checking…", show_progress=False
    )
    accepted = dialog.show_unused_preview_if_current(
        serial, fm.UnusedRuntimesPreview(entries=())
    )
    assert accepted is True
    assert dialog.status_label.text() == "No unused Flatpak runtimes were found."


def test_remotes_widget_filters_apps_and_flathub_preset(qtbot) -> None:
    dialog = FlatpakInventoryDialog()
    qtbot.addWidget(dialog)
    rw = dialog.remotes_widget

    remotes = fr.parse_flatpak_remotes_output(REMOTES_SYS, "system")
    rw._remotes_serial = 5
    rw._on_remotes_loaded(5, remotes)
    assert rw.remotes_table.rowCount() == 2
    assert rw.remote_picker.count() == 1  # only enabled remotes appear in picker

    # Selecting disabled row switches button text to Enable
    rw.remotes_table.selectRow(1)
    assert rw.toggle_remote_btn.text() == "Enable"

    apps = fr.parse_flatpak_remote_ls_output(
        REMOTE_LS_SAMPLE, fallback_origin="flathub"
    )
    rw._apps_serial = 3
    rw._on_remote_apps_loaded(3, apps)
    assert rw.apps_table.rowCount() == 2

    rw.app_search.setText("gimp")
    assert rw.apps_table.rowCount() == 1
    assert rw.apps_table.item(0, 0).text() == "GIMP"

    add_dlg = _AddRemoteDialog(dialog)
    qtbot.addWidget(add_dlg)
    add_dlg._fill_flathub()
    assert add_dlg.values() == ("flathub", fr.FLATHUB_REPO_URL, "user")


def test_remote_ls_cached_option_and_cancellable_progress_paths(
    qtbot, monkeypatch
) -> None:
    from dendro.core.flatpak_cancel import CancellableRunner
    from dendro.core.flatpak_progress import FlatpakProgress

    assert "--cached" not in fr.build_remote_ls_command("flathub", scope="user")
    assert "--cached" in fr.build_remote_ls_command(
        "flathub", scope="user", cached=True
    )

    # Verify UI Cached-only checkbox forwards cached=True to FlatpakRemoteAppsWorker
    captured_workers: list[object] = []

    class _RecordingWorker(fr.FlatpakRemoteAppsWorker):
        def __init__(
            self, request_serial, remote_name, *, scope="system", cached=False
        ):
            super().__init__(
                request_serial,
                remote_name,
                scope=scope,
                cached=cached,
                loader=lambda: (),
            )
            captured_workers.append((request_serial, remote_name, scope, cached))

    dialog = FlatpakInventoryDialog()
    qtbot.addWidget(dialog)
    rw = dialog.remotes_widget
    rw._remotes_serial = 1
    rw._on_remotes_loaded(1, fr.parse_flatpak_remotes_output(REMOTES_USER, "user"))
    rw.cached_checkbox.setChecked(True)
    monkeypatch.setattr(
        "dendro.ui.flatpak_remotes_widget.FlatpakRemoteAppsWorker", _RecordingWorker
    )
    monkeypatch.setattr(
        rw._worker_scope, "start_worker", lambda *_a, **_k: None, raising=False
    )
    monkeypatch.setattr(rw._thread_pool, "start", lambda _w: None)
    rw._on_load_apps_clicked()
    assert captured_workers == [(1, "flathub", "user", True)]

    # Verify real CancellableRunner + on_progress wiring in run_flatpak_update_all,
    # run_flatpak_unused_cleanup, and run_flatpak_install_app (no AttributeError/TypeError).
    class _FakePipe:
        def __init__(self, data: bytes) -> None:
            import os

            r_fd, w_fd = os.pipe()
            os.write(w_fd, data)
            os.close(w_fd)
            self._fd = r_fd

        def fileno(self) -> int:
            return self._fd

    class _FakePopen:
        def __init__(self, cmd, **_kwargs) -> None:
            self.cmd = cmd
            self.returncode = 0
            if "install" in cmd:
                out = b"Looking for matches...\nInstalling... 50% 2.0 MB/s\nInstallation complete.\n"
            elif "update" in cmd:
                out = b"Looking for updates...\nUpdating... 100% 3.0 MB/s\nUpdates complete.\n"
            else:
                out = b""
            self.stdout = _FakePipe(out)
            self.stderr = _FakePipe(b"")

        def poll(self):
            return self.returncode

        def wait(self, timeout=None):
            return self.returncode

        def terminate(self):
            pass

        def kill(self):
            pass

    import os

    real_close = os.close
    opened_fds: list[int] = []

    class _TrackedPopen(_FakePopen):
        def __init__(self, cmd, **kwargs) -> None:
            super().__init__(cmd, **kwargs)
            opened_fds.extend([self.stdout._fd, self.stderr._fd])

    monkeypatch.setattr(subprocess, "Popen", _TrackedPopen)
    try:
        update_snaps: list[FlatpakProgress] = []
        msg_upd = fm.run_flatpak_update_all(
            ("user",),
            gate=None,
            cancellable=CancellableRunner(),
            on_progress=update_snaps.append,
            in_sandbox=lambda: False,
            binary_present=lambda: True,
        )
        assert "user" in msg_upd
        assert update_snaps and update_snaps[-1].finished_ok is True

        msg_clean = fm.run_flatpak_unused_cleanup(
            ("user",),
            gate=None,
            cancellable=CancellableRunner(),
            in_sandbox=lambda: False,
            binary_present=lambda: True,
        )
        assert "user" in msg_clean

        install_snaps: list[FlatpakProgress] = []
        msg_inst = fr.run_flatpak_install_app(
            "flathub",
            "org.gnome.Calculator",
            app_display_name="Calculator",
            scope="user",
            gate=None,
            cancellable=CancellableRunner(),
            on_progress=install_snaps.append,
            in_sandbox=lambda: False,
            binary_present=lambda: True,
        )
        assert "Calculator" in msg_inst
        assert install_snaps and install_snaps[-1].message == "Installation finished."
    finally:
        for fd in opened_fds:
            with contextlib.suppress(OSError):
                real_close(fd)


def test_build_remote_ls_command_supports_cached_and_never_asks_for_bytes() -> None:
    default_cmd = fr.build_remote_ls_command("flathub", scope="user")
    assert "--cached" not in default_cmd
    assert "--bytes" not in default_cmd

    opt_in_cmd = fr.build_remote_ls_command("flathub", scope="system", cached=True)
    assert "--cached" in opt_in_cmd
    assert opt_in_cmd[-1] == "flathub"

    # No upstream release (1.16.4 through 1.19.4) gives ``remote-ls`` a
    # ``--bytes`` option, so the builder must not accept the idea of one.
    assert "exact_bytes" not in inspect.signature(fr.build_remote_ls_command).parameters
    assert "--bytes" not in fr.build_remote_ls_command("flathub", scope="system")


def test_run_flatpak_action_subprocess_formats_failure_verbs() -> None:
    from dendro.core.flatpak_common import run_flatpak_action_subprocess

    def _runner(cmd, **_kwargs):
        return _proc(1, stderr=b"nope")

    cases = [
        ("the update of", "Firefox", "could not update Firefox"),
        ("the uninstall of", "Firefox", "could not uninstall Firefox"),
        ("removing", "org.gnome.Platform 47", "could not remove org.gnome.Platform 47"),
        ("adding Flatpak remote", "flathub", "could not add Flatpak remote flathub"),
        (
            "enabling Flatpak remote",
            "flathub",
            "could not enable Flatpak remote flathub",
        ),
        (
            "disabling Flatpak remote",
            "flathub",
            "could not disable Flatpak remote flathub",
        ),
        (
            "removing Flatpak remote",
            "flathub",
            "could not remove Flatpak remote flathub",
        ),
        (
            "cleaning unused runtimes in",
            "user installation",
            "could not clean unused runtimes in user installation",
        ),
        (
            "updating all Flatpaks in",
            "system installation",
            "could not update all Flatpaks in system installation",
        ),
        ("installing", "GIMP", "could not install GIMP"),
        ("masking", "org.example.App", "could not mask org.example.App"),
        (
            "updating Flatpak permissions for",
            "org.example.App",
            "could not update Flatpak permissions for org.example.App",
        ),
        (
            "resetting overrides for",
            "org.example.App",
            "could not reset overrides for org.example.App",
        ),
    ]
    for action_noun, target, expected in cases:
        with pytest.raises(FlatpakUninstallError) as caught:
            run_flatpak_action_subprocess(
                [FLATPAK_BINARY, "x"],
                timeout=10,
                env={},
                action_noun=action_noun,
                target_name=target,
                runner=_runner,
            )
        assert expected in caught.value.detail, (action_noun, caught.value.detail)
