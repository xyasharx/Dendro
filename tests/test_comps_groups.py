"""Regression coverage for 2.2 Fedora Comps Groups & Software Collections."""

from __future__ import annotations

import os
from pathlib import Path
from types import SimpleNamespace

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QKeyEvent, QShortcut
from PyQt6.QtWidgets import QApplication, QMessageBox

import dendro.core.backend as backend_module
import dendro.ui.main_window as main_window_module
from dendro.core.backend import (
    COMPS_PACKAGE_TYPE_CONDITIONAL,
    COMPS_PACKAGE_TYPE_DEFAULT,
    COMPS_PACKAGE_TYPE_MANDATORY,
    COMPS_PACKAGE_TYPE_OPTIONAL,
    CompsGroupPackageMetadataWorker,
    CompsGroupsQueryWorker,
    Dnf5DaemonClient,
    Dnf5DaemonUnavailable,
    DnfCompsGroup,
    DnfCompsPackage,
    FedoraCompsCatalog,
    PackageInfo,
    PackageState,
)
from dendro.core.dnf5daemon_parsers import _parse_comps_groups
from dendro.core.dnf5daemon_types import (
    DEFAULT_COMPS_GROUP_ATTRIBUTES,
    LEGACY_COMPS_GROUP_ATTRIBUTES,
    MINIMAL_COMPS_GROUP_ATTRIBUTES,
    Dnf5DaemonCallError,
)
from dendro.core.host_environment import HostEnvironment, HostEnvironmentKind
from dendro.core.i18n import set_active_locale
from dendro.ui.groups_dialog import CompsGroupsDialog
from dendro.ui.header import HeaderBar
from dendro.ui.main_window import MainWindow
from dendro.ui.styles import get_theme_stylesheet


def _sample_groups() -> tuple[DnfCompsGroup, ...]:
    return (
        DnfCompsGroup(
            groupid="c-development",
            name="C Development Tools and Libraries",
            installed=True,
            uservisible=True,
            repos=("fedora", "updates"),
            packages=(
                DnfCompsPackage(name="gcc", package_type=COMPS_PACKAGE_TYPE_MANDATORY),
                DnfCompsPackage(name="gdb", package_type=COMPS_PACKAGE_TYPE_DEFAULT),
                DnfCompsPackage(name="clang", package_type=COMPS_PACKAGE_TYPE_OPTIONAL),
                DnfCompsPackage(
                    name="valgrind-devel",
                    package_type=COMPS_PACKAGE_TYPE_CONDITIONAL,
                    condition="valgrind",
                ),
            ),
            description="Core C compilers and debugging tools.",
            translated_name="C Development Tools and Libraries",
            translated_description="Core C compilers and debugging tools.",
            order_int=10,
            langonly="en",
        ),
        DnfCompsGroup(
            groupid="virtualization",
            name="Virtualization",
            installed=False,
            uservisible=True,
            repos=("fedora",),
            packages=(
                DnfCompsPackage(
                    name="libvirt-daemon-kvm",
                    package_type=COMPS_PACKAGE_TYPE_MANDATORY,
                ),
                DnfCompsPackage(
                    name="virt-manager",
                    package_type=COMPS_PACKAGE_TYPE_DEFAULT,
                ),
            ),
            description="These packages provide a virtualization environment.",
            order_int=20,
        ),
        DnfCompsGroup(
            groupid="core-hidden",
            name="Core Hidden",
            installed=False,
            uservisible=False,
            repos=("fedora",),
            packages=(
                DnfCompsPackage(
                    name="basesystem",
                    package_type=COMPS_PACKAGE_TYPE_MANDATORY,
                ),
            ),
            description="Internal hidden base group.",
        ),
    )


class _DummyCompsTransport:
    """Fake D-Bus transport matching ``DbusTransport.call`` signature."""

    def __init__(self, handler):
        self.handler = handler
        self.calls: list[tuple[str, str, str, tuple[str, ...], tuple[object, ...]]] = []

    def call(
        self,
        object_path: str,
        interface: str,
        method: str,
        signatures=(),
        arguments=(),
        *,
        timeout_ms: int = 30000,
    ):
        del timeout_ms
        self.calls.append(
            (object_path, interface, method, tuple(signatures), tuple(arguments))
        )
        return self.handler(object_path, interface, method, tuple(arguments))


def test_parse_comps_groups_decodes_dnf5_bitflags_and_metadata() -> None:
    payload = [
        [
            {
                "groupid": "gnome-desktop",
                "name": "GNOME",
                "description": "GNOME Desktop Environment",
                "translated_name": "GNOME-Arbeitsumgebung",
                "translated_description": "Desktop-Umgebung GNOME.",
                "order_int": 5,
                "langonly": "de",
                "uservisible": True,
                "default": True,
                "installed": True,
                "reason": "USER",
                "repos": ["fedora", "updates"],
                "packages": [
                    {"name": "gnome-shell", "type": COMPS_PACKAGE_TYPE_MANDATORY},
                    {"name": "nautilus", "type": COMPS_PACKAGE_TYPE_DEFAULT},
                    {"name": "gnome-tweaks", "type": COMPS_PACKAGE_TYPE_OPTIONAL},
                    {
                        "name": "ibus-libpinyin",
                        "type": COMPS_PACKAGE_TYPE_CONDITIONAL,
                        "condition": "ibus",
                    },
                    {
                        "name": "dual-tier",
                        "type": COMPS_PACKAGE_TYPE_MANDATORY
                        | COMPS_PACKAGE_TYPE_DEFAULT,
                    },
                ],
            }
        ]
    ]

    groups = _parse_comps_groups(payload)
    assert len(groups) == 1
    group = groups[0]
    assert group.groupid == "gnome-desktop"
    assert group.display_name == "GNOME-Arbeitsumgebung"
    assert group.display_description == "Desktop-Umgebung GNOME."
    assert group.order_int == 5
    assert group.langonly == "de"
    assert group.uservisible is True
    assert group.is_default is True
    assert group.installed is True
    assert group.reason == "USER"
    assert group.repos == ("fedora", "updates")
    assert [p.type_tier for p in group.packages] == [
        "mandatory",
        "default",
        "optional",
        "conditional",
        "mandatory",
    ]
    assert group.packages[3].condition == "ibus"


def test_list_groups_progressively_falls_back_in_single_session() -> None:
    seen_group_options: list[dict[str, object]] = []
    session_opens = 0
    session_closes = 0

    def handler(_path: str, interface: str, method: str, args: tuple[object, ...]):
        nonlocal session_opens, session_closes
        if interface == "org.rpm.dnf.v0.SessionManager" and method == "open_session":
            session_opens += 1
            return ["/org/rpm/dnf/v0/session/1"]
        if interface == "org.rpm.dnf.v0.SessionManager" and method == "close_session":
            session_closes += 1
            return [True]
        if interface == "org.rpm.dnf.v0.comps.Group" and method == "list":
            opts = dict(args[0]) if args else {}
            seen_group_options.append(opts)
            attrs = tuple(opts.get("attributes") or ())
            if attrs == DEFAULT_COMPS_GROUP_ATTRIBUTES:
                raise Dnf5DaemonCallError(
                    "Invalid attribute", "Unsupported attribute: translated_name"
                )
            if attrs == LEGACY_COMPS_GROUP_ATTRIBUTES:
                raise Dnf5DaemonCallError(
                    "Invalid attribute", "Unsupported attribute: packages"
                )
            assert attrs == MINIMAL_COMPS_GROUP_ATTRIBUTES
            assert "lang" not in opts
            return [
                [
                    {
                        "groupid": "minimal-group",
                        "name": "Minimal",
                        "description": "Minimal fallback group.",
                    }
                ]
            ]
        return []

    transport = _DummyCompsTransport(handler)
    client = Dnf5DaemonClient(
        transport=transport,
        flatpak_detector=lambda: False,
        environment_detector=HostEnvironment.traditional,
    )
    groups = client.list_groups(scope="all", with_hidden=True, lang="de")

    assert session_opens == 1
    assert session_closes == 1
    assert len(seen_group_options) == 3
    assert seen_group_options[0]["attributes"] == DEFAULT_COMPS_GROUP_ATTRIBUTES
    assert seen_group_options[0]["lang"] == "de"
    assert seen_group_options[1]["attributes"] == LEGACY_COMPS_GROUP_ATTRIBUTES
    assert seen_group_options[2]["attributes"] == MINIMAL_COMPS_GROUP_ATTRIBUTES
    assert len(groups) == 1
    assert groups[0].groupid == "minimal-group"
    assert groups[0].description == "Minimal fallback group."


def test_ensure_daemon_groups_does_not_swallow_broken_in_project_import(
    monkeypatch,
) -> None:
    import builtins

    catalog = FedoraCompsCatalog()
    real_import = builtins.__import__

    def fake_import(name, globals=None, locals=None, fromlist=(), level=0):
        if name == "dendro.core.dnf5daemon":
            raise ImportError("simulated broken in-project import")
        return real_import(name, globals, locals, fromlist, level)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    try:
        catalog.ensure_daemon_groups()
    except ImportError as exc:
        assert "simulated broken in-project import" in str(exc)
    else:
        raise AssertionError("broken in-project import was swallowed")


def test_local_comps_xml_fallback_and_xxe_protection(
    monkeypatch, tmp_path: Path
) -> None:
    xml_file = tmp_path / "comps.xml"
    xml_file.write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<comps>
  <group>
    <id>rust-tools</id>
    <name>Rust Tooling</name>
    <name xml:lang="de">Rust-Werkzeuge</name>
    <description>Rust compiler and Cargo.</description>
    <description xml:lang="de">Rust-Compiler und Cargo.</description>
    <uservisible>true</uservisible>
    <default>true</default>
    <display_order>15</display_order>
    <langonly>en</langonly>
    <packagelist>
      <packagereq type="mandatory">rustc</packagereq>
      <packagereq type="default">cargo</packagereq>
      <packagereq type="optional">clippy</packagereq>
      <packagereq type="conditional" requires="vim">rust-analyzer</packagereq>
    </packagelist>
  </group>
</comps>
""",
        encoding="utf-8",
    )

    catalog = FedoraCompsCatalog(load_comps=False)
    monkeypatch.setattr(catalog, "_discover_local_comps_files", lambda: [str(xml_file)])
    groups_de = catalog.load_local_comps_groups(lang="de")
    assert len(groups_de) == 1
    grp = groups_de[0]
    assert grp.groupid == "rust-tools"
    assert grp.name == "Rust Tooling"
    assert grp.translated_name == "Rust-Werkzeuge"
    assert grp.display_name == "Rust-Werkzeuge"
    assert grp.display_description == "Rust-Compiler und Cargo."
    assert grp.uservisible is True
    assert grp.is_default is True
    assert grp.order_int == 15
    assert grp.langonly == "en"
    assert [(p.name, p.type_tier, p.condition) for p in grp.packages] == [
        ("rustc", "mandatory", ""),
        ("cargo", "default", ""),
        ("clippy", "optional", ""),
        ("rust-analyzer", "conditional", "vim"),
    ]

    # Malicious XXE entity payload must never resolve external entities.
    xxe_file = tmp_path / "xxe-comps.xml"
    secret = tmp_path / "secret.txt"
    secret.write_text("TOP_SECRET", encoding="utf-8")
    xxe_file.write_text(
        f"""<?xml version="1.0"?>
<!DOCTYPE comps [ <!ENTITY secret SYSTEM "{secret.as_uri()}"> ]>
<comps><group><id>bad</id><name>&secret;</name></group></comps>""",
        encoding="utf-8",
    )
    xxe_catalog = FedoraCompsCatalog(load_comps=False)
    monkeypatch.setattr(
        xxe_catalog, "_discover_local_comps_files", lambda: [str(xxe_file)]
    )
    assert xxe_catalog.load_local_comps_groups() == ()


def test_comps_workers_daemon_and_local_fallback(monkeypatch, tmp_path: Path) -> None:
    expected = _sample_groups()
    monkeypatch.setattr(backend_module, "is_running_in_flatpak", lambda: False)
    monkeypatch.setattr(
        backend_module, "get_host_environment", HostEnvironment.traditional
    )

    class _DaemonOk:
        def __init__(self, **_kwargs):
            pass

        def list_groups(self, **_kwargs):
            return expected

    monkeypatch.setattr(backend_module, "Dnf5DaemonClient", _DaemonOk)

    loaded: list[tuple[tuple[DnfCompsGroup, ...], str]] = []
    worker = CompsGroupsQueryWorker(scope="all", with_hidden=True, lang="")
    worker.signals.groups_loaded.connect(
        lambda groups, notice: loaded.append((groups, notice))
    )
    worker.run()
    assert len(loaded) == 1
    assert {g.groupid for g in loaded[0][0]} == {g.groupid for g in expected}
    assert loaded[0][1] == ""

    # Daemon failure seamlessly falls back to local XML Comps catalog.
    xml_file = tmp_path / "fallback-comps.xml"
    xml_file.write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<comps>
  <group>
    <id>fallback-stack</id>
    <name>Fallback Stack</name>
    <uservisible>true</uservisible>
    <packagelist>
      <packagereq type="mandatory">bash</packagereq>
    </packagelist>
  </group>
</comps>
""",
        encoding="utf-8",
    )

    class _DaemonDown:
        def __init__(self, **_kwargs):
            pass

        def list_groups(self, **_kwargs):
            raise Dnf5DaemonUnavailable("daemon unavailable", "offline")

    monkeypatch.setattr(backend_module, "Dnf5DaemonClient", _DaemonDown)
    monkeypatch.setattr(
        FedoraCompsCatalog,
        "_discover_local_comps_files",
        staticmethod(lambda: [str(xml_file)]),
    )

    fallback_loaded: list[tuple[tuple[DnfCompsGroup, ...], str]] = []
    fallback_worker = CompsGroupsQueryWorker()
    fallback_worker.signals.groups_loaded.connect(
        lambda groups, notice: fallback_loaded.append((groups, notice))
    )
    fallback_worker.run()
    assert len(fallback_loaded) == 1
    assert [g.groupid for g in fallback_loaded[0][0]] == ["fallback-stack"]
    assert "read-only" in fallback_loaded[0][1].lower()

    # Package enrichment worker parses available package metadata.
    class _DaemonMeta:
        def __init__(self, **_kwargs):
            pass

        def list_packages_fd(self, **_kwargs):
            return (
                {
                    "name": "clang",
                    "epoch": "0",
                    "version": "19.1",
                    "release": "1.fc43",
                    "arch": "x86_64",
                    "repo_id": "fedora",
                    "summary": "LLVM C/C++ compiler",
                    "install_size": 55_000_000,
                },
            )

    monkeypatch.setattr(backend_module, "Dnf5DaemonClient", _DaemonMeta)
    meta_results: list[tuple[str, dict[str, dict[str, object]]]] = []
    meta_worker = CompsGroupPackageMetadataWorker("c-development", ("clang",))
    meta_worker.signals.loaded.connect(
        lambda gid, data: meta_results.append((gid, data))
    )
    meta_worker.run()
    assert len(meta_results) == 1
    assert meta_results[0][0] == "c-development"
    assert meta_results[0][1]["clang"]["version"] == "19.1"
    assert meta_results[0][1]["clang"]["repo_id"] == "fedora"


def test_header_groups_button_and_shortcut(qtbot, monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setattr(MainWindow, "_load_packages", lambda self: None)
    header = HeaderBar()
    qtbot.addWidget(header)
    header.show()
    QApplication.processEvents()

    assert header.packages_btn.text() == "Packages"
    assert header.system_btn.text() == "System"
    assert header.groups_action in header.packages_menu.actions()
    assert header.groups_action.text() == "Groups…"
    assert header.heightForWidth(1280) <= 58
    assert not header.sidebar_toggle_btn.text()
    assert not header.settings_btn.text()
    assert header.sidebar_toggle_btn.accessibleName()
    assert header.settings_btn.accessibleName()

    clicked: list[bool] = []
    header.groups_clicked.connect(lambda: clicked.append(True))
    header.groups_action.trigger()
    assert clicked == [True]

    header.configure_host_environment(
        HostEnvironment(kind=HostEnvironmentKind.UNBOOTED_CONTAINER)
    )
    assert "systemd" in header.groups_action.toolTip().lower()

    opened: list[bool] = []
    monkeypatch.setattr(
        MainWindow, "_open_groups_dialog", lambda _self: opened.append(True)
    )
    window = MainWindow(host_environment=HostEnvironment.traditional())
    qtbot.addWidget(window)
    monkeypatch.setattr(window.thread_pool, "start", lambda *_args, **_kwargs: None)
    ctrl_g_shortcuts = [
        sc for sc in window.findChildren(QShortcut) if sc.key().toString() == "Ctrl+G"
    ]
    assert ctrl_g_shortcuts
    ctrl_g_shortcuts[0].activated.emit()
    assert opened == [True]
    window.close()


def test_comps_groups_dialog_filtering_presets_retranslate_and_themes(qtbot) -> None:
    app = QApplication.instance()
    orig_sheet = app.styleSheet()
    groups = _sample_groups()
    pkg_index = {
        "gcc": PackageInfo(
            name="gcc",
            version="14.2",
            release="1.fc43",
            arch="x86_64",
            repository="@fedora",
            state=PackageState.INSTALLED,
            summary="GNU C Compiler",
        ),
        "gdb": PackageInfo(
            name="gdb",
            version="15.1",
            release="1.fc43",
            arch="x86_64",
            repository="@updates",
            state=PackageState.INSTALLED,
            summary="GNU Debugger",
        ),
    }

    try:
        for theme in ("dark", "light", "dark_hc", "light_hc"):
            app.setStyleSheet(get_theme_stylesheet(theme))
            dlg = CompsGroupsDialog(package_index=pkg_index)
            qtbot.addWidget(dlg)
            dlg.set_groups(groups)
            dlg.show()
            QApplication.processEvents()

            # Hidden groups filtered out unless toggled on.
            assert dlg.group_list.count() == 2
            dlg.show_hidden_checkbox.setChecked(True)
            assert dlg.group_list.count() == 3

            # Scope filtering
            dlg.scope_combo.setCurrentIndex(dlg.scope_combo.findData("installed"))
            assert dlg.group_list.count() == 1
            assert (
                dlg.group_list.item(0).data(Qt.ItemDataRole.UserRole).groupid
                == "c-development"
            )

            dlg.scope_combo.setCurrentIndex(dlg.scope_combo.findData("available"))
            assert dlg.group_list.count() == 2

            # Search matches package names too
            dlg.scope_combo.setCurrentIndex(dlg.scope_combo.findData("all"))
            dlg.search_input.setText("virt-manager")
            assert dlg.group_list.count() == 1
            assert (
                dlg.group_list.item(0).data(Qt.ItemDataRole.UserRole).groupid
                == "virtualization"
            )

            # Check preset + per-group check preservation + Space toggle
            dlg.search_input.clear()
            dlg.show_hidden_checkbox.setChecked(False)
            assert dlg.group_list.count() == 2
            dlg.group_list.setCurrentRow(1)  # virtualization (uninstalled)
            QApplication.processEvents()
            dlg.btn_select_recommended.click()
            install_payload: list[tuple[str, tuple[str, ...]]] = []
            dlg.stage_install_requested.connect(
                lambda g, pkgs, out=install_payload: out.append((g.groupid, pkgs))
            )
            assert dlg.stage_install_btn.isEnabled()
            dlg.stage_install_btn.click()
            assert install_payload == [
                ("virtualization", ("libvirt-daemon-kvm", "virt-manager"))
            ]

            # Switch to c-development, select installed packages for removal, test Space key
            dlg.group_list.setCurrentRow(0)
            QApplication.processEvents()
            dlg.btn_select_installed.click()
            remove_payload: list[tuple[str, tuple[str, ...]]] = []
            dlg.stage_remove_requested.connect(
                lambda g, pkgs, out=remove_payload: out.append((g.groupid, pkgs))
            )
            assert dlg.stage_remove_btn.isEnabled()

            # Toggle row 2 (clang, optional uninstalled) via Space key
            dlg.packages_table.setCurrentCell(2, 0)
            space_ev = QKeyEvent(
                QKeyEvent.Type.KeyPress,
                Qt.Key.Key_Space,
                Qt.KeyboardModifier.NoModifier,
            )
            dlg.eventFilter(dlg.packages_table, space_ev)
            assert dlg.stage_install_btn.isEnabled()

            # Enriched package metadata updates summary cell
            dlg.set_enriched_package_metadata(
                "c-development",
                {"clang": {"summary": "C language family frontend for LLVM"}},
            )
            assert (
                dlg.packages_table.item(2, 3).text()
                == "C language family frontend for LLVM"
            )

            # Description never clips
            assert (
                dlg.group_description_label.height()
                >= dlg.group_description_label.heightForWidth(
                    dlg.group_description_label.width()
                )
            )
            dlg.close()

        # Retranslation into German updates UI text cleanly
        dlg = CompsGroupsDialog(package_index=pkg_index)
        qtbot.addWidget(dlg)
        dlg.set_groups(groups)
        set_active_locale("de")
        dlg.retranslate()
        assert dlg.title_label.text() != "Fedora Comps Groups & Collections"
        assert dlg.packages_table.horizontalHeaderItem(1).text() != "Tier"
        dlg.set_mutations_supported(False, "Immutable host")
        assert not dlg.stage_install_btn.isEnabled()
        assert not dlg.stage_remove_btn.isEnabled()
        assert not dlg.notice_card.isHidden()
        dlg.close()
    finally:
        set_active_locale("en")
        app.setStyleSheet(orig_sheet)


def test_mainwindow_stages_comps_installs_and_removals(
    qtbot, monkeypatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setattr(MainWindow, "_load_packages", lambda self: None)
    window = MainWindow(host_environment=HostEnvironment.traditional())
    qtbot.addWidget(window)
    monkeypatch.setattr(window.thread_pool, "start", lambda *_args, **_kwargs: None)

    installed_pkg = PackageInfo(
        name="gcc",
        version="14.2",
        release="1.fc43",
        arch="x86_64",
        repository="@fedora",
        state=PackageState.INSTALLED,
        summary="GNU C Compiler",
    )
    available_pkg = PackageInfo(
        name="clang",
        version="19.1",
        release="1.fc43",
        arch="x86_64",
        repository="fedora",
        state=PackageState.AVAILABLE,
        summary="LLVM frontend",
    )
    window.tree_model.set_packages([installed_pkg, available_pkg])

    groups = _sample_groups()
    c_group = groups[0]
    dlg = CompsGroupsDialog(package_index=window._comps_package_index(), parent=window)
    qtbot.addWidget(dlg)
    dlg.set_groups(groups)
    dlg.set_enriched_package_metadata(
        "c-development",
        {
            "gdb": {
                "version": "15.1",
                "release": "1.fc43",
                "arch": "x86_64",
                "repo_id": "updates",
                "install_size": 12_000_000,
                "summary": "GNU source-level debugger",
            }
        },
    )

    # Stage installs: gcc already installed (skipped), clang flips AVAILABLE->QUEUED_INSTALL,
    # gdb synthesized via merge_remote_packages with enriched metadata.
    window._stage_comps_group_install(c_group, ("gcc", "clang", "gdb"), dlg)
    specs = window.tree_model.get_queued_transaction_specs()
    assert set(specs.installs) == {"clang.x86_64", "gdb.x86_64"}
    assert dlg._package_index["clang"].state == PackageState.QUEUED_INSTALL
    assert dlg._package_index["gdb"].summary == "GNU source-level debugger"

    # Stage removal: gcc transitions INSTALLED->QUEUED_REMOVE with full NEVRA spec.
    window._stage_comps_group_remove(c_group, ("gcc", "clang"), dlg)
    specs = window.tree_model.get_queued_transaction_specs()
    assert specs.removals == (installed_pkg.full_nevra,)
    assert dlg._package_index["gcc"].state == PackageState.QUEUED_REMOVE

    # Re-staging gcc for install cancels its pending removal back to INSTALLED.
    window._stage_comps_group_install(c_group, ("gcc",), dlg)
    specs = window.tree_model.get_queued_transaction_specs()
    assert specs.removals == ()
    assert dlg._package_index["gcc"].state == PackageState.INSTALLED

    # Mutation guardrail on immutable hosts
    info_calls: list[tuple[str, str]] = []
    monkeypatch.setattr(
        main_window_module,
        "_window_host_environment",
        lambda _w: HostEnvironment(
            kind=HostEnvironmentKind.ATOMIC_OSTREE,
            ostree_booted=True,
            usr_read_only=True,
        ),
        raising=False,
    )
    monkeypatch.setattr(
        QMessageBox,
        "information",
        lambda _parent, title, detail: info_calls.append((title, detail)),
    )
    window._stage_comps_group_install(c_group, ("valgrind-devel",), dlg)
    assert len(info_calls) == 1

    # closeEvent cancels any in-flight comps workers
    cancelled: list[str] = []
    window.current_groups_worker = SimpleNamespace(
        cancel=lambda: cancelled.append("groups")
    )
    window.current_group_metadata_worker = SimpleNamespace(
        cancel=lambda: cancelled.append("meta")
    )
    dlg.close()
    window.close()
    assert cancelled == ["groups", "meta"]


def test_mainwindow_open_groups_dialog_lifecycle(
    qtbot, monkeypatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setattr(MainWindow, "_load_packages", lambda self: None)
    monkeypatch.setattr(
        main_window_module,
        "_window_host_environment",
        lambda _w: HostEnvironment.traditional(),
        raising=False,
    )
    window = MainWindow(host_environment=HostEnvironment.traditional())
    qtbot.addWidget(window)

    started_workers: list[object] = []
    monkeypatch.setattr(
        window.thread_pool,
        "start",
        lambda worker: started_workers.append(worker),
    )

    installed_pkg = PackageInfo(
        name="gcc",
        version="14.2",
        release="1.fc43",
        arch="x86_64",
        repository="@fedora",
        state=PackageState.INSTALLED,
        summary="GNU C Compiler",
    )
    window.tree_model.set_packages([installed_pkg])

    groups = _sample_groups()
    created_dialogs: list[CompsGroupsDialog] = []

    class _FakeGroupsDialog(CompsGroupsDialog):
        def exec(self) -> int:
            created_dialogs.append(self)
            # Trigger loaded callback while dialog is active
            groups_worker = started_workers[0]
            groups_worker.signals.groups_loaded.emit(groups, "")
            QApplication.processEvents()
            # Selecting a group skips already-installed 'gcc' when enriching
            meta_worker = started_workers[-1]
            assert isinstance(meta_worker, CompsGroupPackageMetadataWorker)
            assert "gcc" not in meta_worker.package_names
            assert "gdb" in meta_worker.package_names
            meta_worker.signals.loaded.emit(
                "c-development",
                {"gdb": {"summary": "GNU Debugger", "repo_id": "fedora"}},
            )
            QApplication.processEvents()
            assert self.packages_table.item(1, 3).text() == "GNU Debugger"
            return 0

    monkeypatch.setattr(main_window_module, "CompsGroupsDialog", _FakeGroupsDialog)
    window._open_groups_dialog()

    assert len(created_dialogs) == 1
    assert window.current_groups_worker is None
    assert window.current_group_metadata_worker is None
    window.close()
