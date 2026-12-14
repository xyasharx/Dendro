"""Tests for 2.3: Inspector Capabilities tab, multi-hop dependency tree, and whatprovides."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock

from PyQt6.QtCore import QPersistentModelIndex, QPoint, Qt
from PyQt6.QtGui import QGuiApplication
from PyQt6.QtWidgets import QMenu

from dendro.core.backend import (
    DependencyNode,
    PackageCapabilities,
    PackageCapabilitiesWorker,
    PackageInfo,
    PackageState,
    RemotePackageSearchWorker,
    parse_remote_search_query,
)
from dendro.core.dnf5daemon import Dnf5DaemonClient
from dendro.core.host_environment import HostEnvironment
from dendro.core.models import (
    MAX_DEPENDENCY_TREE_DEPTH,
    DependencyTreeModel,
    PackageFilterProxyModel,
)
from dendro.core.rpm_inspection import extract_header_capabilities
from dendro.ui.header import HeaderBar, should_trigger_remote_search_on_enter
from dendro.ui.inspector_panel import PackageInspectorPanel


def _make_package(
    name: str,
    *,
    state: PackageState = PackageState.INSTALLED,
    provides: list[str] | None = None,
    requires: list[str] | None = None,
    recommends: tuple[str, ...] = (),
    suggests: tuple[str, ...] = (),
) -> PackageInfo:
    return PackageInfo(
        name=name,
        version="1.0.0",
        release="1.fc45",
        arch="x86_64",
        summary=f"{name} summary",
        state=state,
        provides=provides or [],
        requires=requires or [],
        recommends=recommends,
        suggests=suggests,
    )


def test_extract_header_capabilities_reads_all_nine_relation_sections() -> None:
    fake_rpm = SimpleNamespace(
        RPMSENSE_LESS=2,
        RPMSENSE_GREATER=4,
        RPMSENSE_EQUAL=8,
        RPMSENSE_PREREQ=64,
        RPMSENSE_SCRIPT_PRE=512,
        RPMTAG_PROVIDENAME=1,
        RPMTAG_PROVIDEFLAGS=2,
        RPMTAG_PROVIDEVERSION=3,
        RPMTAG_REQUIRENAME=4,
        RPMTAG_REQUIREFLAGS=5,
        RPMTAG_REQUIREVERSION=6,
        RPMTAG_RECOMMENDNAME=7,
        RPMTAG_RECOMMENDFLAGS=8,
        RPMTAG_RECOMMENDVERSION=9,
        RPMTAG_SUGGESTNAME=10,
        RPMTAG_SUGGESTFLAGS=11,
        RPMTAG_SUGGESTVERSION=12,
        RPMTAG_ENHANCENAME=13,
        RPMTAG_ENHANCEFLAGS=14,
        RPMTAG_ENHANCEVERSION=15,
        RPMTAG_SUPPLEMENTNAME=16,
        RPMTAG_SUPPLEMENTFLAGS=17,
        RPMTAG_SUPPLEMENTVERSION=18,
        RPMTAG_CONFLICTNAME=19,
        RPMTAG_CONFLICTFLAGS=20,
        RPMTAG_CONFLICTVERSION=21,
        RPMTAG_OBSOLETENAME=22,
        RPMTAG_OBSOLETEFLAGS=23,
        RPMTAG_OBSOLETEVERSION=24,
    )
    fake_hdr = {
        1: [b"foo", b"libfoo.so.1()(64bit)"],
        2: [8, 0],
        3: [b"1.0-1.fc45", b""],
        4: [b"systemd", b"openssl-libs", b"libc.so.6()(64bit)"],
        5: [64, 12, 0],
        6: [b"", b"3.0", b""],
        7: [b"foo-extra"],
        8: [0],
        9: [b""],
        10: [b"foo-doc"],
        11: [0],
        12: [b""],
        13: [b"wayland"],
        14: [0],
        15: [b""],
        16: [b"desktop-session"],
        17: [0],
        18: [b""],
        19: [b"old-foo"],
        20: [2],
        21: [b"1.0"],
        22: [b"legacy-foo"],
        23: [10],
        24: [b"0.9"],
    }
    caps = extract_header_capabilities(fake_hdr, fake_rpm)
    assert caps.provides == ("foo = 1.0-1.fc45", "libfoo.so.1()(64bit)")
    assert caps.requires == ("openssl-libs >= 3.0", "libc.so.6()(64bit)")
    assert caps.requires_pre == ("systemd",)
    assert caps.recommends == ("foo-extra",)
    assert caps.suggests == ("foo-doc",)
    assert caps.enhances == ("wayland",)
    assert caps.supplements == ("desktop-session",)
    assert caps.conflicts == ("old-foo < 1.0",)
    assert caps.obsoletes == ("legacy-foo <= 0.9",)


def test_parse_remote_search_query_modes() -> None:
    assert parse_remote_search_query("whatprovides:/usr/bin/rg") == (
        "whatprovides",
        "/usr/bin/rg",
    )
    assert parse_remote_search_query("provides:libssl.so.3") == (
        "whatprovides",
        "libssl.so.3",
    )
    assert parse_remote_search_query("whatrequires:qt6-qtbase") == (
        "whatrequires",
        "qt6-qtbase",
    )
    assert parse_remote_search_query("neovim") == ("patterns", "*neovim*")


def test_dnf5_client_query_package_capabilities_and_list_fd_capability_filters() -> (
    None
):
    client = Dnf5DaemonClient.__new__(Dnf5DaemonClient)
    client.list_packages_fd = MagicMock(
        return_value=[
            {
                "name": "openssl-libs",
                "epoch": "1",
                "version": "3.2.2",
                "release": "1.fc45",
                "arch": "x86_64",
                "repo_id": "fedora",
                "provides": ["libssl.so.3()(64bit)", "openssl-libs = 1:3.2.2-1.fc45"],
                "requires": ["ca-certificates", "glibc >= 2.34"],
                "requires_pre": ["filesystem"],
                "recommends": ["openssl-pkcs11"],
                "suggests": ["pkcs11-provider"],
                "enhances": [],
                "supplements": [],
                "conflicts": ["openssl < 1:3.0"],
                "obsoletes": [],
            }
        ]
    )

    caps = client.query_package_capabilities(
        "openssl-libs", arch="x86_64", version="3.2.2", release="1.fc45"
    )
    assert "libssl.so.3()(64bit)" in caps.provides
    assert caps.requires_pre == ("filesystem",)
    assert caps.recommends == ("openssl-pkcs11",)
    assert caps.suggests == ("pkcs11-provider",)
    assert caps.conflicts == ("openssl < 1:3.0",)


def test_remote_search_worker_dispatches_whatprovides_and_whatrequires() -> None:
    mock_client = MagicMock()
    mock_client.list_packages_fd.return_value = [
        {
            "name": "ripgrep",
            "epoch": "0",
            "version": "14.1.1",
            "release": "1.fc45",
            "arch": "x86_64",
            "repo_id": "fedora",
            "install_size": 4096,
            "summary": "Fast recursive grep",
            "description": "Search tool",
            "group": "",
            "sourcerpm": "",
            "vendor": "Fedora Project",
            "license": "MIT",
            "url": "https://example.org",
            "provides": ["ripgrep = 14.1.1-1.fc45", "/usr/bin/rg"],
            "requires": ["glibc"],
            "files": ["/usr/bin/rg"],
        }
    ]

    loaded: list[tuple[str, list[PackageInfo]]] = []
    worker = RemotePackageSearchWorker(
        query="whatprovides:/usr/bin/rg",
        client_factory=lambda: mock_client,
    )
    worker.signals.remote_search_finished.connect(
        lambda q, pkgs: loaded.append((q, pkgs))
    )
    worker.run()

    assert mock_client.list_packages_fd.call_count == 1
    assert mock_client.list_packages_fd.call_args.kwargs["whatprovides"] == (
        "/usr/bin/rg",
    )
    assert len(loaded) == 1
    assert loaded[0][1][0].name == "ripgrep"

    mock_client.reset_mock()
    worker_req = RemotePackageSearchWorker(
        query="whatrequires:libssl.so.3",
        client_factory=lambda: mock_client,
    )
    worker_req.run()
    assert mock_client.list_packages_fd.call_args.kwargs["whatrequires"] == (
        "libssl.so.3",
    )


def test_remote_search_worker_keeps_distinct_repo_candidates() -> None:
    mock_client = MagicMock()
    mock_client.list_packages_fd.return_value = [
        {
            "name": "ripgrep",
            "epoch": "0",
            "version": "14.1.1",
            "release": "1.fc45",
            "arch": "x86_64",
            "repo_id": "updates",
            "install_size": 4096,
            "summary": "Fast grep",
            "description": "",
            "group": "",
            "sourcerpm": "",
            "vendor": "Fedora Project",
            "license": "MIT",
            "url": "",
            "provides": [],
            "requires": [],
            "files": [],
        },
        {
            "name": "ripgrep",
            "epoch": "0",
            "version": "14.0.0",
            "release": "1.fc45",
            "arch": "x86_64",
            "repo_id": "fedora",
            "install_size": 4000,
            "summary": "Fast grep",
            "description": "",
            "group": "",
            "sourcerpm": "",
            "vendor": "Fedora Project",
            "license": "MIT",
            "url": "",
            "provides": [],
            "requires": [],
            "files": [],
        },
        {
            "name": "ripgrep",
            "epoch": "0",
            "version": "13.0.0",
            "release": "1.fc45",
            "arch": "x86_64",
            "repo_id": "updates",
            "install_size": 3900,
            "summary": "Fast grep old",
            "description": "",
            "group": "",
            "sourcerpm": "",
            "vendor": "Fedora Project",
            "license": "MIT",
            "url": "",
            "provides": [],
            "requires": [],
            "files": [],
        },
    ]

    loaded: list[tuple[str, list[PackageInfo]]] = []
    worker = RemotePackageSearchWorker(
        query="ripgrep",
        client_factory=lambda: mock_client,
    )
    worker.signals.remote_search_finished.connect(
        lambda q, pkgs: loaded.append((q, pkgs))
    )
    worker.run()

    kwargs = mock_client.list_packages_fd.call_args.kwargs
    assert kwargs["latest_limit"] == 10

    assert len(loaded) == 1
    results = loaded[0][1]
    # One row per (name, arch, repository), keeping the newest EVR in that repo.
    assert [(p.repository, p.version, p.release) for p in results] == [
        ("updates", "14.1.1", "1.fc45"),
        ("fedora", "14.0.0", "1.fc45"),
    ]


def test_package_capabilities_worker_fetches_remote_via_daemon_client() -> None:
    mock_client = MagicMock()
    mock_client.query_package_capabilities.return_value = PackageCapabilities(
        provides=("remote-cap = 1.0",),
        requires=("glibc",),
        recommends=("ca-certificates",),
    )
    pkg_empty_remote = _make_package("jq", state=PackageState.AVAILABLE)
    results: list[tuple[str, PackageCapabilities]] = []
    worker_remote = PackageCapabilitiesWorker(
        "jq",
        package_info=pkg_empty_remote,
        client_factory=lambda: mock_client,
    )
    worker_remote.signals.package_capabilities_loaded.connect(
        lambda name, caps: results.append((name, caps))
    )
    worker_remote.run()
    mock_client.query_package_capabilities.assert_called_once()
    assert len(results) == 1
    assert results[0][0] == "jq"
    assert results[0][1].provides == ("remote-cap = 1.0",)
    assert results[0][1].recommends == ("ca-certificates",)


def test_multi_hop_dependency_tree_expansion_depth_and_cycles() -> None:
    model = DependencyTreeModel()
    pkg_a = _make_package("pkg-a")
    pkg_b = _make_package("pkg-b")
    pkg_c = _make_package("pkg-c")
    model.set_packages([pkg_a, pkg_b, pkg_c])

    item_a = model.item_for_package(pkg_a)
    assert item_a is not None
    assert item_a.depth() == 0

    idx_a = model.createIndex(item_a.row(), 0, item_a)
    hop1_node = DependencyNode(
        raw_requirement="libb.so.1",
        resolved_package_name="pkg-b",
        is_satisfied=True,
        depth=1,
    )
    model.attach_dependencies("pkg-a", [hop1_node], QPersistentModelIndex(idx_a))
    assert item_a.child_count() == 1
    child_b = item_a.child(0)
    assert child_b is not None
    assert child_b.depth() == 1
    assert set(child_b.ancestor_names()) == {"pkg-a", "pkg-b"}

    idx_b = model.createIndex(child_b.row(), 0, child_b)
    assert model.hasChildren(idx_b) is True

    hop2_cycle = DependencyNode(
        raw_requirement="liba.so.1",
        resolved_package_name="pkg-a",
        is_satisfied=True,
        is_cycle=True,
        depth=2,
    )
    hop2_leaf = DependencyNode(
        raw_requirement="libc.so.1",
        resolved_package_name="pkg-c",
        is_satisfied=True,
        depth=2,
    )
    model.attach_dependencies(
        "pkg-b", [hop2_cycle, hop2_leaf], QPersistentModelIndex(idx_b)
    )
    assert child_b.child_count() == 2
    cycle_item = child_b.child(0)
    leaf_item = child_b.child(1)
    assert cycle_item is not None and leaf_item is not None
    assert (
        model.hasChildren(model.createIndex(cycle_item.row(), 0, cycle_item)) is False
    )
    assert model.hasChildren(model.createIndex(leaf_item.row(), 0, leaf_item)) is True

    # Walk down to MAX_DEPENDENCY_TREE_DEPTH and verify further expansion stops
    cursor = leaf_item
    while cursor.depth() < MAX_DEPENDENCY_TREE_DEPTH:
        next_node = DependencyNode(
            raw_requirement=f"dep-{cursor.depth() + 1}",
            resolved_package_name=f"dep-{cursor.depth() + 1}",
            is_satisfied=True,
            depth=cursor.depth() + 1,
        )
        c_idx = model.createIndex(cursor.row(), 0, cursor)
        model.attach_dependencies(
            cursor.name, [next_node], QPersistentModelIndex(c_idx)
        )
        cursor = cursor.child(0)
        assert cursor is not None
    assert cursor.depth() == MAX_DEPENDENCY_TREE_DEPTH
    assert model.hasChildren(model.createIndex(cursor.row(), 0, cursor)) is False


def test_filter_proxy_matches_provides_whatprovides_and_whatrequires() -> None:
    model = DependencyTreeModel()
    ssl_pkg = _make_package(
        "openssl-libs",
        provides=["libssl.so.3()(64bit)", "openssl-libs = 3.2"],
        requires=["ca-certificates", "glibc"],
    )
    curl_pkg = _make_package(
        "curl",
        provides=["/usr/bin/curl", "curl = 8.9"],
        requires=["libssl.so.3()(64bit)", "libcurl"],
        recommends=("ca-certificates",),
    )
    extra_pkg = _make_package(
        "ripgrep",
        state=PackageState.AVAILABLE,
        provides=["ripgrep = 14.1"],
    )
    model.set_packages([ssl_pkg, curl_pkg, extra_pkg])

    proxy = PackageFilterProxyModel()
    proxy.setSourceModel(model)

    proxy.set_search_query("provides:libssl.so.3")
    visible = [proxy.index(r, 0).data() for r in range(proxy.rowCount())]
    assert visible == ["openssl-libs"]

    proxy.set_search_query("whatrequires:libssl.so.3")
    visible = [proxy.index(r, 0).data() for r in range(proxy.rowCount())]
    assert visible == ["curl"]

    proxy.record_remote_query_matches("whatprovides:/usr/bin/rg", [extra_pkg])
    proxy.set_search_query("whatprovides:/usr/bin/rg")
    visible = [proxy.index(r, 0).data() for r in range(proxy.rowCount())]
    assert visible == ["ripgrep"]


def test_header_enter_triggers_remote_lookup_for_capability_prefixes(qtbot) -> None:
    assert should_trigger_remote_search_on_enter("whatprovides:libssl.so.3") is True
    assert should_trigger_remote_search_on_enter("provides:/usr/bin/rg") is True
    assert should_trigger_remote_search_on_enter("whatrequires:qt6-qtbase") is True
    assert should_trigger_remote_search_on_enter("whatprovides:") is False

    header = HeaderBar()
    qtbot.addWidget(header)
    emitted: list[str] = []
    header.remote_search_requested.connect(emitted.append)
    header.search_input.setText("whatprovides:libssl.so.3")
    header.search_input.returnPressed.emit()
    assert emitted == ["whatprovides:libssl.so.3"]


def test_inspector_capabilities_tab_filters_emits_queries_and_retranslates(
    qtbot,
) -> None:
    panel = PackageInspectorPanel()
    qtbot.addWidget(panel)
    panel.set_host_environment(HostEnvironment.traditional())

    pkg = _make_package(
        "curl",
        state=PackageState.AVAILABLE,
        provides=["curl = 8.9", "webclient"],
        requires=["libssl.so.3()(64bit) >= 3.0", "glibc"],
        recommends=("ca-certificates",),
    )
    panel.set_package_info(pkg)
    panel.tabs.setCurrentWidget(panel.tab_capabilities)
    assert panel.capabilities_tree.topLevelItemCount() >= 3

    # Verify ChevronTreeWidget actually paints vector disclosure pixels into the branch gutter
    from PyQt6.QtCore import QRect
    from PyQt6.QtGui import QImage, QPainter

    first_group = panel.capabilities_tree.topLevelItem(0)
    assert first_group is not None
    first_idx = panel.capabilities_tree.indexFromItem(first_group)
    branch_img = QImage(20, 24, QImage.Format.Format_ARGB32)
    branch_img.fill(0)
    painter = QPainter(branch_img)
    try:
        panel.capabilities_tree.drawBranches(painter, QRect(0, 0, 20, 24), first_idx)
    finally:
        painter.end()
    assert any(
        branch_img.pixelColor(x, y).alpha() > 0 for x in range(20) for y in range(24)
    )

    emitted: list[str] = []
    panel.filter_query_requested.connect(emitted.append)

    panel.capabilities_search_input.setText("libssl")
    visible_sections = [
        panel.capabilities_tree.topLevelItem(i)
        for i in range(panel.capabilities_tree.topLevelItemCount())
        if not panel.capabilities_tree.topLevelItem(i).isHidden()
    ]
    assert len(visible_sections) == 1
    req_child = visible_sections[0].child(0)
    assert req_child is not None
    assert not req_child.isHidden()

    panel._on_capability_item_activated(req_child, 0)
    assert emitted == ["provides:libssl.so.3()(64bit)"]

    # Context menu offers Find Providing, Find Requiring, and Copy
    captured_actions: list[str] = []
    orig_exec = QMenu.exec
    try:

        def _fake_exec(self_menu, _pos=None):
            captured_actions.extend(a.text() for a in self_menu.actions())

        QMenu.exec = _fake_exec
        rect = panel.capabilities_tree.visualItemRect(req_child)
        panel._on_capabilities_context_menu(
            rect.center() if rect.isValid() else QPoint(10, 10)
        )
    finally:
        QMenu.exec = orig_exec

    assert any("Providing" in text or "Provides" in text for text in captured_actions)
    assert any("Requiring" in text for text in captured_actions)
    assert any("Copy" in text for text in captured_actions)

    # Clear & retranslate do not crash
    panel.retranslate()
    assert panel.tabs.tabText(1) == "Capabilities"
    panel.clear()
    assert panel.capabilities_tree.topLevelItemCount() == 0


def test_main_window_multihop_expand_copy_chain_and_inspector_filter_routing(
    qtbot, monkeypatch
) -> None:
    from dendro.ui import main_window as mw_mod

    monkeypatch.setattr(mw_mod.PackageQueryWorker, "run", lambda self: None)
    monkeypatch.setattr(
        mw_mod, "_window_host_environment", lambda _w: HostEnvironment.traditional()
    )
    window = mw_mod.MainWindow()
    qtbot.addWidget(window)

    pkg_a = _make_package("pkg-a")
    window.tree_model.set_packages([pkg_a])
    item_a = window.tree_model.item_for_package(pkg_a)
    assert item_a is not None
    idx_a = window.tree_model.createIndex(item_a.row(), 0, item_a)
    hop1 = DependencyNode("libb", "pkg-b", is_satisfied=True, depth=1)
    window.tree_model.attach_dependencies("pkg-a", [hop1], QPersistentModelIndex(idx_a))
    child_b = item_a.child(0)
    assert child_b is not None
    idx_b = window.tree_model.createIndex(child_b.row(), 0, child_b)
    hop2 = DependencyNode("liba", "pkg-a", is_satisfied=True, is_cycle=True, depth=2)
    window.tree_model.attach_dependencies("pkg-b", [hop2], QPersistentModelIndex(idx_b))

    # Recursive chain copy produces multi-hop output
    window._copy_dependency_chain(idx_a)
    copied = QGuiApplication.clipboard().text()
    assert "pkg-a" in copied
    assert "pkg-b" in copied
    assert "[Cycle]" in copied

    # Expanding a satisfied hop-1 dependency node dispatches DependencyTreeWorker with ancestor_names
    child_b.dependencies_loaded = False
    dispatched_deps: list[tuple[str, set[str]]] = []

    class _FakeDepSignals:
        def __init__(self) -> None:
            self.dependencies_resolved = SimpleNamespace(connect=lambda *_a: None)
            self.status_update = SimpleNamespace(connect=lambda *_a: None)
            self.error_occurred = SimpleNamespace(connect=lambda *_a: None)

    class _FakeDepWorker:
        def __init__(
            self,
            package_name: str,
            package_info=None,
            *,
            target_index=None,
            ancestor_names=(),
            base_depth: int = 1,
            **_kwargs,
        ) -> None:
            self.signals = _FakeDepSignals()
            dispatched_deps.append((package_name, set(ancestor_names)))

    monkeypatch.setattr(mw_mod, "DependencyTreeWorker", _FakeDepWorker)
    monkeypatch.setattr(window.thread_pool, "start", lambda _w: None)
    proxy_b = window.proxy_model.mapFromSource(idx_b)
    if proxy_b.isValid():
        window._on_tree_item_expanded(proxy_b)
        assert dispatched_deps == [("pkg-b", {"pkg-a", "pkg-b"})]

    # Inspector capability query routes into HeaderBar + remote search
    dispatched: list[str] = []
    monkeypatch.setattr(window, "_on_remote_search_requested", dispatched.append)
    window._on_inspector_filter_query_requested("whatprovides:libssl.so.3")
    assert window.header.search_input.text() == "whatprovides:libssl.so.3"
    assert dispatched == ["whatprovides:libssl.so.3"]

    # On Flatpak read-only host, inspector filter still applies locally without remote CLI call
    dispatched.clear()
    monkeypatch.setattr(
        mw_mod, "_window_host_environment", lambda _w: HostEnvironment.flatpak()
    )
    window._on_inspector_filter_query_requested("provides:curl")
    assert dispatched == []
    window.close()
    assert Qt.Key.Key_Return is not None


def test_dependency_tree_worker_batches_large_dbmatch_lookups(
    monkeypatch,
) -> None:
    from dendro.core import backend

    reqs = [f"cap-{idx}" for idx in range(10)]
    fake_rpm = SimpleNamespace(
        RPMTAG_NAME="name",
        RPMTAG_VERSION="version",
        RPMTAG_RELEASE="release",
        RPMTAG_REQUIRENAME="requires",
        RPMTAG_REQUIREFLAGS="requireflags",
        RPMTAG_REQUIREVERSION="requireversion",
        RPMTAG_PROVIDENAME="provides",
        RPMSENSE_LESS=2,
        RPMSENSE_GREATER=4,
        RPMSENSE_EQUAL=8,
    )
    headers = [
        {
            "name": "root-pkg",
            "version": "1.0",
            "release": "1.fc44",
            "requires": reqs,
            "requireflags": [0] * len(reqs),
            "requireversion": [""] * len(reqs),
            "provides": ["root-pkg"],
        },
        *[
            {
                "name": f"provider-{idx}",
                "version": f"{idx}.0",
                "release": "1.fc44",
                "requires": [],
                "requireflags": [],
                "requireversion": [],
                "provides": [f"cap-{idx}"],
            }
            for idx in range(10)
        ],
    ]
    db_calls: list[tuple[object, ...]] = []

    class _BatchTs:
        def dbMatch(self, *args: object) -> list[dict[str, object]]:
            db_calls.append(args)
            if not args:
                return list(headers)
            key, val = args
            if key == "name":
                return [h for h in headers if h["name"] == val]
            if key == "providename":
                return [h for h in headers if val in h["provides"]]
            return []

    monkeypatch.setattr(backend, "is_running_in_flatpak", lambda: False)
    monkeypatch.setattr(backend, "rpm", fake_rpm, raising=False)
    monkeypatch.setattr(backend, "create_rpm_transaction_set", _BatchTs)

    worker = backend.DependencyTreeWorker("root-pkg")
    # Use a real in-memory cache dict so _resolve_installed_hop reads resolved providers
    mem_cache: dict[str, tuple[bool, str]] = {}
    worker.cache = SimpleNamespace(
        get=mem_cache.get,
        set_batch=lambda items: mem_cache.update({k: (sat, p) for k, sat, p in items}),
    )
    resolved: list[list[DependencyNode]] = []
    worker.signals.dependencies_resolved.connect(
        lambda _pkg, nodes, _idx: resolved.append(nodes)
    )

    worker.run()

    assert len(resolved) == 1
    assert len(resolved[0]) == 10
    assert resolved[0][0].resolved_package_name == "provider-0"
    assert resolved[0][0].installed_version == "0.0-1.fc44"
    # 1 targeted lookup for root-pkg + 1 single-pass dbMatch() scan (not 20+ queries)
    assert db_calls == [("name", "root-pkg"), ()]

    # 2-arg dbMatch fallback works without calling deprecated .count()
    two_arg_calls: list[tuple[str, str]] = []

    class _TwoArgTs:
        def dbMatch(self, key: str, val: str) -> list[dict[str, object]]:
            two_arg_calls.append((key, val))
            if key == "name":
                return [h for h in headers if h["name"] == val]
            if key == "providename":
                return [h for h in headers if val in h["provides"]]
            return []

    monkeypatch.setattr(backend, "create_rpm_transaction_set", _TwoArgTs)
    mem_cache.clear()
    resolved.clear()
    fallback_worker = backend.DependencyTreeWorker("root-pkg")
    fallback_worker.cache = SimpleNamespace(
        get=mem_cache.get,
        set_batch=lambda items: mem_cache.update({k: (sat, p) for k, sat, p in items}),
    )
    fallback_worker.signals.dependencies_resolved.connect(
        lambda _pkg, nodes, _idx: resolved.append(nodes)
    )
    fallback_worker.run()
    assert len(resolved) == 1
    assert len(resolved[0]) == 10
    assert len(two_arg_calls) > 2


def test_reverse_dependency_worker_batches_large_provide_sets(
    monkeypatch,
) -> None:
    from dendro.core import backend

    fake_rpm = SimpleNamespace(
        RPMTAG_NAME="name",
        RPMTAG_PROVIDENAME="provides",
        RPMTAG_REQUIRENAME="requires",
    )
    provides = [f"sym-{idx}" for idx in range(10)]
    headers = [
        {"name": "libfoo", "provides": provides, "requires": []},
        {"name": "app-one", "provides": [], "requires": ["sym-3"]},
        {"name": "app-two", "provides": [], "requires": ["libfoo"]},
    ]
    db_calls: list[tuple[object, ...]] = []

    class _BatchTs:
        def dbMatch(self, *args: object) -> list[dict[str, object]]:
            db_calls.append(args)
            if not args:
                return list(headers)
            key, val = args
            if key == "name":
                return [h for h in headers if h["name"] == val]
            if key == "requirename":
                return [h for h in headers if val in h["requires"]]
            return []

    monkeypatch.setattr(backend, "is_running_in_flatpak", lambda: False)
    monkeypatch.setattr(backend, "rpm", fake_rpm, raising=False)
    monkeypatch.setattr(backend, "create_rpm_transaction_set", _BatchTs)

    worker = backend.ReverseDependencyWorker("libfoo")
    found: list[list[DependencyNode]] = []
    worker.signals.reverse_dependencies_resolved.connect(
        lambda _pkg, nodes: found.append(nodes)
    )
    worker.run()

    assert len(found) == 1
    assert {node.resolved_package_name for node in found[0]} == {"app-one", "app-two"}
    assert db_calls == [("name", "libfoo"), ()]


def test_debug_log_helpers_emit_utc_timestamps(
    monkeypatch,
    capsys,
) -> None:
    from dendro import main as main_mod
    from dendro.ui import styles as styles_mod

    monkeypatch.setenv("DENDRO_DEBUG", "1")
    styles_mod._debug_log("hello-utc")
    err = capsys.readouterr().err
    assert "+00:00] [Dendro:debug] hello-utc" in err

    fake_window = SimpleNamespace(
        minimumSize=lambda: SimpleNamespace(width=lambda: 800, height=lambda: 600),
        size=lambda: SimpleNamespace(width=lambda: 1000, height=lambda: 700),
        header=None,
        windowState=lambda: SimpleNamespace(name="WindowNoState"),
    )
    main_mod._log_startup_diagnostics(
        SimpleNamespace(platformName=lambda: "wayland", screens=list), fake_window
    )
    startup_err = capsys.readouterr().err
    assert "+00:00] [Dendro:debug] Qt platform=" in startup_err


def test_package_changelog_worker_formats_dates_in_utc(monkeypatch) -> None:
    import os
    import time

    from dendro.core import backend

    had_tz = "TZ" in os.environ
    previous_tz = os.environ.get("TZ")
    os.environ["TZ"] = "America/New_York"
    if hasattr(time, "tzset"):
        time.tzset()

    try:
        # 2026-12-03T01:00:00Z -> would be 2026-12-02 in America/New_York if naive localtime
        utc_ts = 1796259600
        fake_rpm = SimpleNamespace(
            RPMTAG_CHANGELOGNAME="changelogname",
            RPMTAG_CHANGELOGTIME="changelogtime",
            RPMTAG_CHANGELOGTEXT="changelogtext",
            RPMTAG_NAME="name",
            RPMTAG_EPOCH="epoch",
            RPMTAG_VERSION="version",
            RPMTAG_RELEASE="release",
            RPMTAG_ARCH="arch",
        )

        class _FakeTs:
            def dbMatch(self, *_args: object) -> list[dict[str, object]]:
                return [
                    {
                        "name": "demo",
                        "epoch": None,
                        "version": "1.0",
                        "release": "1.fc44",
                        "arch": "noarch",
                        "changelogname": [b"Maintainer <m@example.org> - 1.0-1"],
                        "changelogtime": [utc_ts],
                        "changelogtext": [b"- Initial build"],
                    }
                ]

        monkeypatch.setattr(backend, "is_running_in_flatpak", lambda: False)
        monkeypatch.setattr(backend, "rpm", fake_rpm, raising=False)
        monkeypatch.setattr(backend, "create_rpm_transaction_set", _FakeTs)

        worker = backend.PackageChangelogWorker("demo")
        loaded: list[list[object]] = []
        worker.signals.package_changelog_loaded.connect(
            lambda _pkg, entries: loaded.append(entries)
        )
        worker.run()

        assert len(loaded) == 1
        assert len(loaded[0]) == 1
        assert loaded[0][0].date_str == "2026-12-03"
    finally:
        if had_tz and previous_tz is not None:
            os.environ["TZ"] = previous_tz
        else:
            os.environ.pop("TZ", None)
        if hasattr(time, "tzset"):
            time.tzset()
