# tests/test_core.py
"""
Unit tests for Dendro core models, deterministic taxonomy, AppStream parsing,
file-integrity results, changelog extraction, repository presentation, system
protection, and proxy filtering. Daemon transaction lifecycle coverage lives in
tests/test_dnf5daemon.py and tests/test_transaction_controller.py.
Runs headlessly offscreen in CI and local test suites.
"""

import os
import sys
from types import SimpleNamespace

import pytest
from PyQt6.QtCore import QPersistentModelIndex, Qt
from PyQt6.QtWidgets import QApplication

from dendro.core.backend import (
    HAS_NATIVE_RPM,
    PACKAGE_TAXONOMY_OVERRIDES,
    AppStreamCatalog,
    AvailableUpdateInfo,
    DependencyNode,
    FedoraCompsCatalog,
    FileVerificationResult,
    PackageChangelogWorker,
    PackageInfo,
    PackagePhysicalAnatomy,
    PackageState,
    ProductionTaxonomyEngine,
    RemovalRiskLevel,
    SQLiteCapabilityCache,
    classification_package_fields,
    create_rpm_transaction_set,
    get_system_protected_packages,
)
from dendro.core.models import (
    DependencyTreeModel,
    PackageFilterProxyModel,
    query_has_explicit_category_filter,
)

# =============================================================================
# Pytest Fixtures
# =============================================================================


@pytest.fixture(scope="session")
def qapp():
    """Initialises headless QApplication instance for offscreen test runs."""
    app = QApplication.instance()
    if app is None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        app = QApplication(sys.argv)
    return app


@pytest.fixture
def sample_packages():
    """Provides sample packages across the fine-grained categories."""
    return [
        PackageInfo(
            name="firefox",
            version="154.0",
            release="1.fc44",
            arch="x86_64",
            summary="Mozilla Firefox Web Browser",
            size_bytes=82000000,
            state=PackageState.INSTALLED,
            parent_pillar="pillar_apps",
            sub_category="desktop_internet",
            primary_category="user_apps",
            classification_confidence=1.0,
            is_desktop_app=True,
            has_update=True,
            available_update_version="155.0-1.fc44",
            available_update_repo="Updates",
        ),
        PackageInfo(
            name="htop",
            version="3.3.0",
            release="1.fc44",
            arch="x86_64",
            summary="Interactive process viewer for terminal",
            size_bytes=350000,
            state=PackageState.INSTALLED,
            parent_pillar="pillar_cli",
            sub_category="cli_monitoring",
            primary_category="cli_tools",
            classification_confidence=1.0,
            is_cli_tool=True,
        ),
        PackageInfo(
            name="bluedevil",
            version="6.2.0",
            release="1.fc44",
            arch="x86_64",
            summary="Bluetooth management tools and KCM settings for KDE",
            size_bytes=890000,
            state=PackageState.INSTALLED,
            parent_pillar="pillar_apps",
            sub_category="system_settings",
            primary_category="system_settings",
            classification_confidence=1.0,
            is_system_settings=True,
            is_desktop_app=False,
        ),
        PackageInfo(
            name="mesa-dri-drivers",
            version="24.2.0",
            release="1.fc44",
            arch="x86_64",
            summary="Mesa-based DRI hardware acceleration drivers",
            size_bytes=24000000,
            state=PackageState.INSTALLED,
            parent_pillar="pillar_hardware",
            sub_category="graphics_drivers",
            primary_category="graphics_drivers",
            classification_confidence=1.0,
            is_graphics_driver=True,
        ),
        PackageInfo(
            name="pipewire",
            version="1.2.0",
            release="1.fc44",
            arch="x86_64",
            summary="Media Sharing Server and Audio Router",
            size_bytes=4200000,
            state=PackageState.INSTALLED,
            parent_pillar="pillar_hardware",
            sub_category="audio_sound",
            primary_category="audio_sound",
            classification_confidence=1.0,
            is_audio_sound=True,
        ),
        PackageInfo(
            name="vlc-plugins-freeworld",
            version="3.0.21",
            release="1.fc44",
            arch="x86_64",
            summary="Freeworld codecs and decoders for VLC media player",
            size_bytes=1200000,
            state=PackageState.INSTALLED,
            parent_pillar="pillar_libs",
            sub_category="media_plugins",
            primary_category="media_plugins",
            classification_confidence=1.0,
            is_media_plugin=True,
        ),
        PackageInfo(
            name="kf5-kio-core",
            version="5.116.0",
            release="1.fc44",
            arch="x86_64",
            summary="Network transparent I/O framework plugins and workers",
            size_bytes=3100000,
            state=PackageState.INSTALLED,
            parent_pillar="pillar_system",
            sub_category="desktop_addons",
            primary_category="desktop_addons",
            classification_confidence=1.0,
            is_desktop_addon=True,
        ),
        PackageInfo(
            name="python3-tkinter",
            version="3.14.0",
            release="1.fc44",
            arch="x86_64",
            summary="A GUI toolkit for Python with Tcl/Tk bindings",
            size_bytes=2100000,
            state=PackageState.INSTALLED,
            parent_pillar="pillar_libs",
            sub_category="gui_toolkits",
            primary_category="gui_toolkits",
            classification_confidence=1.0,
            is_gui_toolkit=True,
            secondary_tags=["Python"],
        ),
        PackageInfo(
            name="glibc",
            version="2.40",
            release="1.fc44",
            arch="x86_64",
            summary="The GNU C Library",
            size_bytes=14000000,
            state=PackageState.INSTALLED,
            parent_pillar="pillar_system",
            sub_category="fedora_core",
            primary_category="fedora_core",
            classification_confidence=1.0,
            is_fedora_core=True,
        ),
        PackageInfo(
            name="libpng",
            version="1.6.58",
            release="1.fc44",
            arch="x86_64",
            summary="PNG reference library",
            size_bytes=420000,
            state=PackageState.INSTALLED,
            parent_pillar="pillar_libs",
            sub_category="c_libs",
            primary_category="c_libs",
            classification_confidence=1.0,
            is_c_lib=True,
            is_library=True,
        ),
        PackageInfo(
            name="papirus-icon-theme",
            version="20260201",
            release="1.fc44",
            arch="noarch",
            summary="Pixel-perfect icon theme for Linux",
            size_bytes=32000000,
            state=PackageState.INSTALLED,
            parent_pillar="pillar_libs",
            sub_category="themes",
            primary_category="themes",
            classification_confidence=1.0,
            is_theme=True,
        ),
        PackageInfo(
            name="glibc-langpack-en",
            version="2.40",
            release="1.fc44",
            arch="x86_64",
            summary="English language pack for glibc",
            size_bytes=560000,
            state=PackageState.INSTALLED,
            parent_pillar="pillar_libs",
            sub_category="locales",
            primary_category="locales",
            classification_confidence=1.0,
            is_locale=True,
        ),
    ]


# =============================================================================
# Native Library Binding Verification
# =============================================================================


def test_native_bindings_environment():
    """Validates native binding detection flags and safe factory instantiation."""
    assert isinstance(HAS_NATIVE_RPM, bool)

    ts = create_rpm_transaction_set()
    if ts is not None:
        del ts


# =============================================================================
# Capability Cache Performance & Persistence Tests
# =============================================================================


def test_sqlite_capability_cache_operations():
    """Tests the two-tier L1 memory and L2 SQLite cache under batch reads and writes."""
    cache = SQLiteCapabilityCache.get_instance()
    assert cache is not None

    batch_payload = [
        ("libssl.so.3()(64bit)", True, "openssl-libs"),
        ("libc.so.6(GLIBC_2.38)(64bit)", True, "glibc"),
        ("nonexistent-virtual-provider()", False, "unknown"),
    ]

    cache.set_batch(batch_payload)

    cached_val = cache.get("libssl.so.3()(64bit)")
    assert cached_val is not None
    assert cached_val == (True, "openssl-libs")

    non_existent = cache.get("definitely-not-a-registered-capability-xyz")
    assert non_existent is None


def test_package_physical_anatomy_structure():
    """Verifies that PackagePhysicalAnatomy instantiates with unified execution defaults."""
    anatomy = PackagePhysicalAnatomy(
        has_binaries=True,
        has_user_bin=True,
        has_desktop_file=True,
        has_dri_dir=True,
        has_themes_dir=True,
        has_media_plugins_dir=True,
        has_man1=True,
    )
    assert anatomy.has_binaries is True
    assert anatomy.has_dri_dir is True
    assert anatomy.has_themes_dir is True
    assert anatomy.has_media_plugins_dir is True
    assert anatomy.has_plugins_dir is True
    assert anatomy.has_man1 is True


def test_fedora_comps_catalog_initialization():
    """Validates that FedoraCompsCatalog instantiates as a thread-safe singleton."""
    comps = FedoraCompsCatalog.get_instance()
    assert comps is not None
    assert isinstance(comps.package_to_comps, dict)


# =============================================================================
# Deterministic Pipeline: Regression Tests for Real-World Edge Cases
# =============================================================================


def test_deterministic_7zip_is_cli_tool_not_service():
    """
    Validates that 7zip (which installs /usr/bin/7z and /usr/libexec/7zip/7z.so)
    is cleanly categorized as a CLI Utility, and NOT misclassified as a systemd service.
    """
    raw_dirs = ["/usr/bin", "/usr/libexec/7zip", "/usr/share/doc/7zip"]
    anatomy = PackagePhysicalAnatomy.from_file_paths(
        ["/usr/bin/7z"], [], dirnames=raw_dirs, file_modes=[0o100755]
    )
    assert anatomy.has_binaries is True
    assert anatomy.has_libexec is True

    decision = ProductionTaxonomyEngine.classify(
        name="7zip",
        summary="7-Zip is a file archiver with a high compression ratio",
        description="CLI file archiver",
        anatomy=anatomy,
    )
    assert decision.parent_pillar == "pillar_cli"
    assert decision.primary_category == "cli_tools"
    assert decision.sub_category == "cli_data_archiving"
    assert decision.flags["is_cli_tool"] is True
    assert decision.flags["is_systemd_service"] is False
    assert decision.confidence == 1.0


def test_deterministic_libreoffice_help_is_not_desktop_app():
    """
    Validates that libreoffice-help-en (which ships documentation in /usr/share/help
    and no .desktop file) is classified as an asset/SDK, and NOT a desktop application.
    """
    raw_dirs = ["/usr/share/help/en_US/sbasic", "/usr/lib64/libreoffice/help"]
    anatomy = PackagePhysicalAnatomy.from_manifest_data(raw_dirs, [])
    assert anatomy.has_desktop_file is False

    decision = ProductionTaxonomyEngine.classify(
        name="libreoffice-help-en",
        summary="Documentation for the LibreOffice office suite",
        description="Help files for LibreOffice",
        anatomy=anatomy,
    )
    assert decision.flags["is_desktop_app"] is False
    assert decision.parent_pillar != "pillar_apps"


def test_deterministic_java_headless_is_not_desktop_app():
    """
    Validates that java-25-openjdk-headless is classified as a Java/JVM platform
    runtime under Libraries & Development, and NEVER as a Desktop Application.
    """
    raw_dirs = ["/usr/lib/jvm/java-25-openjdk", "/usr/bin"]
    provides = ["java-headless = 25", "jre-headless = 25"]
    anatomy = PackagePhysicalAnatomy.from_manifest_data(raw_dirs, provides)

    decision = ProductionTaxonomyEngine.classify(
        name="java-25-openjdk-headless",
        summary="OpenJDK 25 Headless Runtime Environment",
        description="The OpenJDK 25 runtime environment without audio and video support.",
        anatomy=anatomy,
        provides=provides,
    )
    assert decision.flags["is_desktop_app"] is False
    assert decision.parent_pillar == "pillar_libs"
    assert decision.primary_category == "jvm_pkgs"
    assert "Java/JVM" in decision.secondary_tags
    assert "is_jvm_pkg" not in decision.flags
    pkg = PackageInfo(
        name="java-25-openjdk-headless",
        **classification_package_fields(decision),
    )
    assert pkg.is_jvm_pkg is True


def test_deterministic_autostart_agents_are_not_desktop_apps():
    """
    Validates that autostart services like xdg-user-dirs, at-spi2-atk, and localsearch
    are NOT promoted to Desktop Applications simply because they own non-launcher .desktop files.
    """
    for pkg_name in ("xdg-user-dirs", "at-spi2-atk", "localsearch", "polkit-kde"):
        anatomy = PackagePhysicalAnatomy(has_binaries=True, has_desktop_file=False)
        decision = ProductionTaxonomyEngine.classify(
            name=pkg_name,
            summary=f"System background component {pkg_name}",
            anatomy=anatomy,
            desktop_entry_files=[],
        )
        assert decision.flags["is_desktop_app"] is False, (
            f"{pkg_name} must not be a desktop app"
        )


def test_intelligent_classifier_firefox_font_guard():
    """
    Verifies that Firefox is classified as a Desktop Application and is protected
    from being classified as a font despite internal /usr/lib64/firefox/fonts/ paths.
    """
    raw_dirs = [
        "/usr/bin",
        "/usr/lib64/firefox",
        "/usr/lib64/firefox/fonts",
        "/usr/share/applications",
    ]
    anatomy = PackagePhysicalAnatomy.from_manifest_data(raw_dirs, [])
    assert anatomy.has_fonts_dir is False
    assert anatomy.has_desktop_file is True

    appstream = AppStreamCatalog(load_catalog=False)
    appstream.desktop_packages.add("firefox")
    appstream.pkg_xdg_categories["firefox"] = {"network", "webbrowser"}

    decision = ProductionTaxonomyEngine.classify(
        name="firefox",
        summary="Mozilla Firefox Web Browser",
        description="Firefox is a free and open-source web browser created by Mozilla.",
        anatomy=anatomy,
        appstream=appstream,
    )
    assert decision.parent_pillar == "pillar_apps"
    assert decision.primary_category == "user_apps"
    assert decision.sub_category == "desktop_internet"
    assert decision.flags["is_desktop_app"] is True
    assert decision.flags["is_font"] is False


def test_intelligent_classifier_pipewire_audio():
    """
    Verifies that PipeWire is classified under Audio & Sound Architecture
    and is not hijacked as a CLI tool despite delivering /usr/bin helpers.
    """
    anatomy = PackagePhysicalAnatomy(
        has_binaries=True,
        has_systemd_user=True,
        has_shared_libs_dir=True,
    )
    decision = ProductionTaxonomyEngine.classify(
        name="pipewire",
        summary="Media Sharing Server and Sound Router",
        description="Next-generation multimedia server for audio and video routing.",
        anatomy=anatomy,
    )
    assert decision.parent_pillar == "pillar_hardware"
    assert decision.primary_category == "audio_sound"
    assert decision.flags["is_audio_sound"] is True
    assert decision.flags["is_cli_tool"] is False
    assert decision.flags["is_fedora_core"] is False


def test_intelligent_classifier_htop_terminal_guard():
    """
    Verifies that htop (which delivers a desktop file with Terminal=true)
    stays a Command-Line Utility and is NOT promoted to desktop_app.
    """
    raw_dirs = ["/usr/bin", "/usr/share/applications", "/usr/share/man/man1"]
    anatomy = PackagePhysicalAnatomy.from_manifest_data(raw_dirs, [])

    appstream = AppStreamCatalog(load_catalog=False)
    appstream.console_packages.add("htop")

    decision = ProductionTaxonomyEngine.classify(
        name="htop",
        summary="Interactive process viewer",
        description="A text-mode process viewer for Linux",
        anatomy=anatomy,
        appstream=appstream,
    )
    assert decision.parent_pillar == "pillar_cli"
    assert decision.primary_category == "cli_tools"
    assert decision.sub_category == "cli_monitoring"
    assert decision.flags["is_cli_tool"] is True
    assert decision.flags["is_desktop_app"] is False


def test_intelligent_classifier_font_does_not_bleed_into_locale():
    """
    Verifies font packages are marked as 'fonts' and strictly do NOT bleed into 'locales'.
    """
    raw_dirs = ["/usr/share/fonts/dejavu"]
    anatomy = PackagePhysicalAnatomy.from_manifest_data(raw_dirs, ["font(dejavusans)"])

    decision = ProductionTaxonomyEngine.classify(
        name="dejavu-sans-fonts",
        summary="Variable-width sans-serif font faces",
        description="DejaVu fonts are a font family based on the Vera Fonts.",
        anatomy=anatomy,
    )
    assert decision.primary_category == "fonts"
    assert decision.parent_pillar == "pillar_libs"
    assert decision.flags["is_font"] is True
    assert decision.flags["is_locale"] is False


def test_intelligent_classifier_papirus_theme():
    """
    Verifies that icon themes are placed in 'themes' rather than falling back to 'c_libs'.
    """
    raw_dirs = ["/usr/share/icons/Papirus"]
    anatomy = PackagePhysicalAnatomy.from_manifest_data(raw_dirs, [])

    decision = ProductionTaxonomyEngine.classify(
        name="papirus-icon-theme",
        summary="Pixel-perfect icon theme for Linux",
        description="Papirus is a free and open-source SVG icon theme.",
        anatomy=anatomy,
    )
    assert decision.primary_category == "themes"
    assert decision.parent_pillar == "pillar_libs"
    assert decision.flags["is_theme"] is True
    assert decision.flags["is_c_lib"] is False


def test_intelligent_classifier_systemd_core_precedence():
    """
    Verifies that systemd root pillar is classified as fedora_core
    and not outscored by systemd_services.
    """
    anatomy = PackagePhysicalAnatomy(
        has_binaries=True,
        has_systemd_system=True,
        has_libexec=True,
        has_man8=True,
    )
    decision = ProductionTaxonomyEngine.classify(
        name="systemd",
        summary="System and Service Manager",
        description="systemd is a suite of basic building blocks for a Linux system.",
        anatomy=anatomy,
    )
    assert decision.primary_category == "fedora_core"
    assert decision.parent_pillar == "pillar_system"
    assert decision.flags["is_fedora_core"] is True


def test_deterministic_metainfo_joins_without_pkgnames_or_system_data_hijack(
    tmp_path,
):
    """
    Verifies that upstream MetaInfo XML without <pkgname> joins via RPM metainfo
    metadata and does not falsely trigger system_data for CLI/GUI packages.
    """
    metainfo_dir = tmp_path / "metainfo"
    metainfo_dir.mkdir()
    (metainfo_dir / "org.example.MyGui.metainfo.xml").write_text(
        """<?xml version='1.0' encoding='UTF-8'?>
<component type="desktop-application">
  <id>org.example.MyGui</id>
  <categories><category>Graphics</category></categories>
</component>
""",
        encoding="utf-8",
    )
    (metainfo_dir / "org.example.MyCli.metainfo.xml").write_text(
        """<?xml version='1.0' encoding='UTF-8'?>
<component type="console-application">
  <id>org.example.MyCli</id>
</component>
""",
        encoding="utf-8",
    )
    appstream = AppStreamCatalog(
        catalog_dirs=[],
        metainfo_dirs=[str(metainfo_dir)],
        use_native_pool=False,
    )
    comps = FedoraCompsCatalog(load_comps=False)

    gui_anatomy = PackagePhysicalAnatomy.from_manifest_data(
        ["/usr/bin", "/usr/share/metainfo"],
        ["metainfo()", "metainfo(org.example.MyGui.metainfo.xml)"],
        ["mygui", "org.example.MyGui.metainfo.xml"],
    )
    gui_decision = ProductionTaxonomyEngine.classify(
        name="mygui",
        anatomy=gui_anatomy,
        appstream=appstream,
        comps=comps,
    )
    assert gui_decision.parent_pillar == "pillar_apps"
    assert gui_decision.primary_category == "user_apps"
    assert gui_decision.sub_category == "desktop_graphics"

    cli_anatomy = PackagePhysicalAnatomy.from_manifest_data(
        ["/usr/bin", "/usr/share/metainfo"],
        ["metainfo()", "metainfo(org.example.MyCli.metainfo.xml)"],
        ["mycli", "org.example.MyCli.metainfo.xml"],
    )
    cli_decision = ProductionTaxonomyEngine.classify(
        name="mycli",
        anatomy=cli_anatomy,
        appstream=appstream,
        comps=comps,
    )
    assert cli_decision.parent_pillar == "pillar_cli"
    assert cli_decision.primary_category == "cli_tools"
    assert cli_decision.flags["is_cli_tool"] is True


# =============================================================================
# Architectural Feature Tests: Changelogs, Verification, Updates & Repos
# =============================================================================


def test_changelog_cve_extraction():
    """Validates regex extraction of CVE and Bugzilla identifiers in changelog worker."""
    worker = PackageChangelogWorker("test-pkg")
    sample_text = (
        "- Fix buffer overflow vulnerability (CVE-2026-15307)\n"
        "- Resolve privilege escalation bug (CVE-2025-9981)\n"
        "- Resolves: RHBZ#2159842"
    )
    cves = worker._cve_pattern.findall(sample_text)
    assert "CVE-2026-15307" in cves
    assert "CVE-2025-9981" in cves


def test_file_verification_result_structure():
    """Validates FileVerificationResult dataclass structure and field mappings."""
    res = FileVerificationResult(
        path="/etc/ssh/sshd_config",
        status_flags="S.5....T.",
        is_config=True,
        is_missing=False,
        size_differs=True,
        mode_differs=False,
        digest_differs=True,
        mtime_differs=True,
        raw_line="S.5....T. c /etc/ssh/sshd_config",
    )
    assert res.digest_differs is True
    assert res.is_config is True
    assert res.is_missing is False
    assert res.path == "/etc/ssh/sshd_config"


def test_updates_filtering_and_model_update(qapp, sample_packages):
    """Validates dynamic pending upgrade indicators and category proxy filtering."""
    model = DependencyTreeModel()
    model.set_packages(sample_packages)

    proxy = PackageFilterProxyModel()
    proxy.setSourceModel(model)

    proxy.set_category_filter("updates_available")
    assert proxy.rowCount() == 1
    assert proxy.index(0, 0).data(Qt.ItemDataRole.DisplayRole) == "firefox"

    proxy.set_category_filter("all")
    proxy.set_search_query("status:update")
    assert proxy.rowCount() == 1
    assert proxy.index(0, 0).data(Qt.ItemDataRole.DisplayRole) == "firefox"

    updates = {
        "htop.x86_64": AvailableUpdateInfo(
            name="htop",
            new_version="3.3.1",
            new_release="1.fc44",
            arch="x86_64",
            repository="Updates",
        )
    }
    model.update_available_upgrades(updates)
    assert proxy.rowCount() == 2


# =============================================================================
# Model and Filter Proxy Isolation Tests
# =============================================================================


def test_tree_model_population(qapp, sample_packages):
    model = DependencyTreeModel()
    model.set_packages(sample_packages)

    assert model.rowCount() == len(sample_packages)
    assert model.columnCount() == DependencyTreeModel.COL_COUNT

    idx_name = model.index(0, DependencyTreeModel.COL_NAME)
    assert idx_name.data(Qt.ItemDataRole.DisplayRole) == "firefox"


def test_invalid_dependency_target_does_not_fall_back_to_a_reloaded_package(
    qapp, sample_packages
):
    model = DependencyTreeModel()
    model.set_packages(sample_packages[:1])
    original_index = QPersistentModelIndex(model.index(0, 0))

    # A model reset recreates the same-named package but invalidates the old
    # asynchronous request target.
    model.set_packages(sample_packages[:1])
    assert not original_index.isValid()

    model.attach_dependencies(
        "firefox",
        [
            DependencyNode(
                raw_requirement="libexample.so.1",
                resolved_package_name="example-libs",
                is_satisfied=True,
            )
        ],
        original_index,
    )

    assert model._package_lookup["firefox"].child_count() == 0


def test_fine_grained_proxy_isolation(qapp, sample_packages):
    """Verifies that the proxy model isolates fine-grained categories without bleeding."""
    model = DependencyTreeModel()
    model.set_packages(sample_packages)

    proxy = PackageFilterProxyModel()
    proxy.setSourceModel(model)

    proxy.set_category_filter("user_apps")
    assert proxy.rowCount() == 1
    assert proxy.index(0, 0).data(Qt.ItemDataRole.DisplayRole) == "firefox"

    proxy.set_category_filter("cli_tools")
    assert proxy.rowCount() == 1
    assert proxy.index(0, 0).data(Qt.ItemDataRole.DisplayRole) == "htop"

    proxy.set_category_filter("system_settings")
    assert proxy.rowCount() == 1
    assert proxy.index(0, 0).data(Qt.ItemDataRole.DisplayRole) == "bluedevil"

    proxy.set_category_filter("graphics_drivers")
    assert proxy.rowCount() == 1
    assert proxy.index(0, 0).data(Qt.ItemDataRole.DisplayRole) == "mesa-dri-drivers"

    proxy.set_category_filter("audio_sound")
    assert proxy.rowCount() == 1
    assert proxy.index(0, 0).data(Qt.ItemDataRole.DisplayRole) == "pipewire"

    proxy.set_category_filter("media_plugins")
    assert proxy.rowCount() == 1
    assert (
        proxy.index(0, 0).data(Qt.ItemDataRole.DisplayRole) == "vlc-plugins-freeworld"
    )

    proxy.set_category_filter("desktop_addons")
    assert proxy.rowCount() == 1
    assert proxy.index(0, 0).data(Qt.ItemDataRole.DisplayRole) == "kf5-kio-core"

    proxy.set_category_filter("gui_toolkits")
    assert proxy.rowCount() == 1
    assert proxy.index(0, 0).data(Qt.ItemDataRole.DisplayRole) == "python3-tkinter"

    proxy.set_category_filter("fedora_core")
    assert proxy.rowCount() == 1
    assert proxy.index(0, 0).data(Qt.ItemDataRole.DisplayRole) == "glibc"

    proxy.set_category_filter("c_libs")
    assert proxy.rowCount() == 1
    assert proxy.index(0, 0).data(Qt.ItemDataRole.DisplayRole) == "libpng"

    proxy.set_category_filter("themes")
    assert proxy.rowCount() == 1
    assert proxy.index(0, 0).data(Qt.ItemDataRole.DisplayRole) == "papirus-icon-theme"

    proxy.set_category_filter("locales")
    assert proxy.rowCount() == 1
    assert proxy.index(0, 0).data(Qt.ItemDataRole.DisplayRole) == "glibc-langpack-en"


def test_proxy_advanced_search_syntax(qapp, sample_packages):
    """Verifies status:user, cat:, tag:, and arch: syntax in search proxy."""
    model = DependencyTreeModel()
    model.set_packages(sample_packages)

    proxy = PackageFilterProxyModel()
    proxy.setSourceModel(model)
    proxy.set_category_filter("all")

    htop = next(package for package in sample_packages if package.name == "htop")
    model.update_user_installed({htop.full_nevra})

    proxy.set_search_query("status:user")
    assert proxy.rowCount() == 1
    assert proxy.index(0, 0).data(Qt.ItemDataRole.DisplayRole) == "htop"

    proxy.set_search_query("arch:noarch")
    assert proxy.rowCount() == 1
    assert proxy.index(0, 0).data(Qt.ItemDataRole.DisplayRole) == "papirus-icon-theme"

    proxy.set_search_query("cat:graphics_drivers")
    assert proxy.rowCount() == 1
    assert proxy.index(0, 0).data(Qt.ItemDataRole.DisplayRole) == "mesa-dri-drivers"

    # Malformed and unknown filter expressions must not silently behave as
    # unfiltered searches and present every package as a match.
    proxy.set_search_query("size:not-a-size")
    assert proxy.rowCount() == 0

    proxy.set_search_query("size:>" + "9" * 10_000 + "tb")
    assert proxy.rowCount() == 0

    proxy.set_search_query("status:not-a-status")
    assert proxy.rowCount() == 0

    proxy.set_search_query("unknown:value")
    assert proxy.rowCount() == 0


def test_natural_version_keys_handle_huge_numeric_components() -> None:
    huge = "9" * 10_000
    keys = PackageFilterProxyModel._natural_version_keys(f"1.{huge}")

    assert keys[1] == (0, 1, "1")
    assert keys[3] == (0, len(huge), huge)
    assert PackageFilterProxyModel._natural_version_keys("1.10") > (
        PackageFilterProxyModel._natural_version_keys("1.9")
    )


def test_on_demand_lazy_dependency_attachment(qapp, sample_packages):
    model = DependencyTreeModel()
    model.set_packages(sample_packages)

    deps = [
        DependencyNode(
            raw_requirement="libpng16.so.16()(64bit)",
            resolved_package_name="libpng",
            version_constraint=">= 1.6.0",
            is_satisfied=True,
            is_cycle=False,
        )
    ]

    model.attach_dependencies("firefox", deps)

    parent_idx = model.index(0, DependencyTreeModel.COL_NAME)
    assert model.rowCount(parent_idx) == 1

    child_idx = model.index(0, DependencyTreeModel.COL_NAME, parent_idx)
    assert child_idx.data(Qt.ItemDataRole.DisplayRole) == "libpng"


def test_queue_state_toggling(qapp, sample_packages):
    model = DependencyTreeModel()
    model.set_packages(sample_packages)

    # 1. htop has no updates -> toggling queues it for removal
    idx_htop = model.index(1, 0)
    model.toggle_queue_state(idx_htop)
    _installs, removals, _upgrades = model.get_queued_packages()
    assert "htop-3.3.0-1.fc44.x86_64" in removals

    # 2. firefox has an available update -> toggling queues it for upgrade
    idx_firefox = model.index(0, 0)
    model.toggle_queue_state(idx_firefox)
    _installs, _removals, upgrades = model.get_queued_packages()
    assert "firefox.x86_64" in upgrades


def test_multilib_queue_preserves_the_selected_rpm_identity(qapp):
    """A queued removal must not turn an i686 selection into a name-only erase."""
    x86_64 = PackageInfo(
        name="shared-runtime",
        version="4.0",
        release="1.fc44",
        arch="x86_64",
        epoch="2",
        state=PackageState.INSTALLED,
    )
    i686 = PackageInfo(
        name="shared-runtime",
        version="4.0",
        release="1.fc44",
        arch="i686",
        epoch="2",
        state=PackageState.INSTALLED,
    )
    model = DependencyTreeModel()
    model.set_packages([x86_64, i686])

    # Duplicate names remain visibly distinguishable in the package tree.
    assert (
        model.index(0, DependencyTreeModel.COL_NAME).data(Qt.ItemDataRole.DisplayRole)
        == "shared-runtime.x86_64"
    )
    assert (
        model.index(1, DependencyTreeModel.COL_NAME).data(Qt.ItemDataRole.DisplayRole)
        == "shared-runtime.i686"
    )

    model.toggle_queue_state(model.index(1, DependencyTreeModel.COL_NAME))
    installs, removals, upgrades = model.get_queued_packages()

    assert installs == []
    assert upgrades == []
    assert removals == ["shared-runtime-2:4.0-1.fc44.i686"]
    assert model.item_for_package(i686) is not None
    assert model.item_for_package(i686).payload is i686


def test_install_only_versions_are_visibly_distinguishable(qapp):
    previous = PackageInfo(
        name="kernel-core",
        version="6.18.1",
        release="1.fc44",
        arch="x86_64",
        state=PackageState.INSTALLED,
    )
    current = PackageInfo(
        name="kernel-core",
        version="6.18.2",
        release="1.fc44",
        arch="x86_64",
        state=PackageState.INSTALLED,
    )
    model = DependencyTreeModel()
    model.set_packages([previous, current])

    assert (
        model.index(0, DependencyTreeModel.COL_NAME).data(Qt.ItemDataRole.DisplayRole)
        == "kernel-core-6.18.1-1.fc44.x86_64"
    )
    assert (
        model.index(1, DependencyTreeModel.COL_NAME).data(Qt.ItemDataRole.DisplayRole)
        == "kernel-core-6.18.2-1.fc44.x86_64"
    )


def test_inspector_queue_action_toggles_its_exact_multilib_record(qapp):
    from dendro.ui.main_window import MainWindow

    x86_64 = PackageInfo(
        name="shared-runtime",
        version="4.0",
        release="1.fc44",
        arch="x86_64",
        state=PackageState.INSTALLED,
    )
    i686 = PackageInfo(
        name="shared-runtime",
        version="4.0",
        release="1.fc44",
        arch="i686",
        state=PackageState.INSTALLED,
    )
    model = DependencyTreeModel()
    model.set_packages([x86_64, i686])
    refreshed: list[PackageInfo] = []
    window = SimpleNamespace(
        tree_model=model,
        _set_inspector_package_info=refreshed.append,
    )

    MainWindow._on_inspector_queue_action(window, i686)

    assert x86_64.state == PackageState.INSTALLED
    assert i686.state == PackageState.QUEUED_REMOVE
    assert refreshed == [i686]


def test_multilib_auxiliary_flags_apply_only_to_the_selected_nevra(qapp):
    x86_64 = PackageInfo(
        name="shared-runtime",
        version="4.0",
        release="1.fc44",
        arch="x86_64",
        state=PackageState.INSTALLED,
    )
    i686 = PackageInfo(
        name="shared-runtime",
        version="4.0",
        release="1.fc44",
        arch="i686",
        state=PackageState.INSTALLED,
    )
    model = DependencyTreeModel()
    model.set_packages([x86_64, i686])

    model.update_user_installed({x86_64.full_nevra})
    model.update_orphans({i686.full_nevra})

    assert x86_64.is_user_installed
    assert not i686.is_user_installed
    assert not x86_64.is_orphan
    assert i686.is_orphan


def test_multilib_updates_remain_architecture_specific(qapp):
    x86_64 = PackageInfo(
        name="shared-runtime",
        version="4.0",
        release="1.fc44",
        arch="x86_64",
        state=PackageState.INSTALLED,
    )
    i686 = PackageInfo(
        name="shared-runtime",
        version="4.0",
        release="1.fc44",
        arch="i686",
        state=PackageState.INSTALLED,
    )
    model = DependencyTreeModel()
    model.set_packages([x86_64, i686])

    model.update_available_upgrades(
        {
            "shared-runtime.x86_64": AvailableUpdateInfo(
                name="shared-runtime",
                new_version="4.1",
                new_release="1.fc44",
                arch="x86_64",
            ),
            "shared-runtime.i686": AvailableUpdateInfo(
                name="shared-runtime",
                new_version="4.2",
                new_release="1.fc44",
                arch="i686",
            ),
        },
        replace=True,
    )

    assert x86_64.available_update_version == "4.1-1.fc44"
    assert i686.available_update_version == "4.2-1.fc44"


def test_full_application_gui_launch_and_render(qapp):
    """
    End-to-End GUI Startup Test:
    Instantiates MainWindow, forces theming, and executes offscreen rendering.
    """
    from dendro.ui.main_window import MainWindow

    window = MainWindow()
    try:
        assert window is not None

        window._apply_theme("dark")
        window._apply_theme("light")
        window._apply_theme("auto")

        assert hasattr(window, "inspector_panel")
        # 6 tabs: Overview, Capabilities, Files, Required By, Changelog, Scripts
        assert window.inspector_panel.tabs.count() == 6

        window.show()
        qapp.processEvents()
    finally:
        window.close()
        qapp.processEvents()


def test_all_dialogs_instantiation(qapp):
    """Exercises dialog initializations to ensure all widgets load properly."""
    from dendro.ui.history_dialog import DnfHistoryDialog
    from dendro.ui.repo_dialog import RepoManagerDialog

    repo_dlg = RepoManagerDialog()
    assert hasattr(repo_dlg, "repo_toggle_requested")
    assert hasattr(repo_dlg, "repo_add_requested")
    assert hasattr(repo_dlg, "repo_remove_requested")
    assert repo_dlg.repo_address_input.maxLength() == 4096
    assert repo_dlg.table.columnCount() == 4
    repo_dlg.close()

    hist_dlg = DnfHistoryDialog()
    assert hist_dlg.table.columnCount() == 5
    hist_dlg.close()


def test_standards_contract_shared_mime_info():
    """
    Verifies that shared-mime-info is classified as Fedora Base Infrastructure or
    a CLI tool, and NEVER as a Desktop Application.
    """
    raw_dirs = [
        "/usr/bin",
        "/usr/share/applications",
        "/usr/share/mime",
        "/usr/share/man/man1",
    ]
    provides = ["pkgconfig(shared-mime-info)", "shared-mime-info"]
    anatomy = PackagePhysicalAnatomy.from_manifest_data(raw_dirs, provides)
    anatomy.has_desktop_file = False

    decision = ProductionTaxonomyEngine.classify(
        name="shared-mime-info",
        summary="Shared MIME-info database",
        description="MIME type classification specification and database.",
        anatomy=anatomy,
        desktop_entry_files=[],
        provides=provides,
        appstream=AppStreamCatalog(load_catalog=False),
    )
    assert decision.flags["is_desktop_app"] is False
    assert decision.primary_category in ("fedora_core", "cli_tools")


def test_standards_contract_openbox_wm():
    """
    Verifies that Openbox is recognized as a Window Manager via RPM firstboot(windowmanager),
    classified under desktop_addons, and NEVER as desktop_app.
    """
    raw_dirs = ["/usr/bin", "/usr/share/applications", "/usr/share/xsessions"]
    provides = [
        "application()",
        "application(openbox.desktop)",
        "firstboot(windowmanager)",
    ]
    anatomy = PackagePhysicalAnatomy.from_manifest_data(raw_dirs, provides)

    decision = ProductionTaxonomyEngine.classify(
        name="openbox",
        summary="Highly configurable standards-compliant window manager",
        description="A lightweight and compliant X11 window manager.",
        anatomy=anatomy,
        desktop_entry_files=["openbox.desktop"],
        provides=provides,
        appstream=AppStreamCatalog(load_catalog=False),
    )
    assert decision.primary_category == "desktop_addons"
    assert decision.parent_pillar == "pillar_system"
    assert decision.flags["is_desktop_addon"] is True
    assert decision.flags["is_desktop_app"] is False


def test_standards_contract_ibus_daemon():
    """
    Verifies that IBus is recognized as an Input Method framework and background daemon,
    classified under systemd_services, and NEVER as desktop_app.
    """
    anatomy = PackagePhysicalAnatomy(
        has_binaries=True,
        has_libexec=True,
        has_systemd_user=True,
        verified_service_unit_paths={"/usr/lib/systemd/user/ibus.service"},
    )
    provides = ["ibus", "application(org.freedesktop.IBus.Setup.desktop)"]

    decision = ProductionTaxonomyEngine.classify(
        name="ibus",
        summary="Intelligent Input Bus for Linux OS",
        description="Multilingual input method framework and daemon.",
        anatomy=anatomy,
        desktop_entry_files=["org.freedesktop.IBus.Setup.desktop"],
        provides=provides,
        appstream=AppStreamCatalog(load_catalog=False),
    )
    assert decision.primary_category == "systemd_services"
    assert decision.flags["is_systemd_service"] is True
    assert decision.flags["is_desktop_app"] is False


def test_multi_faceted_secondary_tag_enrichment():
    """
    Verifies that multi-role packages retain secondary tags for transparent search.
    """
    anatomy = PackagePhysicalAnatomy(
        has_binaries=True,
        has_user_bin=True,
        has_shared_libs_dir=True,
        exported_sonames=["libwireshark.so.16()(64bit)"],
    )
    appstream = AppStreamCatalog(load_catalog=False)
    appstream.desktop_packages.add("wireshark")

    decision = ProductionTaxonomyEngine.classify(
        name="wireshark",
        summary="Network traffic analyzer",
        description="Network protocol analyzer with GUI and CLI capture tools.",
        anatomy=anatomy,
        appstream=appstream,
    )
    assert decision.primary_category == "user_apps"
    assert "CLI Tool" in decision.secondary_tags
    assert "Library" in decision.secondary_tags


def test_dynamic_system_protection_detection():
    """
    Verifies that get_system_protected_packages() returns standard system pillars.
    """
    protected = get_system_protected_packages()
    assert isinstance(protected, set)
    assert "systemd" in protected
    assert "glibc" in protected


def test_package_taxonomy_overrides_lookup():
    """Validates that Law 4 PACKAGE_TAXONOMY_OVERRIDES resolves in O(1)."""
    assert "pipewire" in PACKAGE_TAXONOMY_OVERRIDES
    assert "kernel-modules" in PACKAGE_TAXONOMY_OVERRIDES
    assert "pam" in PACKAGE_TAXONOMY_OVERRIDES
    assert "7zip" in PACKAGE_TAXONOMY_OVERRIDES

    decision = ProductionTaxonomyEngine.classify("pipewire")
    assert decision.parent_pillar == "pillar_hardware"
    assert decision.primary_category == "audio_sound"
    assert decision.flags["is_audio_sound"] is True


def test_protected_vs_category_isolation():
    """
    Validates that a protected security package (e.g. pam) is classified
    under security_pkgs, and a kernel module is under kernel_modules,
    rather than being unconditionally hijacked by fedora_core.
    """
    pam_decision = ProductionTaxonomyEngine.classify("pam")
    assert pam_decision.parent_pillar == "pillar_system"
    assert pam_decision.primary_category == "security_pkgs"
    assert pam_decision.flags["is_security_pkg"] is True

    kmod_decision = ProductionTaxonomyEngine.classify("kernel-modules")
    assert kmod_decision.parent_pillar == "pillar_hardware"
    assert kmod_decision.primary_category == "kernel_modules"
    assert kmod_decision.flags["is_kernel_module"] is True


def test_queued_upgrade_proxy_model_retention(qapp, sample_packages):
    """
    Validates that staged package upgrades (QUEUED_UPGRADE) are correctly
    retained when filtering by the 'queued' category or 'status:queued'.
    """
    model = DependencyTreeModel()
    model.set_packages(sample_packages)

    proxy = PackageFilterProxyModel()
    proxy.setSourceModel(model)

    # firefox has has_update=True -> toggle sets QUEUED_UPGRADE
    idx_firefox = model.index(0, 0)
    model.toggle_queue_state(idx_firefox)

    proxy.set_category_filter("queued")
    assert proxy.rowCount() == 1
    assert proxy.index(0, 0).data(Qt.ItemDataRole.DisplayRole) == "firefox"

    proxy.set_category_filter("all")
    proxy.set_search_query("status:queued")
    assert proxy.rowCount() == 1
    assert proxy.index(0, 0).data(Qt.ItemDataRole.DisplayRole) == "firefox"


def test_python_cli_tools_not_misclassified_as_libraries():
    """
    Validates that standalone CLI tools written in Python (like ansible or meson)
    land in cli_tools with secondary tag 'Python', rather than python_pkgs libraries.
    """
    anatomy = PackagePhysicalAnatomy(
        has_binaries=True, has_user_bin=True, has_python_runtime=True
    )
    decision = ProductionTaxonomyEngine.classify(
        name="ansible", summary="Radically simple IT automation", anatomy=anatomy
    )
    assert decision.parent_pillar == "pillar_cli"
    assert decision.primary_category == "cli_tools"
    assert decision.flags["is_cli_tool"] is True
    assert "Python" in decision.secondary_tags


def test_pure_documentation_not_misclassified_as_c_libs():
    """
    Validates that pure manual/documentation packages (like man-pages)
    are routed to devel, and NEVER fallback to c_libs shared libraries.
    """
    anatomy = PackagePhysicalAnatomy(has_docs_dir=True, has_man1=True, has_man3=True)
    decision = ProductionTaxonomyEngine.classify(
        name="man-pages",
        summary="Man pages that document Linux system calls and library functions",
        anatomy=anatomy,
    )
    assert decision.parent_pillar == "pillar_libs"
    assert decision.primary_category == "devel"
    assert decision.flags["is_c_lib"] is False


def test_dendro_is_desktop_app_not_theme():
    """
    Validates that Dendro itself (which installs app icons in hicolor/ and has
    Settings;PackageManager; in its .desktop file) is classified under Desktop Applications
    and is NEVER misclassified into themes.
    """
    raw_dirs = [
        "/usr/bin",
        "/usr/share/applications",
        "/usr/share/icons/hicolor/128x128/apps",
    ]
    raw_basenames = [
        "dendro",
        "io.github.xyasharx.Dendro.desktop",
        "io.github.xyasharx.Dendro.png",
    ]
    anatomy = PackagePhysicalAnatomy.from_manifest_data(raw_dirs, [], raw_basenames)

    decision = ProductionTaxonomyEngine.classify(
        name="dendro",
        summary="Visual package manager and dependency hierarchy explorer",
        anatomy=anatomy,
        desktop_entry_files=["io.github.xyasharx.Dendro.desktop"],
    )
    assert decision.parent_pillar == "pillar_apps"
    assert decision.flags["is_theme"] is False
    assert decision.flags["is_desktop_app"] is True


def test_removal_safety_assessment():
    """Validates multi-tier removal risk assessment across core, drivers, libraries, and apps."""
    # 1. Base OS / Protected Pillar -> CRITICAL
    systemd_pkg = PackageInfo(name="systemd", is_protected=True, is_fedora_core=True)
    assert (
        ProductionTaxonomyEngine.assess_removal_safety(systemd_pkg).level
        == RemovalRiskLevel.CRITICAL
    )

    # 2. Hardware Driver / Sound Server -> HIGH
    pipewire_pkg = PackageInfo(
        name="pipewire", is_audio_sound=True, parent_pillar="pillar_hardware"
    )
    assert (
        ProductionTaxonomyEngine.assess_removal_safety(pipewire_pkg).level
        == RemovalRiskLevel.HIGH
    )

    # 3. Shared Library / GUI Framework -> MEDIUM (CAUTION)
    qt_pkg = PackageInfo(
        name="qt6-qtbase", is_gui_toolkit=True, parent_pillar="pillar_libs"
    )
    assert (
        ProductionTaxonomyEngine.assess_removal_safety(qt_pkg).level
        == RemovalRiskLevel.MEDIUM
    )

    # 4. A user-facing role does not establish removal safety.
    kate_pkg = PackageInfo(
        name="kate", is_desktop_app=True, parent_pillar="pillar_apps"
    )
    assessment_kate = ProductionTaxonomyEngine.assess_removal_safety(kate_pkg)
    assert assessment_kate.level == RemovalRiskLevel.REVIEW
    assert "REVIEW" in assessment_kate.title

    # 5. DNF reports an unneeded leaf, but removal still requires review.
    orphan_pkg = PackageInfo(name="orphan-lib", is_orphan=True)
    assert (
        ProductionTaxonomyEngine.assess_removal_safety(orphan_pkg).level
        == RemovalRiskLevel.REVIEW
    )


def test_file_ownership_resolver():
    """Validates that find_package_owning_file_info resolves canonical and UsrMerge symlinked paths."""
    from dendro.core.backend import find_package_owning_file_info

    owner = find_package_owning_file_info("/usr/bin/bash")
    if owner is not None:
        assert owner.name in ("bash", "coreutils")

    # UsrMerge symlink path (/bin/bash -> /usr/bin/bash) must resolve to the identical package
    symlink_owner = find_package_owning_file_info("/bin/bash")
    if owner is not None and os.path.exists("/bin/bash"):
        assert symlink_owner == owner

    # Invalid paths return None cleanly without exceptions
    assert find_package_owning_file_info("/nonexistent/file/path/xyz") is None
    assert (
        find_package_owning_file_info("relative_path_not_starting_with_slash") is None
    )


def test_remote_package_model_merging(qapp, sample_packages):
    """
    Validates that on-demand remote packages merge into the tree model
    with AVAILABLE state and do not duplicate installed packages.
    """
    model = DependencyTreeModel()
    model.set_packages(sample_packages)

    remote_pkgs = [
        PackageInfo(
            name="blender",
            version="4.2.0",
            release="1.fc41",
            arch="x86_64",
            summary="3D modeling and animation software",
            size_bytes=180000000,
            state=PackageState.AVAILABLE,
            repository="Fedora Project",
        ),
        # Existing installed package: should not duplicate
        PackageInfo(
            name="firefox",
            version="156.0",
            state=PackageState.AVAILABLE,
        ),
    ]

    added_count = model.merge_remote_packages(remote_pkgs)
    assert added_count == 1  # Only blender is added
    assert "blender" in model._package_lookup
    assert model._package_lookup["blender"].payload.state == PackageState.AVAILABLE


def test_remote_multilib_merge_keeps_installed_name_navigation_target(qapp):
    model = DependencyTreeModel()
    installed = PackageInfo(
        name="shared-runtime",
        version="4.0",
        release="1.fc44",
        arch="x86_64",
        state=PackageState.INSTALLED,
    )
    remote_i686 = PackageInfo(
        name="shared-runtime",
        version="4.0",
        release="1.fc44",
        arch="i686",
        state=PackageState.AVAILABLE,
    )
    model.set_packages([installed])

    assert model.merge_remote_packages([remote_i686]) == 1
    assert model._package_lookup["shared-runtime"].payload is installed
    assert model.item_for_package(remote_i686).payload is remote_i686


def test_merge_remote_packages_keeps_distinct_repo_candidates(qapp):
    model = DependencyTreeModel()
    model.set_packages([])

    fedora = PackageInfo(
        name="hello",
        version="2.10",
        release="1.fc40",
        arch="x86_64",
        state=PackageState.AVAILABLE,
        repository="fedora",
    )
    updates = PackageInfo(
        name="hello",
        version="2.12",
        release="1.fc40",
        arch="x86_64",
        state=PackageState.AVAILABLE,
        repository="updates",
    )
    # Same repo, different version: keep the candidate row already present.
    updates_old = PackageInfo(
        name="hello",
        version="2.11",
        release="1.fc40",
        arch="x86_64",
        state=PackageState.AVAILABLE,
        repository="updates",
    )

    added = model.merge_remote_packages([fedora, updates, updates_old])
    assert added == 2

    rows = [
        item.payload
        for item in model.root_item.child_items
        if isinstance(item.payload, PackageInfo)
    ]
    assert {(pkg.repository, pkg.full_nevra) for pkg in rows} == {
        ("fedora", fedora.full_nevra),
        ("updates", updates.full_nevra),
    }


def test_merge_remote_packages_skips_duplicate_nevra_across_repos(qapp):
    model = DependencyTreeModel()
    model.set_packages([])

    fedora = PackageInfo(
        name="hello",
        version="2.12",
        release="1.fc40",
        arch="x86_64",
        state=PackageState.AVAILABLE,
        repository="fedora",
    )
    mirror = PackageInfo(
        name="hello",
        version="2.12",
        release="1.fc40",
        arch="x86_64",
        state=PackageState.AVAILABLE,
        repository="updates-mirror",
    )

    added = model.merge_remote_packages([fedora, mirror])
    assert added == 1
    rows = [
        item.payload
        for item in model.root_item.child_items
        if isinstance(item.payload, PackageInfo)
    ]
    assert len(rows) == 1
    assert rows[0].repository == "fedora"


def test_merge_remote_packages_allows_other_repo_when_available_row_is_queued(qapp):
    model = DependencyTreeModel()
    queued = PackageInfo(
        name="hello",
        version="2.12",
        release="1.fc40",
        arch="x86_64",
        state=PackageState.QUEUED_INSTALL,
        repository="updates",
    )
    model.set_packages([queued])

    fedora = PackageInfo(
        name="hello",
        version="2.10",
        release="1.fc40",
        arch="x86_64",
        state=PackageState.AVAILABLE,
        repository="fedora",
    )
    assert model.merge_remote_packages([fedora]) == 1
    repos = {
        item.payload.repository
        for item in model.root_item.child_items
        if isinstance(item.payload, PackageInfo)
    }
    assert repos == {"updates", "fedora"}


def test_merge_remote_packages_skips_candidates_for_installed_name_arch(qapp):
    model = DependencyTreeModel()
    installed = PackageInfo(
        name="hello",
        version="2.9",
        release="1.fc40",
        arch="x86_64",
        state=PackageState.INSTALLED,
        repository="@System",
    )
    model.set_packages([installed])

    remote = PackageInfo(
        name="hello",
        version="2.12",
        release="1.fc40",
        arch="x86_64",
        state=PackageState.AVAILABLE,
        repository="updates",
    )
    assert model.merge_remote_packages([remote]) == 0
    assert len(model.root_item.child_items) == 1


def test_toggle_queue_install_pins_remote_candidate_target(qapp):
    model = DependencyTreeModel()
    pkg = PackageInfo(
        name="hello",
        version="2.12",
        release="1.fc40",
        arch="x86_64",
        state=PackageState.AVAILABLE,
        repository="updates-testing",
    )
    model.set_packages([pkg])

    index = model.index(0, 0)
    model.toggle_queue_state(index)

    assert pkg.state == PackageState.QUEUED_INSTALL
    assert pkg.queued_target_spec == pkg.full_nevra
    assert pkg.queued_target_version == pkg.evr
    assert pkg.queued_target_repo == "updates-testing"

    model.toggle_queue_state(index)
    assert pkg.state == PackageState.AVAILABLE
    assert pkg.queued_target_spec == ""
    assert pkg.queued_target_version == ""
    assert pkg.queued_target_repo == ""


def test_toggle_queue_install_does_not_pin_generic_repo_label(qapp):
    model = DependencyTreeModel()
    pkg = PackageInfo(
        name="hello",
        version="2.12",
        release="1.fc40",
        arch="x86_64",
        state=PackageState.AVAILABLE,
        repository="Repositories",
    )
    model.set_packages([pkg])

    model.toggle_queue_state(model.index(0, 0))
    assert pkg.state == PackageState.QUEUED_INSTALL
    assert pkg.queued_target_spec == pkg.full_nevra
    assert pkg.queued_target_version == pkg.evr
    assert pkg.queued_target_repo == ""


def test_toggle_queue_install_deselects_other_repo_candidate(qapp):
    model = DependencyTreeModel()
    fedora = PackageInfo(
        name="hello",
        version="2.10",
        release="1.fc40",
        arch="x86_64",
        state=PackageState.AVAILABLE,
        repository="fedora",
    )
    updates = PackageInfo(
        name="hello",
        version="2.12",
        release="1.fc40",
        arch="x86_64",
        state=PackageState.AVAILABLE,
        repository="updates",
    )
    model.set_packages([fedora, updates])

    model.toggle_queue_state(model.index(0, 0))
    assert fedora.state == PackageState.QUEUED_INSTALL
    assert updates.state == PackageState.AVAILABLE

    model.toggle_queue_state(model.index(1, 0))
    assert updates.state == PackageState.QUEUED_INSTALL
    assert updates.queued_target_repo == "updates"
    assert fedora.state == PackageState.AVAILABLE
    assert fedora.queued_target_spec == ""


def test_batch_queue_install_pins_remote_candidate_target(qapp):
    model = DependencyTreeModel()
    pkg = PackageInfo(
        name="hello",
        version="2.12",
        release="1.fc40",
        arch="x86_64",
        state=PackageState.AVAILABLE,
        repository="updates",
    )
    model.set_packages([pkg])

    index = model.index(0, 0)
    changed = model.set_packages_queue_state_batch([index], PackageState.QUEUED_INSTALL)
    assert changed == 1
    assert pkg.queued_target_spec == pkg.full_nevra
    assert pkg.queued_target_version == pkg.evr
    assert pkg.queued_target_repo == "updates"


def test_qt_toolkit_not_misclassified_as_media_plugin():
    """
    Validates that packages providing Qt/GTK plugins are categorized
    under gui_toolkits and are not hijacked by media_plugins.
    """
    raw_dirs = ["/usr/lib64/qt6/plugins/platforms", "/usr/lib64/qt6"]
    anatomy = PackagePhysicalAnatomy.from_manifest_data(raw_dirs, [])

    decision = ProductionTaxonomyEngine.classify(
        name="qt6-qtbase-gui", summary="Qt6 GUI platform plugins", anatomy=anatomy
    )
    assert decision.parent_pillar == "pillar_libs"
    assert decision.primary_category == "gui_toolkits"
    assert decision.flags["is_gui_toolkit"] is True
    assert decision.flags["is_media_plugin"] is False


def test_plasma_desktop_classified_as_desktop_shell_not_browser():
    """
    Validates that plasma-desktop is routed to desktop_addons under pillar_system,
    Firefox stays in desktop_internet without being hijacked by GNOME search providers,
    and Kamera resolves to system_settings.
    """
    # 1. plasma-desktop -> desktop_addons (Pillar 4: System Architecture)
    raw_dirs = [
        "/usr/bin",
        "/usr/share/applications",
        "/usr/share/plasma/shells/org.kde.plasma.desktop",
    ]
    raw_basenames = ["knetattach", "org.kde.knetattach.desktop"]
    anatomy = PackagePhysicalAnatomy.from_manifest_data(raw_dirs, [], raw_basenames)

    decision = ProductionTaxonomyEngine.classify(
        name="plasma-desktop",
        summary="KDE Plasma Desktop shell",
        anatomy=anatomy,
        desktop_entry_files=["org.kde.knetattach.desktop"],
    )
    assert decision.parent_pillar == "pillar_system"
    assert decision.primary_category == "desktop_addons"
    assert decision.flags["is_desktop_addon"] is True
    assert decision.flags["is_desktop_app"] is False

    # 2. firefox -> desktop_internet (Must NOT be hijacked by GNOME search-providers path)
    ff_dirs = [
        "/usr/bin",
        "/usr/share/applications",
        "/usr/share/gnome-shell/search-providers",
    ]
    ff_basenames = ["firefox", "firefox.desktop", "firefox-search-provider.ini"]
    ff_anatomy = PackagePhysicalAnatomy.from_manifest_data(ff_dirs, [], ff_basenames)

    appstream = AppStreamCatalog(load_catalog=False)
    appstream.desktop_packages.add("firefox")
    appstream.pkg_xdg_categories["firefox"] = {"network", "webbrowser"}

    ff_decision = ProductionTaxonomyEngine.classify(
        name="firefox",
        summary="Mozilla Firefox Web Browser",
        anatomy=ff_anatomy,
        desktop_entry_files=["firefox.desktop"],
        appstream=appstream,
    )
    assert ff_decision.parent_pillar == "pillar_apps"
    assert ff_decision.primary_category == "user_apps"
    assert ff_decision.sub_category == "desktop_internet"
    assert ff_decision.flags["is_desktop_app"] is True
    assert ff_decision.flags["is_desktop_addon"] is False

    # 3. kamera -> system_settings (KDE camera settings module in System Settings)
    kamera_decision = ProductionTaxonomyEngine.classify(
        name="kamera",
        summary="Digital camera support for KDE",
        anatomy=PackagePhysicalAnatomy(has_desktop_file=True),
    )
    assert kamera_decision.parent_pillar == "pillar_apps"
    assert kamera_decision.primary_category == "system_settings"
    assert kamera_decision.sub_category == "system_settings"
    assert kamera_decision.flags["is_system_settings"] is True
    assert kamera_decision.flags["is_desktop_addon"] is False


def test_proxy_model_refresh_filter_and_scoped_filter_change(
    qapp, sample_packages, monkeypatch
):
    from PyQt6.QtCore import QSortFilterProxyModel

    model = DependencyTreeModel()
    model.set_packages(sample_packages)
    proxy = PackageFilterProxyModel()
    proxy.setSourceModel(model)

    proxy.set_category_filter("orphans")
    assert proxy.rowCount() == 0

    # Simulate an in-place package metadata refresh without resetting the model.
    sample_packages[0].is_orphan = True
    proxy.refresh_filter()
    assert proxy.rowCount() == 1
    assert (
        proxy.index(0, 0).data(Qt.ItemDataRole.DisplayRole) == sample_packages[0].name
    )

    if hasattr(QSortFilterProxyModel, "Direction"):
        events: list[object] = []
        orig_begin = QSortFilterProxyModel.beginFilterChange
        orig_end = QSortFilterProxyModel.endFilterChange

        def record_begin(self):
            events.append("begin")
            return orig_begin(self)

        def record_end(self, direction=QSortFilterProxyModel.Direction.Both):
            events.append(("end", direction))
            return orig_end(self, direction)

        monkeypatch.setattr(QSortFilterProxyModel, "beginFilterChange", record_begin)
        monkeypatch.setattr(QSortFilterProxyModel, "endFilterChange", record_end)
        monkeypatch.setattr(
            proxy,
            "invalidateFilter",
            lambda: (_ for _ in ()).throw(
                AssertionError("invalidateFilter() should not be called on Qt >= 6.10")
            ),
        )

        proxy.set_category_filter("all")
        proxy.set_search_query("htop")
        proxy.refresh_filter()

        rows = QSortFilterProxyModel.Direction.Rows
        assert events == [
            "begin",
            ("end", rows),
            "begin",
            ("end", rows),
            "begin",
            ("end", rows),
        ]
        assert proxy.rowCount() == 1
        assert proxy.index(0, 0).data(Qt.ItemDataRole.DisplayRole) == "htop"


def test_proxy_model_falls_back_to_invalidate_filter_before_qt_610(
    qapp, sample_packages, monkeypatch
):
    from PyQt6.QtCore import QSortFilterProxyModel

    model = DependencyTreeModel()
    model.set_packages(sample_packages)
    proxy = PackageFilterProxyModel()
    proxy.setSourceModel(model)

    monkeypatch.delattr(QSortFilterProxyModel, "Direction", raising=False)
    monkeypatch.delattr(QSortFilterProxyModel, "beginFilterChange", raising=False)

    calls: list[str] = []
    orig_invalidate = QSortFilterProxyModel.invalidateFilter

    def record_invalidate(self):
        calls.append("invalidateFilter")
        return orig_invalidate(self)

    monkeypatch.setattr(QSortFilterProxyModel, "invalidateFilter", record_invalidate)

    proxy.set_category_filter("all")
    proxy.set_search_query("firefox")
    proxy.refresh_filter()

    assert calls == ["invalidateFilter", "invalidateFilter", "invalidateFilter"]
    assert proxy.rowCount() == 1
    assert proxy.index(0, 0).data(Qt.ItemDataRole.DisplayRole) == "firefox"


def test_proxy_search_scope_toggle_and_explicit_category_helper(qapp, sample_packages):
    """Explicit scope toggling lets searches stay within a regular category or expand."""
    model = DependencyTreeModel()
    model.set_packages(sample_packages)
    proxy = PackageFilterProxyModel()
    proxy.setSourceModel(model)

    proxy.set_category_filter("user_apps")
    assert proxy.effective_search_scope_all() is False

    # Default global scope expands queries across regular categories.
    proxy.set_search_query("htop")
    assert proxy.search_all_packages is True
    assert proxy.effective_search_scope_all() is True
    assert proxy.rowCount() == 1
    assert proxy.index(0, 0).data(Qt.ItemDataRole.DisplayRole) == "htop"

    # Switching scope to current category restricts results to user_apps.
    proxy.set_search_all_packages(False)
    assert proxy.effective_search_scope_all() is False
    assert proxy.rowCount() == 0

    proxy.set_search_query("firefox")
    assert proxy.rowCount() == 1
    assert proxy.index(0, 0).data(Qt.ItemDataRole.DisplayRole) == "firefox"

    # Dedicated maintenance channels remain scoped even when search_all_packages is True.
    proxy.set_search_all_packages(True)
    proxy.set_category_filter("updates_available")
    proxy.set_search_query("htop")
    assert proxy.effective_search_scope_all() is False
    assert proxy.rowCount() == 0

    proxy.set_search_query("firefox")
    assert proxy.rowCount() == 1

    assert query_has_explicit_category_filter("cat:cli_general") is True
    assert query_has_explicit_category_filter("pillar:apps firefox") is True
    assert query_has_explicit_category_filter("cat:") is False
    assert query_has_explicit_category_filter("status:update") is False


def test_hardware_security_and_desktop_science_classification_guards() -> None:
    empty_appstream = AppStreamCatalog(load_catalog=False)
    empty_comps = FedoraCompsCatalog(load_comps=False)

    for devel_name in ("libdrm-devel", "alsa-lib-devel", "pam-devel"):
        decision = ProductionTaxonomyEngine.classify(
            devel_name, appstream=empty_appstream, comps=empty_comps
        )
        assert decision.primary_category == "devel", devel_name

    for cli_name in ("alsa-utils", "pamixer"):
        decision = ProductionTaxonomyEngine.classify(
            cli_name,
            anatomy=PackagePhysicalAnatomy(has_binaries=True, has_user_bin=True),
            appstream=empty_appstream,
            comps=empty_comps,
        )
        assert decision.primary_category == "cli_tools", cli_name

    assert (
        ProductionTaxonomyEngine.classify(
            "auditwheel",
            anatomy=PackagePhysicalAnatomy.from_file_paths(
                ["/usr/bin/auditwheel"],
                ["python3.13dist(auditwheel)"],
                file_modes=[0o100755],
            ),
            appstream=empty_appstream,
            comps=empty_comps,
        ).primary_category
        == "cli_tools"
    )
    assert (
        ProductionTaxonomyEngine.classify(
            "pamela",
            anatomy=PackagePhysicalAnatomy.from_manifest_data(
                ["/usr/lib/python3.13/site-packages"], ["python3.13dist(pamela)"]
            ),
            appstream=empty_appstream,
            comps=empty_comps,
        ).primary_category
        == "python_pkgs"
    )
    assert (
        ProductionTaxonomyEngine.classify(
            "pam_wrapper",
            anatomy=PackagePhysicalAnatomy.from_manifest_data(
                ["/usr/lib64"], ["libpam_wrapper.so.0()(64bit)"]
            ),
            appstream=empty_appstream,
            comps=empty_comps,
        ).primary_category
        == "c_libs"
    )
    assert (
        ProductionTaxonomyEngine.classify(
            "python3-audit",
            anatomy=PackagePhysicalAnatomy.from_manifest_data(
                ["/usr/lib64/python3.13/site-packages"], ["python3.13dist(audit)"]
            ),
            appstream=empty_appstream,
            comps=empty_comps,
        ).primary_category
        == "python_pkgs"
    )

    sci_appstream = AppStreamCatalog(load_catalog=False)
    sci_appstream.desktop_packages.add("stellarium")
    sci_appstream.pkg_xdg_categories["stellarium"] = {"science", "astronomy"}
    sci_decision = ProductionTaxonomyEngine.classify(
        "stellarium",
        anatomy=PackagePhysicalAnatomy(has_desktop_file=True),
        appstream=sci_appstream,
        comps=empty_comps,
    )
    assert sci_decision.primary_category == "user_apps"
    assert sci_decision.sub_category == "desktop_science"


def test_type_lib_filter_matches_all_library_roles_and_excludes_c_lib_strictness(
    qapp, sample_packages
):
    from dendro.core.models import DependencyTreeModel, PackageFilterProxyModel
    from dendro.core.package_taxonomy_policies import DEFAULT_SYSTEM_ROOT_PILLARS

    assert "flatpak" not in DEFAULT_SYSTEM_ROOT_PILLARS
    assert "desktop-file-utils" not in DEFAULT_SYSTEM_ROOT_PILLARS

    model = DependencyTreeModel()
    proxy = PackageFilterProxyModel()
    proxy.setSourceModel(model)

    devel_pkg = PackageInfo(
        name="gtk4-devel",
        version="4.16.0",
        release="1.fc44",
        arch="x86_64",
        summary="Development headers for GTK 4",
        size_bytes=1024,
        state=PackageState.INSTALLED,
        parent_pillar="pillar_libs",
        primary_category="devel",
        sub_category="devel",
        is_devel=True,
        is_library=True,
        is_c_lib=False,
    )
    c_lib_pkg = next(pkg for pkg in sample_packages if pkg.name == "libpng")
    c_lib_pkg.is_library = True
    toolkit_pkg = next(pkg for pkg in sample_packages if pkg.name == "python3-tkinter")
    toolkit_pkg.is_library = True
    app_pkg = next(pkg for pkg in sample_packages if pkg.name == "firefox")

    model.set_packages([devel_pkg, c_lib_pkg, toolkit_pkg, app_pkg])

    proxy.set_search_query("type:lib")
    assert {proxy.index(row, 0).data() for row in range(proxy.rowCount())} == {
        "gtk4-devel",
        "libpng",
        "python3-tkinter",
    }

    proxy.set_search_query("type:library")
    assert {proxy.index(row, 0).data() for row in range(proxy.rowCount())} == {
        "gtk4-devel",
        "libpng",
        "python3-tkinter",
    }

    proxy.set_search_query("type:c_lib")
    assert {proxy.index(row, 0).data() for row in range(proxy.rowCount())} == {"libpng"}


def test_metadata_singletons_support_consistent_reset() -> None:
    from dendro.core.package_metadata import SystemDesktopIndex

    AppStreamCatalog.reset_instance()
    FedoraCompsCatalog.reset_instance()
    SystemDesktopIndex.reset_instance()
    assert AppStreamCatalog._instance is None
    assert FedoraCompsCatalog._instance is None
    assert SystemDesktopIndex._instance is None
