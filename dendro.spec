# Run the test suite and metadata validators by default; allow packagers to
# bootstrap without check-only dependencies via ``--without check``.
%bcond check 1

Name:           dendro
Version:        2.29.0
Release:        2%{?dist}
Summary:        Fedora DNF5 daemon package manager and dependency inspector

License:        GPL-3.0-or-later
URL:            https://github.com/xyasharx/Dendro
Source0:        %{url}/archive/refs/tags/v%{version}.tar.gz#/%{name}-%{version}.tar.gz

BuildArch:      noarch

BuildRequires:  bash-completion
BuildRequires:  desktop-file-utils
BuildRequires:  pyproject-rpm-macros
BuildRequires:  python3-defusedxml
BuildRequires:  python3-devel
BuildRequires:  python3-gobject
BuildRequires:  python3-jeepney >= 0.9.0
BuildRequires:  python3-pip
# Qt stack under test, as reported by the CI containers: Fedora 44 ships PyQt6
# 6.11.0 with qt6-qtbase 6.11.3 and Fedora 45 ships PyQt6 6.12.1 with
# qt6-qtbase 6.12.1, while the AppImage pins PyQt6 6.12.2 against PyQt6-Qt6
# 6.12.1. The floor below is the oldest PyQt6 the code supports; newer Qt hints
# are probed at runtime, never assumed: QStyleHints.setColorScheme (6.8),
# QAccessibleHints.contrastPreference (6.10) and motionPreference (6.12).
BuildRequires:  python3-pyqt6-base >= 6.6.0
# The native header reader targets the RPM 6 format: v6 packages store 64-bit
# per-file and payload sizes only (RPMTAG_LONGFILESIZES / RPMTAG_LONGSIZE) and
# keep their OpenPGP signatures in RPMTAG_OPENPGP, a tag the bindings gained in
# rpm 6.0. Fedora 44 ships rpm 6.0.1 and Fedora 45 ships rpm 6.1.0, so the floor
# resolves on every supported release while still rejecting rpm 4.x bindings,
# which would silently report a v6 package as unsigned. python3-rpm provides
# python3dist(rpm) at that same version (python3dist(rpm) = 6.0.1 on Fedora 44),
# so the dist alias carries the floor and names the binding API rather than the
# binary package.
BuildRequires:  python3dist(rpm) >= 6.0
# The backend floor is set by pyproject.toml, not by taste: the PEP 639 license
# metadata (SPDX `license` expression plus `license-files`) needs setuptools 77,
# and 76.1.0 refuses the project with "`project.license` must be valid exactly
# by one definition". Fedora 44 and 45 both ship setuptools 80.10.2, so the
# floor resolves with room to spare while staying below any future release.
# python3-wheel stays because pyproject-rpm-macros builds the wheel through pip,
# even though setuptools has shipped its own bdist_wheel since 70.1.
BuildRequires:  python3-setuptools >= 77
BuildRequires:  python3-wheel
%if %{with check}
BuildRequires:  appstream
# Depend on git-core rather than the full git metapackage (Fedora ChangeToGitCore)
# so tests/test_build_provenance.py runs inside minimal Mock/COPR buildroots.
BuildRequires:  git-core
BuildRequires:  python3-pytest
BuildRequires:  python3-pytest-qt
# tests/test_packaging_ci_tools_c31_hardening.py parses the workflow files and
# skips itself when PyYAML is missing. Declaring it here makes the guard that
# verifies SHA-pinned actions, timeouts and concurrency actually run in the
# buildroot instead of silently skipping.
BuildRequires:  python3-pyyaml
%endif

# The application is an unprivileged D-Bus client.  dnf5daemon-server owns
# package-manager authority and invokes Polkit for privileged operations.
# 5.4.10.0 is both the API and the security floor:
#   * API the client calls: comps translated_name/translated_description
#     (5.4.0), Offline.schedule_for_next_boot (5.4.2), History.list (5.4.3) and
#     list_fd failures reported through write_to_fd_finished (5.4.8).
#   * daemon fixes that no client can work around: CVE-2026-3836 (crash on an
#     invalid session locale, 5.4.1), CVE-2026-111253 (session sender ownership,
#     5.4.7), and CVE-2026-144748 / CVE-2026-144981 (offline transaction staging
#     must be authorized and must keep OpenPGP checks enabled, 5.4.10).
# The *_with_options fallbacks stay in the client because the AppImage and the
# Flatpak talk to whatever daemon the host runs, which RPM metadata cannot pin.
# PyQt6, defusedxml, and jeepney requirements are generated automatically from
# pyproject.toml metadata during %%pyproject_install.
Requires:       dnf5daemon-server >= 5.4.10.0
Requires:       dnf5daemon-server-polkit
Requires:       polkit
Requires:       ca-certificates
Requires:       hicolor-icon-theme
Requires:       python3dist(libdnf5)
Requires:       python3dist(pygobject)
# rpm's Python bindings are versioned with librpm, and python3-rpm publishes
# that version through python3dist(rpm) (see the rpm 6 rationale above the
# BuildRequires). Naming the dist alias follows Fedora's Python dependency
# guideline and matches the other Python requirements in this spec, and it keeps
# rpmlint's python-leftover-require heuristic quiet: `rpm` cannot appear in
# PyPI metadata, so a manual `python3-rpm` require looks like a leftover. The
# AppImage and Flatpak surfaces ship no bindings at all and fall back to the
# host `rpm` CLI, so this floor only constrains the Fedora package.
Requires:       python3dist(rpm) >= 6.0
# Hindi ships as a translated locale. Without a Devanagari-capable font the UI
# renders placeholder boxes on installations that omit desktop fonts (minimal
# spins, containers, and the Flatpak runtime). Fedora's default font package
# pulls this in; naming it here keeps the translated locale usable on its own.
Recommends:     google-noto-sans-devanagari-fonts
Recommends:     bash-completion
# On GNOME Wayland, Mutter provides no server-side window decorations, so Qt
# selects a client-side decoration plugin. On Fedora 44+ (Qt 6.10+),
# python3-pyqt6-base pulls qt6-qtbase-gui with Qt's fallback "bradient" plugin,
# whose title bar ignores double-clicks; the Adwaita plugin lives in
# qt6-qtwayland-adwaita-decoration and only supplements (qt6-qtbase and
# gnome-shell), so containers such as Toolbox omit it unless declared here.
Recommends:     qt6-qtwayland-adwaita-decoration
# libappstream's GObject-Introspection typelib (AppStream-1.0.typelib) and the
# swcatalog pool cache live in the `appstream` package, which nothing else in
# this dependency chain pulls in (libdnf5 does not depend on it). Without it
# Dendro silently falls back to its pure-Python AppStream parser: correct, but
# slower and unable to use libappstream's cache and icon refinement. It stays a
# weak dependency because the Python parser is a complete fallback for minimal,
# Container, AppImage, and Flatpak surfaces that cannot install it.
Recommends:     appstream
# `dendro/core/metadata_codecs.py` imports PyYAML inside `suppress(ImportError)`
# and falls back to its own bounded DEP-11 YAML reader, so PyYAML only improves
# fidelity and speed and stays a weak dependency. Zstandard needs no package at
# all: Fedora 44 and 45 run Python 3.14/3.15, whose standard library provides
# `compression.zstd` (PEP 784), and the module also falls back to `backports.zstd`,
# the `zstandard` wheel, or a bounded `zstd` CLI call.
Recommends:     python3dist(pyyaml)
# The daemon package does not pull the dnf5 CLI (it depends on libdnf5 and
# libdnf5-cli only), while `dendro/core/restart_awareness.py` shells out to
# `/usr/bin/dnf5 needs-restarting` for the optional read-only reboot and service
# hints. Every probe is best-effort and disappears when the binary is missing,
# so the CLI is a weak dependency: install it and the hints work, omit it and
# nothing else changes.
Recommends:     dnf5
# Flatpak is deliberately not a declared dependency: it is an optional feature,
# every Fedora desktop edition already installs it, and RPM metadata cannot pin
# the version Dendro actually talks to. Dendro reads `flatpak --version` instead,
# because Fedora 45 ships flatpak-1.19.0^really1.18.6 (1.18.6 code under a 1.19.0
# EVR). Flatpak < 1.16.4 is refused and < 1.18.6 gets a notice: 1.18.4 and 1.18.6
# fixed CVE-2026-97023…97029, CVE-2026-133842 (extra-data setuid escape) and
# CVE-2026-133845 (flatpak-portal fd-passing sandbox escape), and Fedora 44/45
# both ship 1.18.6.

%description
Dendro is an unprivileged PyQt6 package manager for Fedora.

It resolves, reviews, and executes package transactions through Fedora's
system DNF5 daemon. The daemon owns RPM database access and uses Polkit
for authorization. Dendro never runs DNF5 through a generic privileged
shell command. Direct HTTPS repository configuration addition and
repository-file deletion use the installed, argument-validated Dendro
helper because persistent repository-file creation and deletion are not
exposed by the daemon API.

This RPM is supported on Fedora systems running the DNF5 system daemon.
It is not a portable package manager for arbitrary Linux distributions.

%prep
%autosetup -n Dendro-%{version}

%generate_buildrequires
%pyproject_buildrequires

%build
%pyproject_wheel

%install
%pyproject_install
%pyproject_save_files -l dendro

install -Dpm 0644 data/dendro.bash \
    %{buildroot}%{bash_completions_dir}/dendro
install -Dpm 0644 data/dendro.1 \
    %{buildroot}%{_mandir}/man1/dendro.1

install -Dpm 0755 tools/dendro-repo-helper.py \
    %{buildroot}%{_libexecdir}/dendro-repo-helper
%py3_shebang_fix %{buildroot}%{_libexecdir}/dendro-repo-helper

install -Dpm 0755 tools/dendro-versionlock-helper.py \
    %{buildroot}%{_libexecdir}/dendro-versionlock-helper
%py3_shebang_fix %{buildroot}%{_libexecdir}/dendro-versionlock-helper

install -Dpm 0755 tools/dendro-mark-helper.py \
    %{buildroot}%{_libexecdir}/dendro-mark-helper
%py3_shebang_fix %{buildroot}%{_libexecdir}/dendro-mark-helper

install -Dpm 0644 data/org.dendro.policy \
    %{buildroot}%{_datadir}/polkit-1/actions/org.dendro.policy
desktop-file-install \
    --dir=%{buildroot}%{_datadir}/applications \
    data/io.github.xyasharx.Dendro.desktop
install -Dpm 0644 data/io.github.xyasharx.Dendro.metainfo.xml \
    %{buildroot}%{_metainfodir}/io.github.xyasharx.Dendro.metainfo.xml
for size in 128x128 256x256 512x512; do
    install -Dpm 0644 "data/icons/${size}/io.github.xyasharx.Dendro.png" \
        "%{buildroot}%{_datadir}/icons/hicolor/${size}/apps/io.github.xyasharx.Dendro.png"
    install -Dpm 0644 "data/icons/${size}/io.github.xyasharx.Dendro.png" \
        "%{buildroot}%{_datadir}/icons/hicolor/${size}/apps/dendro.png"
done
install -Dpm 0644 io.github.xyasharx.Dendro.svg \
    %{buildroot}%{_datadir}/icons/hicolor/scalable/apps/io.github.xyasharx.Dendro.svg
install -Dpm 0644 io.github.xyasharx.Dendro.svg \
    %{buildroot}%{_datadir}/icons/hicolor/scalable/apps/dendro.svg

# Translation catalogs ship inside the installed dendro package under
# %%{python3_sitelib}/dendro/locales/ via %%pyproject_save_files.
%if %{with check}
%check
bash -n data/dendro.bash

# Keep Qt settings and caches inside the build tree; tests must not read or
# modify the builder user's desktop state.
export QT_QPA_PLATFORM=offscreen
export PYTHONPATH=%{buildroot}%{python3_sitelib}:.
export XDG_CONFIG_HOME=%{_builddir}/dendro-xdg-config
export XDG_CACHE_HOME=%{_builddir}/dendro-xdg-cache
rm -rf "$XDG_CONFIG_HOME" "$XDG_CACHE_HOME"
mkdir -p "$XDG_CONFIG_HOME" "$XDG_CACHE_HOME"
# rpmbuild abstracts %%check into a script and reports only "Bad exit status",
# which names neither the test nor the file. Run one file per process so a Qt
# fault in one file is attributed to that file and the rest still report, then
# fail with the file name in the build log where the CI annotation can find it.
set +e
check_failed=""
for test_file in tests/test_*.py; do
    %{python3} -u -X faulthandler -m pytest -q "$test_file" > "pytest-$(basename "$test_file").log" 2>&1
    file_status=$?
    if [ $file_status -ne 0 ]; then
        check_failed="$check_failed $test_file"
        echo "--- $test_file exited $file_status ---"
        # Keep both Python and native faulthandler frames ("File ..." and
        # "Binary file ..., at <symbol>") so native crashes identify their site.
        grep -E "^(FAILED|ERROR)|^E   |Traceback|^Fatal Python error|^Current thread|^Thread 0x|^  Binary file|^  File |^       [A-Za-z_]" \
            "pytest-$(basename "$test_file").log" | head -50
        tail -25 "pytest-$(basename "$test_file").log"
    fi
done
set -e
if [ -n "$check_failed" ]; then
    echo "--- test files that failed:$check_failed ---"
    exit 1
fi

# Validate the exact files that will be packaged. Do not suppress validation
# failures: launcher and AppStream metadata are part of the runtime contract.
desktop-file-validate %{buildroot}%{_datadir}/applications/io.github.xyasharx.Dendro.desktop
appstreamcli validate --no-net %{buildroot}%{_metainfodir}/io.github.xyasharx.Dendro.metainfo.xml
%{python3} -c 'import defusedxml.ElementTree as ET; ET.parse("%{buildroot}%{_datadir}/polkit-1/actions/org.dendro.policy")'
%endif

%files -f %{pyproject_files}
%doc README.md
%{_bindir}/dendro
%{bash_completions_dir}/dendro
%{_mandir}/man1/dendro.1*
%{_libexecdir}/dendro-repo-helper
%{_libexecdir}/dendro-versionlock-helper
%{_libexecdir}/dendro-mark-helper
%{_datadir}/polkit-1/actions/org.dendro.policy
%{_datadir}/applications/io.github.xyasharx.Dendro.desktop
%{_metainfodir}/io.github.xyasharx.Dendro.metainfo.xml
%{_datadir}/icons/hicolor/128x128/apps/io.github.xyasharx.Dendro.png
%{_datadir}/icons/hicolor/128x128/apps/dendro.png
%{_datadir}/icons/hicolor/256x256/apps/io.github.xyasharx.Dendro.png
%{_datadir}/icons/hicolor/256x256/apps/dendro.png
%{_datadir}/icons/hicolor/512x512/apps/io.github.xyasharx.Dendro.png
%{_datadir}/icons/hicolor/512x512/apps/dendro.png
%{_datadir}/icons/hicolor/scalable/apps/io.github.xyasharx.Dendro.svg
%{_datadir}/icons/hicolor/scalable/apps/dendro.svg

%changelog
* Mon Dec 28 2026 Dendro maintainers <yashar@duck.com> - 2.29.0-1
- Raise the dnf5daemon-server floor to 5.4.10.0, which is both the API floor (comps translated_name/description in 5.4.0, Offline.schedule_for_next_boot in 5.4.2, History.list in 5.4.3, list_fd failures reported through write_to_fd_finished in 5.4.8) and the security floor (CVE-2026-3836, CVE-2026-111253, CVE-2026-144748, CVE-2026-144981): offline transaction staging must be authorized and keep OpenPGP checks enabled.
- Require python3dist(rpm) >= 6.0 and read RPM 6 v6 headers safely: v6 packages store 64-bit per-file and payload sizes only (RPMTAG_LONGFILESIZES/LONGSIZE) and keep OpenPGP signatures in RPMTAG_OPENPGP (a tag gained in rpm 6.0), so the 32-bit SIZE/FILESIZES tags and unsigned-v6 reporting are avoided.
- Pin text decoding to UTF-8 everywhere (subprocess, open, os.fdopen, journalctl readers) with errors="replace", and lock XML parsing to defusedxml defaults so entity expansion and external entities stay blocked.
- Gate the Flatpak `list --bytes` flag on the probed `flatpak --version` (EXACT_BYTES_MIN_VERSION 1.19.1) and record 1.18.6 as the recommended/security floor (CVE-2026-97023…97029, CVE-2026-133842, CVE-2026-133845); the AppImage and Flatpak surfaces still fall back to the host `rpm` CLI.
- Rebuild the AppImage on a stripped CPython 3.15.3 install_only runtime (drops ~39 MB from the download) and pin PyQt6 6.12.2 with sip 13.13.2; the Flatpak BaseApp runtime/sdk/base-version move together to 6.11 and document the per-surface Qt stack.
- Pin the build backend floor at setuptools>=77 for PEP 639 SPDX license metadata, document the PyQt6 6.12.1 pyqtSignal stub workaround for mypy, and add PyYAML to check-time BuildRequires so the workflow-contract guard runs in the buildroot.
- Document and regression-test the jeepney 0.9.0 workarounds (stop-pipe leak per DBusConnection and the MessageFilters close-during-iteration race), and add runtime/static contracts covering the AppStream/Gio, RPM 6, XML, D-Bus/DNF5, Flatpak, AppImage, CI workflow, and build-requirement surfaces.

* Wed Dec 16 2026 Dendro maintainers <yashar@duck.com> - 2.28.0-2
- Declare BuildRequires: git-core (per Fedora's ChangeToGitCore guideline) so tests/test_build_provenance.py runs inside minimal Mock/COPR buildroots where git is not preinstalled.
- Gate check-only BuildRequires and %%check behind modern RPM %%bcond check 1 (enabled by default).
- Retain Python and native faulthandler stack frames when reporting failed %%check test files.

* Wed Dec 16 2026 Dendro maintainers <yashar@duck.com> - 2.28.0-1
- Add offline HiDPI app icons and package logos across the main package tree, inspector, local RPM dialog, Flatpak inventory/remotes (viewport-lazy), and AppImage manager/metadata views, decoded asynchronously from local AppStream 1.0/DEP-11 (cache v4), .desktop, XDG icon theme, Flatpak cache, and optional non-executing unsquashfs AppImage sources with bundled category-glyph fallbacks.
- Keep the newest remote search candidate per (name, arch, repository) and pin queued installs on concrete remote candidate rows to that candidate's NEVRA and repository.
- Add preview-only system manifest import and comparison (JSON/TOML) against the current host with optional read-only availability checks and explicit handoff into the standard reviewable DNF5 transaction plan.
- Add richer offline transaction recovery diagnostics (distinguishing scheduled, pre-staged, interrupted, and invalidated states plus prior-attempt journal logs) and pre-stage release-upgrade readiness safeguards (host, network, disk-space, and third-party repository checks).
- Add read-only native-workflow guidance for constrained hosts (Atomic/OSTree, composefs bootc, read-only /usr, and unbooted containers) and a read-only CLI (diagnostics, manifest export, repos, search, updates, and list).
- Fix dendro-mark-helper to compare against libdnf5.base.Transaction.TransactionRunResult_SUCCESS, enforce owner-only (0700) permissions on installed AppImages, download upstream Source0 in COPR SRPM builds, update pinned AppImage/CI CPython to 3.15.3, and harden workflows, permissions, and PyQt6 missing-vs-broken import checks.
- Complete a full 33-component codebase audit and hardening sweep across core modules, D-Bus/DNF5/Flatpak/AppImage backends (including Flatpak session-bus/system-bus socket parity), UI lifecycle/dialogs/theming, CLI/man/completion, packaging, landing-site CSP/docs, and test suite hygiene.

* Thu Dec 10 2026 Dendro maintainers <yashar@duck.com> - 2.27.0-2
- Remove obsolete gtk-update-icon-cache, hicolor touch, and update-desktop-database scriptlets; modern Fedora file triggers handle icon and desktop database cache updates.
- Use the canonical python3dist(libdnf5) runtime dependency name.

* Thu Dec 10 2026 Dendro maintainers <yashar@duck.com> - 2.27.0-1
- Refresh dark/light surfaces, radii, borders, and accent/progress styling for a more modern Qt UI while preserving high-contrast accessibility themes.
- Add reduced-motion-aware micro-transitions for transaction drawer, offline/restart banners, and inspector reveals, and show an explicit loading state before package catalog load completes.
- Polish header/sidebar spacing and empty/loading-state hierarchy, and fix Flatpak companion inventory columns to fit readable widths on first show.
- Harden Flatpak manager cancellation, action failure messages, long-running action controls, stale-refresh cleanup, and worker-start error recovery.
- Harden AppImage manager safety and UX with fail-loud internal settings imports, durable atomic writes, collision-safe local installs, safer removal ordering, drag-and-drop import, Open Folder, and Copy Path actions.
- Narrow optional/runtime import fallbacks so missing dependencies are distinguished from broken installed or in-project imports across startup, D-Bus relay, rpm bindings, QtDBus, and Comps catalog paths.

* Wed Dec 09 2026 Dendro maintainers <yashar@duck.com> - 2.26.1-1
- Add optional GitHub Personal Access Token support, ETag 304 revalidation, live /rate_limit quota checks, and rate-limit countdown banners to the AppImage Companion Manager across all 7 locales.
- Harden desktop Secret Service PAT storage using jeepney.bus_messages AddMatch/RemoveMatch, ReadAlias("default")/CreateCollection, unlock-before-delete, and prompt timeout dismissal, with a 0600 file fallback.
- Load installed hicolor PNG/SVG files directly in resolve_application_icon() before QIcon.fromTheme() so system trays and windows receive fresh pixmaps instead of stale cached theme icons.
- Switch desktop entry Icon= to dendro (installing dendro.{png,svg} alongside io.github.xyasharx.Dendro.{png,svg}) to bypass legacy launcher/taskbar icon caches and user overrides for upgrading users.
- Add RPM %%posttrans/%%postun hicolor mtime/cache refresh and one-time per-version KDE KIconLoader session D-Bus refresh via jeepney.

* Wed Dec 09 2026 Dendro maintainers <yashar@duck.com> - 2.26.0-1
- Add isolated user-space AppImage Companion Manager with pure-Python ELF/SquashFS/DwarFS/AppManager/appman metadata inspection, verified HTTPS .zsync and GitHub Releases updates, pre-release channel control, custom update URLs, and .desktop launcher integration.
- Declutter the header toolbar by grouping secondary tools into Packages and System dropdown menus while keeping everyday workbench actions on a single row.
- Upgrade package classification with a multi-signal role scorer, two-pass SOURCERPM sibling graph, improved FHS/symlink/ghost signals, and scoped Comps/AppStream metadata.
- Align DNF5 5.4.9.0 repo_ids (upgrade/distro-sync), interactive list_fd, Advisory.list filters, daemon-first History.list diffs, and Flatpak 1.18.6+/1.19+ exact-byte listings.
- Refresh the Dendro brand icon across app, packaging, and website assets, prioritize checkout/bundle icons over stale host themes, fix tree disclosure chevrons, harden dialog worker shutdown and shared HTTPS helpers, and update Python 3.15.2 / TZ-aware UTC handling.

* Sun Dec 06 2026 Dendro maintainers <yashar@duck.com> - 2.25.0-1
- Add DNF5 versionlock management (/etc/dnf/versionlock.toml via constrained Polkit helper), read-only RPM config drift (.rpmnew/.rpmsave) scanning and unified diffing, and DNF5 install-reason marking (user/dependency/weak via libdnf5).
- Add multi-repository and multi-version install selection, transaction notes/comments, granular cache cleanup controls, running-kernel-safe kernel cleanup, and optional close-to-tray behavior.
- Add Flatpak update masks, systemd journal history, and verification/repair dialogs, unify HIG design tokens and dialog/widget layouts, nest system_settings under user_apps in the sidebar, and fix comps daemon client cleanup and UTC RPM changelog dates.

* Fri Dec 04 2026 Dendro maintainers <yashar@duck.com> - 2.24.0-1
- Improve package taxonomy evidence and provenance, preserve searchable desktop categories, handle ambiguous classifications conservatively, and add labelled-corpus evaluation tools without claiming a reviewed accuracy benchmark.
- Clarify removal review guidance, improve GNOME system theme detection and Fedora upgrade support presentation, and limit daemon sessions while batching RPM dependency lookups.
- Move the supported Fedora baseline to 44 and align CI, documentation, packaging metadata, and static-check diagnostics.

* Tue Dec 01 2026 Dendro maintainers <yashar@duck.com> - 2.23.0-1
- Migrate system D-Bus transports (dnf5daemon, rpm-ostree, and systemd-logind) to unified pure-Python jeepney wire communication and consume structured Goal.get_transaction_problems() solver diagnostics to prevent non-erasable or protected-package recovery prompts.
- Display the currently installed Fedora OS end-of-support date and lifecycle status (os-release SUPPORT_END with Bodhi eol/archived fallback) inside the OS Upgrade wizard, filter and paginate Bodhi releases cleanly, keep N+2 and Rawhide upgrade targets steady across discovery and Refresh, and preserve user selection.
- Modularize oversized core and UI subsystems into focused modules, ship message catalogs inside dendro/locales/ via setuptools package-data, replace Qt signal-closure cycles and parented worker pools with cooperative WorkerScope lifecycle management, and enforce repo-wide mypy and bandit checks in CI.
- Repair Flatpak CancellableRunner progress hooks, expand Flatpak 1.19.x progress/byte/cached remote-ls and permissions support (host-root, conditional rules, USB/accessibility/subsystem policies), align Requires: dnf5daemon-server >= 5.2.17 with unified *_with_options fallbacks, support RPM 6 LONGFILESIZES and OpenPGP v6 fingerprint verification, and polish inspector alignment, vertical accordion chevron, and full-width segmented pill tabs.

* Sat Nov 28 2026 Dendro maintainers <yashar@duck.com> - 2.22.0-1
- Add full org.rpm.dnf.v0.Offline lifecycle management (download-only staging, scheduling, clean/cancel, finish actions, and confirmation-gated systemd-logind reboot control), guided Fedora release upgrade assistant, and post-update reboot, desktop-session, and systemd service impact awareness.
- Add browsable Fedora Comps software groups, per-package reinstall/downgrade/distro-sync, security advisory remediation links, rich transaction history diffs with reverse plans, inspector Capabilities tab, multi-hop dependency graph, batch queue actions, direct .rpm opening, and COPR owner/project shorthand.
- Add Flatpak unused runtime cleanup, remotes browser/installer, and application permissions manager, plus scheduled metered-network-aware background update checks and sanitized JSON/TOML/Kickstart reproducible system manifest export.
- Deepen taxonomy and startup metadata precision with AppStream 1.0 & DEP-11 YAML catalogs, zchunk/zstd Comps parsing, DNF5 Group D-Bus queries, XDG Desktop Entry 1.5 matching, and indexed capability lookups.
- Refresh UI ergonomics and accessibility: uniform tree rows, seamless branch gutters, virtual file manifest, segmented pill tabs, tonal surface elevation, high-contrast modes, collapsible inspector metadata, XFCE/portal-less dark theme detection, search scope chip, and Qt 6.10+ focus/a11y fixes.
* Thu Nov 26 2026 Dendro maintainers <yashar@duck.com> - 2.21.1-1
- Move Dendro's Python package under the dedicated dendro namespace instead of installing generic top-level modules into global site-packages, and switch dendro.spec to %%pyproject_buildrequires and %%pyproject_save_files -l dendro.
- Add Requires: hicolor-icon-theme, install the full 128/256/512/scalable icon set, own %%{_datadir}/dendro/, use desktop-file-install and %%py3_shebang_fix, ship dendro(1) manual page, align .copr/Makefile tarball naming with Source0, and install git-core in .copr/Makefile so COPR SRPM builds preserve .gitattributes and git export-subst source provenance.
* Wed Nov 25 2026 Dendro maintainers <yashar@duck.com> - 2.21.0-1
- Fit the main window inside the desktop's available workarea, wrap the inspector inside scroll areas, and introduce a responsive wrapping header with empty-space double-click maximize so half-screen tiling and non-fullscreen windows no longer clip or overflow.
- Recommend qt6-qtwayland-adwaita-decoration for GNOME Wayland client-side decorations and enable Wayland/decoration diagnostics under -d.
- Streamline DNF5 daemon queries with Rpm.list_fd upgrade scanning, 64-bit History.list limit marshalling (defaulting newest first), primary-bus signing-key confirmation, interactive Polkit offline staging with decoded TransactionError hints, and private D-Bus connection cleanup.
- Add a PyGObject Gio transport for read-only rpm-ostree status queries alongside hardened type-checked QDBus demarshalling, plus native composefs bootc read-only host guards across host detection and the repository helper.
- Add Fedora 45 /usr/share/dnf5 and override repository path awareness, package-owned repository deletion guidance, and RPM 6 64-bit size and OpenPGP v6 header flag readiness.
- Stabilize rpm -V verification under C locale with unreadable-file reporting, isolate AppImage host environment variables for desktop URL handoffs, validate and URL-encode advisory links, scope Space shortcuts to the package tree, and scale dialog titles and pill badges with desktop fonts.
- Complete live retranslation across the header, inspector, and CLDR plural rules, decompose large backend and theme modules, and update the bundled AppImage runtime to Python 3.15.2 and PyQt6 6.12.1.

* Sun Nov 22 2026 Dendro maintainers <yashar@duck.com> - 2.20.0-1
- Rebuild the inspector's file manifest as one card: a single frame, one vertical scrollbar at the card's right edge, and no row ever painted cut in half.
- Make every table's column headers translatable, covering the transaction history, repository manager, Flatpak inventory, and manifest, which had shipped in English in all seven languages.
- Translate the window title without changing the window's identity, translate DNF5 daemon severities, and ask the daemon for the session's language.
- Give every security advisory reference a reachable, translated link, and fix advisory text rendering, link contrast, and markup injection.
- Fix clipped repository status checkboxes, mismatched control heights, unstyled settings tabs, and tables that cut their last row in half.
- Split the main window along testable boundaries, adding theme coordination, window presentation, and daemon locale modules.
- Stop CI from failing during Qt interpreter shutdown rather than on a test.
- Remove the manifest's duplicate scroll synchronisation and row-size copying that caused intermittent segfaults.
* Fri Nov 20 2026 Dendro maintainers <yashar@duck.com> - 2.19.0-1
- Ship the interface in Spanish, Portuguese (Brazil and Portugal), French, German, Hindi, and Russian, switching live without a restart from Preferences.
- Translate every header label and tooltip, including the counted queue, update, and orphan buttons and the search filter reference.
- Keep the window title and the running status message in the selected language.
- Test Fedora 45 alongside 43 and 44.

* Wed Nov 18 2026 Dendro maintainers <yashar@duck.com> - 2.18.0-2
- Keep label sizes in the unit the platform reports, so a pixel-sized application font is no longer guessed larger than the user's setting.
- Tighten the instance metadata card's spacing so it stays compact at a larger font.
- Fix a malformed %%changelog date.

* Tue Nov 17 2026 Dendro maintainers <yashar@duck.com> - 2.18.0-1
- Scale interface text from the user's own font instead of pinning pixel sizes in the stylesheet, so labels grow with the desktop's font setting.
- Measure the metadata field-name gutter from the font it paints in, which had been clipping "Architecture".
- Rename the session queue view to "Transaction Queue", and split the sidebar's bottom views into "Maintenance & Queue" and "Sources & Catalog" with repository sources as a top-level row.
- Enforce the sidebar umbrella-parent hierarchy in taxonomy registry validation, and add theme-aware empty-state guidance to the package tree.
- Answer DNF5 repository signing key prompts instead of letting the daemon stall for five minutes, and ask before trusting a key while showing its fingerprint, identities, and download source.
- Remove six unused interface style rules.

* Tue Nov 17 2026 Dendro maintainers <yashar@duck.com> - 2.17.1-1
- Ask before trusting a repository's OpenPGP signing key with a dialog that shows its fingerprint, signing identities, and download source, instead of declining the key silently when automatic import is off.
- Keep the safe answer the default: the dialog declines on Escape or Enter, and a prompt that cannot be displayed declines rather than trusting an unseen key.
- Only store the "stop asking" choice when the key was actually trusted, and describe the new prompt in Settings.

* Tue Nov 17 2026 Dendro maintainers <yashar@duck.com> - 2.17.0-1
- Add kernel and filesystem host-environment classification for mutable Fedora, Fedora Atomic and OSTree hosts, read-only /usr systems, Flatpak, and unbooted containers.
- Block live DNF5 daemon operations and repository-helper file mutations on Fedora Atomic, OSTree (including unlocked usroverlay), and read-only /usr hosts, and refuse forwarded host system D-Bus access in unbooted containers.
- Add unprivileged read-only org.projectatomic.rpmostree1 deployment and package-provenance inspection, mtime-safe rpm -V --nomtime checks, rpm-ostree Comps catalog indexing, and status:layered, status:override, and status:base search filters.
- Add a host-mode banner, OSTree package provenance labels, and read-only dialog and toolbar states while keeping host Flatpak app management available.

* Tue Nov 17 2026 Dendro maintainers <yashar@duck.com> - 2.16.1-1
- Align repository-helper .repo validation with libdnf5 INI and URL-list parsing to block comma-separated, quoted, indented-continuation, colon-delimited, and mixed-case option bypasses.
- Reject DEL and C1 control characters across repository URLs and configurations, and harden existing repository-ID collision scanning.
- Bound HTTP 30x redirect response bodies, enforce whole-download deadlines across redirects, and strip LD_PRELOAD and LD_AUDIT before launching the repository helper.
- Fix DNF5 daemon Repo.list string-array baseurl handling, Goal.resolve Skipped item parsing, Reason Change labels, and strict boolean/integer D-Bus reply checks.

* Sun Nov 01 2026 Dendro maintainers <yashar@duck.com> - 2.16.0-1
- Add a separate Flatpak window for apps and runtimes, opened from the header. Flatpak packages stay out of the RPM package tree and DNF transactions.
- Update and uninstall apps installed for your user, reporting the version change from before and after each update.
- Update and uninstall system-wide apps through Flatpak's system helper with Polkit prompts; requires Flatpak 1.16.4 or newer.
- Show a progress bar with steps, percentage, speed, and time left during Flatpak updates; add Cancel for system-wide changes.
- Offer unused runtime removal when uninstalling a Flatpak app. Runtime updates and standalone runtime removal are not included.
- Add bundled SVG icons for the header and sidebar, and harden repository-file download, repository helper, and portal integration paths.
- No RPM package-management behaviour changed.

* Fri Oct 30 2026 Dendro maintainers <yashar@duck.com> - 2.15.0-1
- Add manifest-first, evidence-driven RPM classification for installed, remote, local-file, and third-party RPM metadata.
- Add declarative ecosystem evidence, searchable ecosystem facets, system/reference/repository categories, and constrained fallback policies for sparse and support RPMs.
- Classify local RPM inspection headers and safely frame DNF5 remote Provides data; retain explicit conservative DNF4 compatibility.
- Add reproducible taxonomy-coverage auditing and documentation for evidence gaps and ambiguity handling.
- Repair DNF5 History loading through documented JSON output, improve visible error feedback, fix Qt themed-icon fallbacks, and harden malformed transaction-result handling.

* Thu Oct 29 2026 Dendro maintainers <yashar@duck.com> - 2.14.2-1
- Preserve exact RPM identity across multilib, install-only, update, inspection, file-owner, and queued transaction workflows.
- Reject malformed RPM, DNF, and DNF5 data; improve safe command-line fallbacks and visible background-query failure feedback.
- Handle gpg-pubkey database pseudo-packages safely, preserve files with spaces during inspection and verification, and recognize legacy /lib/firmware manifests.
- Show clear feedback when an external web handler is unavailable, and protect the UI from stale asynchronous results.
- Thank Ricky-Tigg for detailed reports, reproduction information, suggested wording, and validation for #43, #44, and #45.

* Tue Oct 27 2026 Dendro maintainers <yashar@duck.com> - 2.14.1-1
- Repair desktop-portal theme synchronization and add explicit Follow System, Light, and Dark appearance choices.
- Restore a Details inspector that was hidden by a saved collapsed splitter layout; improve main-window and About dialog icon handling.
- Classify Steam and similar game launchers as Games when their desktop metadata also declares broad network or file-transfer categories.
- Report labelled Git commit and tree identity for source and packaged builds; improve Bash completion.
- Thank Ricky-Tigg for detailed Fedora, GNOME, Wayland, Qt, packaging, completion, and UI-layout reports and validation.

* Thu Oct 22 2026 Dendro maintainers <yashar@duck.com> - 2.14.0-1
- Add an evidence-aware central package taxonomy with a neutral fallback for packages that lack trustworthy metadata.
- Harden AppStream and Fedora Comps metadata parsing, including multi-package AppStream components and protected XML handling.
- Improve package-removal guidance, sidebar/filter parity, search performance, and taxonomy regression coverage.
- Fix native titlebar and first system light/dark theme synchronization behavior on GNOME Wayland.
- Thank Ricky-Tigg for the detailed theme-regression report and validation feedback.

* Mon Oct 19 2026 Dendro maintainers <yashar@duck.com> - 2.13.0-1
- Support multiple search-filter expressions with context-aware completion,
  complete validation, and updated search guidance.
- Decode supported Zstandard-compressed Fedora Comps metadata before XML parsing.
- Preserve CLI classification for packages such as htop that overlap Fedora's
  Security Lab and System Tools Comps groups.
- Correct missing dependency-provider state, invalidate stale provider cache
  data after completed transactions, and protect DNF search option boundaries.
- Improve native titlebar colour-scheme synchronisation and release validation.

* Sat Oct 17 2026 Dendro maintainers <yashar@duck.com> - 2.12.0-1
- Add bounded direct HTTPS repository-file installation through the constrained
  Polkit helper; validate content, repository IDs, and package-signature policy.
- Keep repository persistence atomic and no-overwrite, without a privileged
  downloader, generic shell bridge, or DNF command execution.
- Bundle the Qt XCB/XKB runtime closure required by the AppImage and verify
  offline graphical startup in release CI.

* Fri Oct 16 2026 Dendro maintainers <yashar@duck.com> - 2.11.0-1
- Route package-changing operations through the Fedora DNF5 system daemon and its Polkit-mediated authority.
- Display and execute one retained daemon-resolved transaction plan rather than a generic privileged DNF command.
- Package the constrained repository-file deletion helper and its Polkit policy.
- Treat malformed and lookalike repository base URLs as non-official origins.
- Declare Python RPM bindings and python3-pip for the build check and %%pyproject_wheel in minimal buildroots.
- Install the source icon assets correctly and validate the complete offscreen test suite and installed metadata during RPM builds.
