# AGENTS.md

Instructions for AI coding agents working in **Dendro** (`io.github.xyasharx.Dendro`), a native PyQt6 graphical package manager and dependency tree explorer for Fedora Linux (Python 3.12+, Fedora 44+, targeting `dnf5daemon-server >= 5.4.10.0`).

This file describes the project as of **2.28.1**. It is not a changelog: it states the
invariants an agent must not break and the commands that prove they hold. When the code
and this file disagree, the code is right and this file is a bug — fix it in the same
change.

---

## 1. Grounding & Discovery Before Editing

- **Inspect live files before assuming layout:** Verify the current contents of `dendro/`, `tests/`, and `.github/workflows/ci.yml` at the start of a task. Newer releases may add modules or CI lint targets beyond older README listings.
- **Check both `.github/workflows/ci.yml` and `README.md`:** `.github/workflows/ci.yml` is the source of truth for required CI gates. Always run the full check suite (or every check covering touched files) before finishing.
- **Keep this file true.** Adding or renaming a module means updating the repository map in
  the same change; adding a CI target means updating the verification section, or rather
  checking that the section still tells an agent to read `.github/workflows/ci.yml` instead of a copy of its
  file list. A stale map is worse than no map, because an agent trusts it and then edits a
  module that no longer exists.
- **Keep user state untouched:** Always isolate `XDG_CONFIG_HOME` and `XDG_CACHE_HOME` in temporary directories when running tests or CLI checks so `~/.cache/dendro/` (capabilities, AppStream, and package-icon caches) and user config are never mutated.
- **Verify external APIs and protocol quirks via live web search & official docs before coding:** Before generating or refactoring code, use live web search and documentation tools to consult current official documentation and confirmed repository examples; never assume submodule paths, method signatures, wire/header formats, or backend quirks from memory, and never introduce deprecated or outdated code, packages, or solutions.
- **Prefer modern, optimized architecture and remove obsolete code:** Prioritize the most modern, idiomatic, up-to-date architecture and optimized code for Dendro's target stack, verify real-world backend/desktop quirks (e.g., KDE vs. GNOME, KeePassXC vs. gnome-keyring), and actively remove inefficient, redundant, dead, or obsolete code.
- **Never mask import or setup errors inside runtime fallbacks:** Gate optional dependencies explicitly (e.g., via `importlib.util.find_spec`) so broken submodule imports fail loudly when the package is installed, reserve fallback paths strictly for runtime unavailability, and add tests asserting installed dependencies import cleanly.
- **Trace every error, timeout, cancellation, and locked/empty state end-to-end:** Audit all return branches, partial/empty responses, user-dismissed prompts, and resource cleanups across backend and UI callers, and write protocol-level tests exercising the full state machine rather than only happy paths and connection failures.
- **Self-audit all modified files before finishing:** Before concluding or opening a PR, review every modified file and caller together for deprecated/outdated patterns, inefficient or obsolete code, missing fields, inconsistent branches, and untested edge cases.

---

## 2. Repository Map

```text
.
├── dendro/                        # Dedicated top-level Python package
│   ├── __init__.py                # Package namespace marker
│   ├── __main__.py                # python3 -m dendro entry point
│   ├── main.py                    # Entry point (GUI startup + CLI dispatch)
│   ├── cli.py                     # Read-only CLI (diagnostics/manifest/repos/search/updates/list)
│   ├── locales/                   # Shipped JSON message catalogs (8 files, package data)
│   ├── core/                      # Domain logic, bindings, D-Bus, models, gates
│   │   ├── appimage_elf.py        # Pure-Python Type-1/2 AppImage ELF, .upd_info & desktop parser
│   │   ├── appimage_inventory.py  # User-space AppImage directory scan, preferences & worker
│   │   ├── appimage_updater.py    # HTTPS .zsync/GitHub update checker, atomic updater & integration
│   │   ├── appimage_workers.py    # QThreadPool workers for AppImage checks, updates & SHA-256 digests
│   │   ├── appstream_catalog.py   # Streaming defusedxml AppStream catalog indexing & query API
│   │   ├── backend.py             # Compatibility facade for RPM/DNF backend symbols
│   │   ├── backend_parsers.py     # Pure parsers for RPM/DNF CLI and daemon outputs
│   │   ├── build_provenance.py    # Git commit/tree ID stamping into _build_info.py
│   │   ├── capability_cache.py    # Thread-safe L1/SQLite WAL capability cache
│   │   ├── classification_audit.py# Corpus coverage & evidence-gap audit engine
│   │   ├── classification_evaluation.py # Labelled corpus accuracy & abstention evaluation
│   │   ├── comps_catalog.py       # Streaming defusedxml Fedora Comps group/category catalog
│   │   ├── config_drift.py        # Read-only %config RPMTAG_FILEFLAGS .rpmnew/.rpmsave scanner & unified diff engine
│   │   ├── daemon_locale.py       # Which D-Bus strings are data and which are prose
│   │   ├── dbus_transport.py      # Pure-Python jeepney system D-Bus transport & FD codec
│   │   ├── desktop_entries.py     # System .desktop index & desktop entry lookup helpers
│   │   ├── dnf5daemon.py          # Typed org.rpm.dnf.v0 D-Bus client & session facade
│   │   ├── dnf5daemon_offline.py  # DNF5 daemon offline update status, finish action & reboot
│   │   ├── dnf5daemon_parsers.py  # D-Bus payload decoders for repos, history, problems & FD JSON
│   │   ├── dnf5daemon_progress.py # DNF5 daemon live signal trackers & FD progress helpers
│   │   ├── dnf5daemon_queries.py  # QThreadPool DNF5 daemon queries for advisories, history & groups
│   │   ├── dnf5daemon_transport.py# org.rpm.dnf.v0 jeepney transport adapter & marshalling
│   │   ├── dnf5daemon_types.py    # Typed DNF5 daemon exceptions, constants & DTOs
│   │   ├── dnf_workers.py         # QThreadPool DNF5 daemon & DNF CLI query workers
│   │   ├── ecosystems.py          # Declarative RPM ecosystem evidence registry
│   │   ├── fedora_releases.py     # Running Fedora release detection & Bodhi/fallback targets
│   │   ├── release_upgrade_readiness.py # Pre-stage release-upgrade safeguards (disk/network/repos/impact)
│   │   ├── flatpak_advanced.py    # Flatpak update masks, systemd journal history & repair workers
│   │   ├── flatpak_cancel.py      # Cancellable subprocess runner
│   │   ├── flatpak_common.py      # Shared Flatpak binary checks, validation & helpers
│   │   ├── flatpak_inventory.py   # App/runtime enumeration & typed entries
│   │   ├── flatpak_maintenance.py # Unused runtime preview/cleanup & update-all workers
│   │   ├── flatpak_permissions.py # Sandbox permissions, per-user overrides & portals
│   │   ├── flatpak_progress.py    # Streaming Flatpak progress parsing
│   │   ├── flatpak_remotes.py     # Remote repo management & remote app install
│   │   ├── flatpak_runtime_removal.py # Runtime removal with dependent-app checks
│   │   ├── flatpak_system_uninstall.py# System-wide uninstall via Flatpak's helper
│   │   ├── flatpak_system_update.py   # System-wide update via Flatpak's helper
│   │   ├── flatpak_uninstall.py   # Per-user uninstall (data-deletion option)
│   │   ├── flatpak_versions.py    # Available-version queries
│   │   ├── github_api.py          # GitHub REST API client, rate-limit tracking, ETag cache & PAT storage
│   │   ├── host_environment.py    # Kernel/VFS host mode & capability policy
│   │   ├── host_support.py        # Read-only native-workflow handoff guidance for constrained hosts
│   │   ├── http_utils.py          # Shared strict-HTTPS redirect handler & bounded stream helpers
│   │   ├── i18n.py                # Locale resolution & message-catalog lookup
│   │   ├── mark_runner.py         # Polkit-authorized pkexec runner for dendro-mark-helper
│   │   ├── metadata_codecs.py     # Bounded zlib/xz/zstd decompression & YAML AppStream codecs
│   │   ├── models.py              # DependencyTreeModel, custom roles & tree nodes
│   │   ├── network_updates.py     # Scheduled update checks & QNetworkInformation metered gating
│   │   ├── operation_gate.py      # Serialization of host-affecting operations
│   │   ├── package_anatomy.py     # FHS physical file anatomy, ELF/script probes & MIME helpers
│   │   ├── package_classifier.py  # Two-phase taxonomy & removal guidance engine
│   │   ├── package_filter_model.py# Proxy filtering & natural RPM version sorting
│   │   ├── package_icons.py       # Offline RPM/DNF/Flatpak/AppImage icon resolution & cache
│   │   ├── package_metadata.py    # Compatibility facade for Comps/AppStream, anatomy & codecs
│   │   ├── package_subcategories.py # Desktop/CLI leaf subcategory & safety helpers
│   │   ├── package_taxonomy_policies.py # Declarative overrides, core sets & role specs
│   │   ├── package_types.py       # Pure RPM/DNF package dataclasses & formatting
│   │   ├── process_utils.py       # Pure-stdlib sandbox, clean-env & subprocess helpers
│   │   ├── repository_addition.py # Unprivileged HTTPS .repo fetch & helper flow
│   │   ├── repository_deletion.py # Constrained third-party .repo deletion flow
│   │   ├── restart_awareness.py   # Post-update reboot/service impact & dnf5 needs-restarting probe
│   │   ├── rpm_dep_workers.py     # QThreadPool workers for RPM dependency & rdep trees
│   │   ├── rpm_detail_workers.py  # QThreadPool workers for RPM files, verify, changelogs & versions
│   │   ├── rpm_inspection.py      # Thread-locked librpm/rpm local RPM & file lookup
│   │   ├── rpm_workers.py         # QThreadPool librpm/rpm installed/available package workers & facade
│   │   ├── rpmostree_status.py    # Unprivileged read-only rpm-ostreed state reader
│   │   ├── settings.py            # Centralized QSettings organization/application factory
│   │   ├── system_manifest.py     # Reproducible JSON, TOML & Kickstart manifest collector/export
│   │   ├── manifest_import.py     # Preview-only manifest parse/validate/compare & read-only availability checks
│   │   ├── offline_diagnostics.py # Read-only DNF5 offline state-file probe & journal log/history helpers
│   │   ├── system_reboot.py       # Unprivileged logind CanReboot/Reboot host control
│   │   ├── taxonomy.py            # Taxonomy lookup API, sidebar rows & integrity checks
│   │   ├── taxonomy_registry.py   # Declarative category specification table
│   │   ├── taxonomy_schema.py     # Taxonomy enums, dataclasses, pillars & section schemas
│   │   ├── transaction_controller.py # Daemon plan resolution, review, & execution
│   │   ├── versionlock.py         # Pure-Python tomllib /etc/dnf/versionlock.toml parser, matcher & serializer
│   │   ├── versionlock_runner.py  # Polkit-authorized pkexec runner for dendro-versionlock-helper
│   │   └── worker_lifecycle.py    # WorkerScope, WeakBoundSlot & ShutdownSafeRunnable (teardown-safe lifecycle)
│   └── ui/                        # PyQt6 UI layer (never blocks event loop)
│       ├── advisory_dialog.py     # Security advisory list & detail pane
│       ├── appimage_dialog.py     # Isolated user-space AppImage companion manager window
│       ├── config_drift_dialog.py # Read-only .rpmnew/.rpmsave drift inspector & unified diff viewer
│       ├── delegates.py           # Tree rendering & status delegates
│       ├── design_tokens.py       # Canonical HIG spatial grid, radii, control heights & icon tokens
│       ├── downgrade_dialog.py    # Older repository version chooser for downgrades
│       ├── external_links.py      # URL launching with surfaced failures
│       ├── flatpak_dialog.py      # Flatpak apps, runtimes, remotes & permissions workspace
│       ├── flatpak_maintenance_dialogs.py # Flatpak masks, history & OSTree verification/repair dialogs
│       ├── flatpak_permissions_widget.py # Per-user Flatpak overrides & portal permissions UI
│       ├── flatpak_remotes_widget.py # Flatpak remotes management & app browser UI
│       ├── fonts.py               # Font scaling & labelled-font application
│       ├── groups_dialog.py       # Browsable Fedora Comps groups & software collections
│       ├── header.py              # Search bar, theme toggle, update/action bar
│       ├── history_dialog.py      # DNF transaction history viewer
│       ├── host_dialogs.py        # Host mode banner & local RPM inspection dialog
│       ├── i18n.py                # Locale manager & live retranslation
│       ├── icon_data.py / icons.py# Bundled icon payload & theme icon lookup
│       ├── inspector_manifest.py  # Pinned-size file manifest table & rpm -V mixin
│       ├── inspector_panel.py     # Metadata, scriptlets, CVEs, deps inspector shell
│       ├── inspector_renderers.py # Pure HTML document builders for inspector tabs
│       ├── inspector_tabs.py      # Inspector tab builders (overview, deps, files, scripts, advisories)
│       ├── inspector_widgets.py   # Inspector cards, chips, badges, disclosure buttons & metric strips
│       ├── kernel_cleanup_dialog.py # Running-kernel-safe old Linux kernel cleanup dialog
│       ├── key_import_dialog.py   # Repository signing-key trust decision
│       ├── main_window.py         # Main controller shell, QThreadPool workers, tray
│       ├── main_window_actions.py # MainWindow mixin for filters, navigation, batches & clipboard
│       ├── main_window_dialogs.py # MainWindow mixin for settings, manifest, RPM, repo & tool dialogs
│       ├── main_window_inspector.py # MainWindow mixin for inspector & dependency queries
│       ├── main_window_maintenance_dialogs.py # MainWindow mixin for Comps, kernels, versionlock & drift
│       ├── main_window_queries.py # MainWindow mixin for update scheduling, package & OSTree queries
│       ├── main_window_transactions.py # MainWindow mixin for DNF5 transactions & drawer callbacks
│       ├── manifest_export_dialog.py # System manifest export/import-compare dialog (preview-only, plan handoff)
│       ├── motion.py              # Reduced-motion-aware opacity micro-transitions for UI state changes
│       ├── offline_banner.py      # Inline org.rpm.dnf.v0.Offline lifecycle & reboot UI
│       ├── package_icons.py       # Async Qt 6 package icon provider & thread-safe decode
│       ├── offline_diagnostics_dialog.py # Offline-transaction status, recovery guidance & prior-attempt logs dialog
│       ├── qss_controls.py        # QSS templates & SVG helpers for inputs, buttons, tabs & menus
│       ├── qss_views.py           # QSS templates for trees, tables, banners, drawer & inspector
│       ├── repo_dialog.py         # DNF5 repository manager & cache controls
│       ├── restart_banner.py      # Post-update reboot, desktop session & service impact banner
│       ├── segmented_tabs.py      # Shared full-width segmented-pill QTabBar / QTabWidget
│       ├── settings_dialog.py     # Application preferences
│       ├── sidebar.py             # Category tree & package counters
│       ├── styles.py              # Theme resolution, QSS wiring & delegate palette access
│       ├── stylesheet_builder.py  # Dynamic QSS composer combining tokens, controls & view templates
│       ├── system_upgrade_dialog.py # Guided 2-step Fedora system release upgrade assistant
│       ├── table_rows.py          # Whole-row table fitting & inventory column sizing
│       ├── theme_coordinator.py   # Theme resolution, portal subscription & window theme application
│       ├── theme_palettes.py      # Light/dark color palettes & display theme options
│       ├── transaction_drawer.py  # Progress & Polkit authorization status
│       ├── transaction_plan_dialog.py # Pre-execution transaction plan review
│       ├── versionlock_dialog.py  # DNF5 /etc/dnf/versionlock.toml rule manager dialog
│       ├── window_placement.py    # Fit the window to the screen's available area
│       └── window_presentation.py # Title/empty-state presentation decisions
├── pyproject.toml                 # Canonical version & packaging metadata
├── setup.py                       # Setuptools hooks stamping build provenance
├── requirements.txt               # Python runtime requirements
├── dendro.spec                    # Fedora RPM spec (COPR: xyasharx/dendro)
├── io.github.xyasharx.Dendro.yml  # Flatpak manifest (KDE 6.11 + PyQt BaseApp)
├── build_appimage.sh              # x86_64 AppImage builder (pinned downloads)
├── .editorconfig / .gitattributes # Formatting & LF line-ending enforcement
├── .copr/Makefile                 # COPR SRPM build hook
├── .github/                       # dependabot.yml & workflows (ci, pages, release, update-release-pins)
├── ci/                            # CI helper scripts (AppStream, AppImage smoke test)
├── docs/                          # Published GitHub Pages landing site, assets & sitemap
├── data/
│   ├── icons/                     # High-DPI raster application icons
│   ├── screenshots/               # AppStream screenshots
│   ├── AppRun / dendro.bash / dendro.1 # AppImage entry point, completion, man page
│   ├── io.github.xyasharx.Dendro.desktop
│   ├── io.github.xyasharx.Dendro.metainfo.xml
│   └── org.dendro.policy          # Polkit policy for constrained repo, versionlock & mark helpers
├── tools/
│   ├── dendro-i18n.py             # Translation extractor & catalog coverage check
│   ├── dendro-mark-helper.py      # Root libdnf5 helper for package install-reason updates (user/dependency/weak)
│   ├── dendro-repo-helper.py      # Root helper for /etc/yum.repos.d/ add/delete
│   ├── dendro-taxonomy-audit.py   # Read-only metadata corpus audit CLI
│   ├── dendro-taxonomy-evaluate.py# Versioned labelled-corpus evaluation CLI
│   ├── dendro-versionlock-helper.py # Root helper for /etc/dnf/versionlock.toml add/exclude/delete/clear
│   ├── update_release_pins.py     # Hash-verified AppImage & release pin updater
│   └── verify_release_tag.py      # Tag-to-pyproject version gate
└── tests/                         # Unit & headless Qt tests (fake D-Bus)
```



---

## 3. Non-Negotiable Security & Privilege Invariants

1. **Never construct a privileged `dnf` CLI command for package transactions.**
   - All RPM package installs, removals, upgrades, update checks, repository enable/disable/list/clean, and cache actions go through Fedora's DNF5 system daemon (`org.rpm.dnf.v0`) via `dendro/core/dnf5daemon.py`.
   - The daemon owns RPM transaction locking and Polkit authorization.
2. **Preserve the retain-and-confirm transaction lifecycle.**
   - `dendro/core/transaction_controller.py` must resolve the transaction plan via the daemon, present that exact resolved plan in `dendro/ui/transaction_plan_dialog.py`, and execute **only that retained plan** upon user confirmation.
   - Check resolved removal items against `/etc/dnf/protected.d/` independently of taxonomy classification and surface explicit warnings.
3. **Serialize all host-affecting operations.**
   - Route daemon-backed mutations and constrained helper runs through `dendro/core/operation_gate.py` so concurrent host mutations cannot race.
4. **Keep `tools/dendro-repo-helper.py`, `tools/dendro-versionlock-helper.py`, and `tools/dendro-mark-helper.py` strictly constrained and RPM-install-only.**
   - Flatpak, AppImage, and source checkouts do **not** have the installed root helpers (`data/org.dendro.policy`) and **must never** attempt to invoke a host helper or spawn a host shell.
   - `.repo` downloads (`dendro/core/repository_addition.py`) accept **only direct HTTPS URLs** or strictly validated COPR shorthands (`copr:owner/project`, `owner/project`, `@group/project` expanded deterministically to Fedora's official `https://copr.fedorainfracloud.org/.../*.repo` URL via `resolve_copr_shorthand` — never `dnf copr` commands, local file paths, HTTP URLs, or shell commands), run as the unprivileged desktop user, bound response size, require UTF-8 text, and normalize line endings before Polkit authorization.
   - The repo helper itself must independently enforce its small option allowlist, require HTTPS repo URLs and package signature verification, reject duplicate repo IDs, and write root-owned files under `/etc/yum.repos.d/` with atomic no-overwrite semantics.
   - `tools/dendro-versionlock-helper.py` (`dendro/core/versionlock_runner.py`, `dendro/core/versionlock.py`) manages exclusively /etc/dnf/versionlock.toml via Polkit (`org.dendro.versionlock-helper`), enforces `O_NOFOLLOW` root-ownership checks on `/etc/dnf`, validates DNF5 `version = "1.0"` schema/keys (`evr`/`epoch`/`arch`)/comparators, refuses immutable hosts (`OSTree`, `bootc`, read-only `/usr`), and writes via bounded atomic `os.replace`.
   - `tools/dendro-mark-helper.py` (`dendro/core/mark_runner.py`, `org.dendro.mark-helper`) mutates package install reasons (`user`, `dependency`, `weak`) exclusively in-process via `libdnf5.base.Goal.add_rpm_reason_change` with `Repo.Type_SYSTEM` only (never invoking `dnf`/`dnf5` CLI, network repos, or raw internal state files) and refuses immutable hosts (`OSTree`, `bootc`, read-only `/usr`).
   - `dendro/core/config_drift.py` (`dendro/ui/config_drift_dialog.py`) is strictly read-only (`RPMTAG_FILEFLAGS` / `RPMFILE_CONFIG` `.rpmnew`/`.rpmsave` discovery and unified diffing) and surfaces root-only unreadable paths explicitly as `[UNREADABLE]` without privilege escalation.
   - After any terminal helper outcome, refresh the daemon-backed repository list rather than assuming local file state matches daemon state.
5. **Validate repository origins from parsed `baseurl` hostnames.**
   - Classify Fedora, COPR, and RPM Fusion origins strictly from parsed `baseurl` hostnames—never by substring matching in paths, queries, userinfo fields, or lookalike hostnames.
6. **Preserve the Flatpak sandbox contract (`io.github.xyasharx.Dendro.yml`).**
   - Only `--system-talk-name=org.rpm.dnf.v0` is permitted on the system bus. Never add `--talk-name=org.freedesktop.Flatpak`, `flatpak-spawn --host`, host filesystem mounts, generic system-bus access, or generic Polkit actions.
   - Never add networked `pip install` or PyPI dependencies inside the Flatpak manifest; dependencies outside `PyQt.BaseApp` (such as `defusedxml` and `jeepney`) must be hash-pinned (`sha256`) and installed offline (`--no-index --no-deps`).
   - Keep `MimeType=` and `%[fFuU]` stripped from the Flatpak-installed `.desktop` file.
7. **Parse all external/catalog XML with `defusedxml`.**
   - Stream Comps and AppStream XML via `defusedxml` in `dendro/core/package_metadata.py` without retaining full DOM trees; index every `pkgname` in multi-package components.
8. **Never acquire root for Flatpak, and never handle a password.**
   - System-wide Flatpak installs, runtime removals (`dendro/core/flatpak_maintenance.py`), and `--system` remote operations (`dendro/core/flatpak_remotes.py`) are authorised by **Flatpak's own Polkit helper**, not Dendro's. The `flatpak` command runs as the logged-in user (`dendro/core/flatpak_system_update.py`, `dendro/core/flatpak_system_uninstall.py`, `dendro/core/flatpak_maintenance.py`, `dendro/core/flatpak_remotes.py`); Dendro never escalates and never reads or stores a password. `--noninteractive` must stay **absent** from every system-wide invocation — it would stop Polkit from prompting and fail the operation instead. It is legitimate only on `--user` operations, where it suppresses progress output rather than authorization (`dendro/core/flatpak_uninstall.py`). Know which of the two a call is before adding or removing the flag.
   - Never reach for `sudo`, `pkexec`, or `flatpak-spawn --host` to make a Flatpak operation succeed. If an operation requires privilege Dendro does not have, it is out of scope, not something to escalate around.
   - `dendro/core/flatpak_remotes.py` accepts verified `https://` remote URLs only (rejecting embedded credentials, whitespace, and control chars) and routes `--system` changes through `dendro/core/operation_gate.py`.
   - `dendro/core/flatpak_permissions.py` inspects effective metadata and mutates only per-user overrides (`flatpak override --user`) and XDG portal permission resets (`flatpak permission-reset`/`permission-remove`), validating app IDs, env keys, D-Bus names, and filesystem tokens against option or INI injection, never touching `/etc` or system-wide Flatpak config.
   - A system-wide removal affects **every user on the machine**; `--delete-data` applies only to the calling user's data. Any new destructive Flatpak option belongs behind an explicit confirmation that says so.
   - System-wide mutations route through `dendro/core/operation_gate.py` exactly like daemon mutations, so they cannot race a DNF5 transaction.
   - Every Flatpak option in an argv must exist in the oldest release Dendro accepts (`SYSTEM_MIN_VERSION`, 1.16.4) or be gated on a version the caller actually probed — never assumed. Gate on `flatpak --version` output, never on the RPM EVR: Fedora 45 ships `flatpak-1.19.0^really1.18.6`, so `flatpak --version` prints 1.18.6 while the package version reads 1.19.0. `flatpak list --bytes` is the worked example (`EXACT_BYTES_MIN_VERSION`, 1.19.1, in `dendro/core/flatpak_inventory.py`): 1.18.x rejects it, so it is emitted only when `exact_bytes=True` **and** the probed version allows it. `flatpak remote-ls` never accepts `--bytes` on any release, so `build_remote_ls_command` deliberately has no such parameter. Each new flag needs the upstream version that introduced it cited in a comment, as `SYSTEM_RECOMMENDED_VERSION` (1.18.6) cites CVE-2026-97023…97029, CVE-2026-133842 and CVE-2026-133845.
9. **Never trust a repository signing key on the user's behalf.**
   - `dendro/ui/key_import_dialog.py` shows the key's fingerprint, identities, and download source, and **declines on Escape and on Enter** — the safe answer is the default, including when the dialog cannot be shown at all. A prompt that cannot be displayed declines; it must never fall back to trusting an unseen key.
   - Never remember a trust decision the user did not make, and never widen "remember" to cover keys the user has not seen.
   - The prompt answers the DNF5 daemon rather than letting the transaction stall until it times out.
10. **Preserve Fedora Atomic, composefs `bootc`, read-only `/usr`, and unbooted-container guardrails.**
    - Classify host mode strictly through kernel/filesystem facts in `dendro/core/host_environment.py` (never environment variables or `os-release` strings), checking `/sysroot/composefs` and `/proc/self/mountinfo` (`composefs:` / `transient:composefs=`) before `statvfs('/usr')`.
    - Never run `org.rpm.dnf.v0` mutations/overrides, `dnf5 --transient`, `usroverlay`, `bootc usr-overlay` writes, `pkexec rpm-ostree`, or `tools/dendro-repo-helper.py` on Fedora Atomic / OSTree, native composefs `bootc`, or read-only `/usr` hosts, and never forward container calls to a host system bus when PID 1 is not booted `systemd`.
    - Keep `dendro/core/rpmostree_status.py` strictly unprivileged and read-only (`Properties.Get` on `org.projectatomic.rpmostree1.Sysroot.Deployments` outside Flatpak via pure-Python `jeepney` in `dendro/core/dbus_transport.py`; never spawn root-only `bootc status`).
11. **Gate offline reboots and `needs-restarting` probes strictly to booted `TRADITIONAL_FEDORA`.**
    - `dendro/core/system_reboot.py` (`org.freedesktop.login1.Manager`) and `dendro/core/restart_awareness.py` (bounded read-only `dnf5 needs-restarting --reboothint --json` / `--services --json`) must execute **only** when `env.kind == HostEnvironmentKind.TRADITIONAL_FEDORA` (`not is_flatpak` and writable booted Fedora). Never probe `dnf5 needs-restarting` inside `UNBOOTED_CONTAINER`, `ATOMIC_OSTREE`, `READ_ONLY_USR`, or `FLATPAK_SANDBOX`, and always gate `Reboot(True)` behind explicit user confirmation after querying `CanReboot()`.
12. **Keep scheduled update checks non-intrusive and manifest exports sanitized & read-only.**
    - `dendro/core/network_updates.py` inspects Qt `QNetworkInformation` state (preferring `Feature.Metered`) strictly to skip automatic scheduled checks on metered links and never auto-installs packages without a reviewed transaction.
    - `dendro/core/fedora_releases.py` bounds HTTPS release metadata fetches (`bodhi.fedoraproject.org` / `fedoraproject.org`) with deterministic local fallback. `dendro/core/release_upgrade_readiness.py` + `dendro/ui/system_upgrade_dialog.py` surface best-effort pre-stage safeguards (host/network/disk-space checks, enabled third-party repo summary, and recovery guidance); `dendro/ui/transaction_plan_dialog.py` shows plan-specific disk/repo-impact safeguards before staging. Upgrades are submitted exclusively through `org.rpm.dnf.v0` (`Rpm.system_upgrade`) + retain-and-confirm plan review.
    - `dendro/core/system_manifest.py` is strictly read-only, strips control characters and newlines from repository/package strings, validates Kickstart/TOML tokens (`shlex.quote`, regex allowlists) against directive or key injection, and never exports credentials, proxy passwords, GPG keys, or machine IDs. `dendro/core/manifest_import.py` is strictly preview-only (JSON/TOML import and comparison; Kickstart import is rejected) and hands missing packages off only through the standard retain-and-confirm DNF5 transaction plan.
    - Keep `dendro/core/package_icons.py` and `dendro/ui/package_icons.py` strictly offline: never fetch AppStream `remote` icon URLs, keep file/decompression/decode reads bounded, never execute AppImages or extract symlinks to disk during optional `unsquashfs` extraction, and call `peek_instance()` (never blocking catalog loads) inside `paint()` or UI constructors.

---

## 4. Runtime, Threading & Backend Invariants

- **Decode text explicitly; never inherit the locale.** The three supported Python configurations differ: Fedora 44 packages Python 3.14 (locale default encoding), Fedora 45 packages Python 3.15, and the AppImage bundles CPython 3.15.3, where PEP 686 makes UTF-8 the default. Any `subprocess` call with `text=True`/`universal_newlines`, `open()` in text mode, `os.fdopen()` in text mode, or `Path.read_text`/`write_text` must pass `encoding="utf-8"`, and subprocess/`journalctl` readers should also pass `errors="replace"` so an undecodable byte renders as U+FFFD instead of raising. `tests/test_codec_xml_invariants.py` enforces this statically; keep its exception set empty.
- **Keep XML parsing on `defusedxml` defaults.** `defusedxml` 0.7.1 (2021) is the newest *final* release - 0.8.0rc2 from 2023 was never finalised - and its `parse`/`iterparse`/`fromstring` block entity expansion and external entities by default. Every catalog, AppStream and XDG-config parse in this tree relies on those defaults, so never pass `forbid_entities=False` or `forbid_external=False`; bound the input size before parsing and catch `DefusedXmlException` to degrade instead of crashing. `tests/test_codec_xml_invariants.py` enforces the flags statically.
- **Never block the Qt main/event loop:** Run RPM inspections, catalog parsing, `rpm -V`, D-Bus daemon calls, and Flatpak CLI/helper actions off the UI thread via `QThreadPool` workers (`dendro/core/backend.py`, `dendro/ui/main_window.py`).
- **Guard native bindings with `RPM_GLOBAL_LOCK`:** Every native `librpm` call must hold `RPM_GLOBAL_LOCK`.
- **Degrade optional bindings explicitly:** Missing native `librpm` bindings (e.g., in AppImage/Flatpak/non-host environments) must result in explicit reduced capability or subprocess fallback, never silent failure or crashes.
- **Treat PyGObject, Gio, and AppStream as optional fast paths with a complete fallback.** `dendro/core/appstream_catalog.py` prefers libappstream's pool (`gi.require_version("AppStream", "1.0")`) and `dendro/ui/external_links.py` prefers `Gio.AppInfo.launch_default_for_uri()`, but the pure-Python AppStream parser and `QDesktopServices` must stay fully functional where PyGObject or the typelib is absent (AppImage, Flatpak, minimal containers). libappstream keeps the `AppStream`/`1.0` typelib namespace through the whole 1.x line (`src/meson.build` still sets `nsversion: '1.0'` in 1.2.4), so never bump that version pin to the library version; every AppStream symbol is looked up with `getattr` so an API rename degrades instead of aborting the catalog load, and the `appstream` RPM (which owns `AppStream-1.0.typelib`) stays a `Recommends:` rather than a hard requirement. `tests/test_gi_bindings.py` pins the API surface this tree uses and, on Fedora CI, resolves it against the installed typelib.
- **Read RPM 6 headers for what they actually contain.** RPM 6 writes v6 packages with 64-bit sizes only (`RPMTAG_LONGSIZE` / `RPMTAG_LONGFILESIZES`; `build/files.cc` never writes the 32-bit `RPMTAG_SIZE` / `RPMTAG_FILESIZES` for v6) and keeps every OpenPGP signature in `RPMTAG_OPENPGP`, which exists only from rpm 6.0 - that is why `python3-rpm >= 6.0` is the declared floor. Prefer the 64-bit tags through `read_rpm_size_bytes` / `read_rpm_file_sizes`, never query `%{SIZE}` or `%{FILESIZES}` in an `rpm` queryformat, and keep every new tag lookup `getattr`-guarded so an older or reduced binding degrades to the CLI path. `tests/test_rpm_bindings.py` proves the helpers stay total on v6-shaped headers and, on Fedora CI, that the installed bindings still export every identifier this tree references.
- **Handle RPM pseudo-packages cleanly:** In `_query_native_librpm` (`dendro/core/rpm_workers.py`), skip `gpg-pubkey` pseudo-package records (which intentionally lack an architecture) rather than treating them as malformed and triggering a full `'rpm -qa'` fallback. Reserve fallback for genuinely incomplete package records.
- **Keep DNF5 vs DNF4 `Provides:` framing honest:** DNF5 remote search safely record-frames newline-valued `Provides:` records before classification; keep legacy DNF4 scalar-only rather than guessing list boundaries.
- **Two jeepney 0.9.0 defects are compensated in `dendro/core/dbus_transport.py`, on purpose.** Upstream `jeepney.io.threading` allocates a stop pipe per `DBusConnection` and `close()` never closes it, so `_ManagedDBusConnection` closes it explicitly (otherwise every one-shot probe and every transport leaks two FDs, and the AppImage/Flatpak session is long-lived). Upstream `jeepney.io.common.MessageFilters` iterates its filter dict while `FilterHandle.close()` deletes from it, so `_shutdown_transport_resources` stops the router thread before closing the catch-all filter. Both are pinned by tests in `tests/test_dbus_dnf5_hardening.py`; re-check them when jeepney is upgraded and delete the workaround only once upstream is fixed. jeepney 0.9.0 is the newest release (2025-02-27) and Fedora 44/45 both package 0.9.0.
- **Respect explicit D-Bus integer widths:** `org.rpm.dnf.v0.History.list` requires signed 64-bit `limit` (`INT64` via `dendro/core/dnf5daemon_types.py::DbusInt64`), whereas bare Python `int` values in `a{sv}` variants marshal as signed 32-bit `INT32` (such as `Rpm.list_fd`'s `'latest-limit'`). Do not conflate them or break depth-bounded `_unwrap_dbus_value` / `unwrap_message_body` validation.
- **Keep `rpm -V` parsing C-locale deterministic:** Force `LC_ALL=C` in `PackageVerifyWorker`, preserve parenthesized filenames by matching only recognized C-locale errno/state suffixes, and render unreadable root-only entries as `[UNREADABLE]` rather than missing/modified (`dendro/core/backend_parsers.py`, `dendro/ui/inspector_manifest.py`).
- **Isolate AppImage child environments on desktop handoffs:** Preserve pre-bundle host paths under `DENDRO_ORIG_*` in `data/AppRun` and launch desktop URLs (`dendro/ui/external_links.py`, `dendro/core/process_utils.py`) with a sanitized host environment.
- **Workers outlive the widgets that own them.** A `QThreadPool` runnable can still be running when the window closes and Qt destroys the window's children; emitting a signal from it then raises `RuntimeError: wrapped C/C++ object ... has been deleted` inside the pool thread. Build every background worker on `dendro/core/worker_lifecycle.py::ShutdownSafeRunnable`, which turns that specific teardown error into a silent terminal no-op while letting genuine programming errors propagate. Do not catch `RuntimeError` by hand and do not swallow it broadly — a blanket catch also hides the bugs that are not teardown. Keep every `QThreadPool` managed by `WorkerScope` unparented (`QThreadPool()`, never `QThreadPool(self)`): Qt's `~QObject()` destroys a child pool via `waitForDone()` without `WorkerScope`'s cancel/timeout and can deadlock against PyQt6's GIL if a worker is still active during teardown.
- **Never `setFont` from inside a model notification.** A font change starts its own cascade; if it begins inside `rowsInserted`/`layoutChanged`, the cascade reaches a shared header's `updateGeometries` while the model is still being mutated, which segfaults. Follow the font from the widget's `FontChange` event instead, where a cascade is the event being handled rather than something started inside a notification.
- **Never mutate a sibling scrollbar from inside `rangeChanged`.** Setting a bar's value while it is delivering a range change re-enters the same delivery. Where two views must share a scroll position, give them **one bar object** (`setVerticalScrollBar`) rather than copying values between two.
- **SQLite WAL cache:** Capability lookups cache in `~/.cache/dendro/capabilities_v6.db`. Respect `XDG_CACHE_HOME` and keep schema/versioning consistent if changing cached shapes.

---

## 5. Evidence-Driven Taxonomy & Search Invariants

- **Single source of truth:** `dendro/core/taxonomy.py` owns category definitions, sidebar labels, filter predicates (`cat:`, `pillar:`, `sub:`, `type:`, `evidence:`, `scope:`, `tag:`, etc.), badge counters, and removal guidance. `dendro/core/ecosystems.py` is the single declarative registry for language/ecosystem evidence. Never duplicate category or search filter rules in UI widgets.
- **Two-phase classification:** Phase 1 determines Physical Delivery Archetype from FHS / RPM header facts (e.g., `DIRINDEXES` verifying `/usr/share/applications/` launchers vs autostart/daemons, and positive exported ELF `.so` capability signals for shared libraries); Phase 2 assigns Functional Domain (XDG / POSIX / Ecosystems).
- **No broad name guessing:** Never classify packages solely by suffix heuristics (`-data`, `-common`, `-filesystem`). Use FHS evidence, `PACKAGE_TAXONOMY_OVERRIDES`, or constrained exact/namespace policies.
- **Keep ambiguity honest:** If affirmative evidence is absent or manifest ecosystems conflict without a resolving package namespace, retain `Needs Classification` (`cat:unclassified`) and expose the scope/evidence in the inspector instead of picking by rule order.
- **Audit before taxonomy changes:** When working on a Fedora RPM host and modifying classifier/ecosystem rules, run a before/after audit:
  ```bash
  python3 tools/dendro-taxonomy-audit.py \
    --installed-rpm-database \
    --with-system-catalogs \
    --output taxonomy-audit.json
  ```

---

## 6. UI, Diagnostics & Build Provenance Conventions

- **Quote commands in CLI/log diagnostics:** Whenever log output or user-facing diagnostic messages reference an external command, explicitly delimit it (e.g., `'rpm -qa'`) so commands are visually distinct from prose.
- **Surface external-launch failures in GUI:** When opening external URLs (homepage, CVE, Bugzilla links) fails—such as missing default `text/html` handlers—display clear, actionable GUI feedback instead of failing silently. In `dendro/ui/advisory_dialog.py`, validate CVE (`^CVE-\d{4}-\d+$`) and Bugzilla (`^\d+$`) tokens, percent-encode via `urllib.parse.quote(..., safe="")`, and render invalid identifiers as literal text with disabled open buttons.
- **Scale pill badges and dialog titles with desktop fonts, and keep `Space` tree-scoped:** `DialogTitleLabel` in `dendro/ui/fonts.py` scales dialog titles, `dendro/ui/sidebar.py` and `dendro/ui/delegates.py` scale pill/badge heights from `fm_badge.height()` (keeping 9pt default row heights calibrated by `tests/test_inspector_visibility.py`), and the `Space` shortcut in `dendro/ui/main_window.py` is parented to `self.tree_view` (`WidgetWithChildrenShortcut`) so text inputs keep normal Space typing.
- **Theme integration:** Preserve `Follow System`, `Light`, and `Dark` theme handling plus automatic high-contrast (`dark_hc`, `light_hc`) and reduced-motion resolution, split across `dendro/ui/theme_palettes.py` (palettes), `dendro/ui/stylesheet_builder.py` (QSS templates), `dendro/ui/styles.py` (delegates/helpers), `dendro/ui/theme_coordinator.py` (resolution, XDG Desktop Portal subscription, and XFCE/portal-less fallback), and `dendro/ui/motion.py` (reduced-motion-aware opacity micro-transitions; disabled for offscreen/minimal platforms and explicit opt-out so Qt tests stay deterministic). Theme resolution must stay reachable without a live window.
- **Window title and empty-state copy are decisions, not markup:** `dendro/ui/window_presentation.py` owns them so they can be tested without a display server. A title must resolve the **same message id** at construction and after a language switch; resolving two different ids made the window announce one name and come back with another, so the switch read as a replacement rather than a translation.
- **No table may cut its last row.** Rows are a fixed height while the view's height comes from a dialog, splitter, or resize, so the viewport almost never holds a whole number of rows and the next row's sliver is painted at the bottom edge. `dendro/ui/table_rows.py::WholeRowFitter` snaps the visible area to a whole multiple of `rowHeight(0)` — note `sizeHintForRow` is the delegate's *preferred* height (27px here) and not the height rows are laid out at (30px), so it is the wrong divisor. It is a no-op for an empty table, where shrinking only opens a gap under the frame, and it must iterate because shrinking can hide a horizontal scrollbar, which changes the chrome mid-calculation.
- **Fit the window to `availableGeometry()`, never to the screen.** A maximized window is not the screen: the compositor reserves the panel strips, so on a 1080-row display with GNOME Shell's top bar a maximized window is 1046 rows. Sizing to the screen and letting the window manager clip put the status bar and the last inspector row past the bottom edge, while full screen looked correct — the difference between the two is exactly that reservation. `restoreGeometry()` does not cover it either: it only rescues a window that is entirely off-screen or has lost its title bar, so a geometry saved on a larger display is restored verbatim and then overhangs. `dendro/ui/window_placement.py` clamps both the restored and the initial size, and `MainWindow.showEvent` applies it once before the first paint. Only the size is corrected; moving a window the user placed is a worse bug than the one being fixed.
- **A table cell widget is sized to its own hint, not to its row.** A 22px checkbox in a 30px row got an 18px container and its bottom was clipped in every row. Pin cell widgets to `rowHeight(row)` with zero margins.
- **Tab bars use segmented pill geometry cleanly.** `QTabBar::tab` renders rounded pill segments (`border-radius: 7px; border: 2px solid transparent`) with explicit background fill on `:selected` and full accent border on `:focus` rather than flat tabs with a standalone `border-top` accent line. Keep `padding`, `margin`, and border dimensions uniform across `#InspectorTabs` (compact 6-tab dock layout) and `#SettingsTabs` so selected and focus frames never shift tab geometry.
- **Give every styled `QTabWidget` an object name.** An unnamed one matches no `::pane` rule, falls back to Qt's native frame, and leaves a seam between the strip and the content. The pane rule covers `#InspectorTabs` and `#SettingsTabs`.
- **Adjacent controls on one row are one height.** A styled `QPushButton` is `min-height + 10` (10px of padding plus the border); a `QLineEdit`/`QComboBox` is `min-height + padding + border`. A per-widget `min-height` override is how they drift — the repository fields carried 26px against the standard 30px and stood 4px below their button. Change the shared value rather than adding a local one.
- **Canonical Design System (`dendro/ui/design_tokens.py`, `fonts.py`, `qss_controls.py`, `qss_views.py`):**
  - **Spatial Grid & Margins:** Align spacing and container padding to the canonical 4px/8px grid (`SPACE_XS = 4`, `SPACE_SM = 8`, `SPACE_MD = 12`, `SPACE_LG = 16`, `DIALOG_MARGINS = (16, 16, 16, 16)`, `CARD_MARGINS = (12, 10, 12, 10)`, `COMPACT_CARD_MARGINS = (10, 8, 10, 8)`).
  - **Concentric Corner Radii:** Container/card radii (`RADIUS_LG = 14`) nest inner controls (`RADIUS_MD = 9`, `RADIUS_SM = 5`, `RADIUS_PILL = 999`) cleanly without visual pinching.
  - **Control Heights & Splitters:** Standard form/dialog controls (`QPushButton`, `QLineEdit`, `QComboBox`, `QSpinBox`, including `#RepoAddressInput`/`#RepoFilterInput`) use `36px` (`CONTROL_MIN_CONTENT_HEIGHT = 26`, `CONTROL_V_PADDING = 4`, `1px` border) while `#HeaderContainer` toolbar controls use `34px` (`TOOLBAR_MIN_CONTENT_HEIGHT = 26`, `TOOLBAR_V_PADDING = 3`, keeping `HeaderBar.heightForWidth(1280) <= 58`); `QSplitter::handle` uses `SPLITTER_HANDLE_PX = 4`.
  - **Typography & Label Registration:** Never call `.setFont()` ad-hoc or embed `font-size` in QSS. Register styled `QLabel` `objectName`s in `dendro/ui/fonts.py::_LABEL_STYLES` so `apply_labelled_fonts()` scales every title, subtitle, error notice, and status badge on startup and `FontChange`.
  - **Icons, Focus, Dialog Placement & Tables:** Resolve theme icons through `dendro/ui/icons.py::theme_icon` using canonical size tokens (`ICON_SIZE_BUTTON = 16`, `ICON_SIZE_TOOLBAR = 16`, `ICON_SIZE_HEADER_GLYPH = 20`, `ICON_SIZE_LIST_ROW = 20`, `ICON_SIZE_HERO = 36`); every styled interactive control must carry an explicit `:focus` rule in QSS; every dialog uses `fit_size_to_available_geometry()`; and fixed-row tables use `WholeRowFitter` with `setShowGrid(False)`.
- **Do not chase a screenshot: measure.** Every defect above was invisible in the source and obvious in a `grab()` plus a widget lookup. Compare heights, sample pixels, and count straddling rows; "looks right" is not evidence, and a stylesheet rule that no widget matches looks exactly like a rule that works.
- **Build provenance (`dendro/core/build_provenance.py`, `setup.py`):**
  - `python3 -m dendro --version` (or `dendro/main.py --version`) must work cleanly without heavy runtime dependencies by reading `pyproject.toml` and `dendro/core/_build_info.py`.
  - `BuildPyWithProvenance` and `SdistWithProvenance` in `setup.py` stamp `dendro/core/_build_info.py` only in `build_lib` / `base_dir`—never dirty the source checkout during packaging.
  - Flatpak/AppImage/RPM builds must never ship `__pycache__`, `*.py[co]`, or `.git` inside installed app directories.
- **Line endings & formatting:** Maintain LF (`\n`) across the repo (`.editorconfig`, `.gitattributes`). Match Ruff formatting (`ruff format`) and style.

---

## 7. Verification & CI Commands

Always run checks with isolated XDG state:

```bash
XDG_CONFIG_HOME="$(mktemp -d)"
XDG_CACHE_HOME="$(mktemp -d)"
export XDG_CONFIG_HOME XDG_CACHE_HOME
trap 'rm -rf "$XDG_CONFIG_HOME" "$XDG_CACHE_HOME"' EXIT
```

### Bytecode, Lint, Type-Check, Format & Security

```bash
python3 -m compileall -q dendro tools setup.py

# Repo-wide lint, formatting, i18n, and type checking configured via pyproject.toml.
ruff check .
ruff format --check .
python3 tools/dendro-i18n.py check
python3 -m mypy

# Bandit high-severity rules over application modules, tools, and packaging hooks.
python3 -m bandit -q -c pyproject.toml -r dendro tools setup.py -lll
```

`ruff check .` and `ruff format --check .` automatically enforce the rules in
`pyproject.toml` (`[tool.ruff]`) across every module and test file without a
manual file list, while `python3 -m mypy` type-checks `dendro`, `tools`, and
`setup.py` via `[tool.mypy]`. Bandit scans `dendro`, `tools`, and `setup.py`
using `[tool.bandit]` (`-lll`), matching `.github/workflows/ci.yml`.

Bandit is not packaged for Fedora any more, so CI installs it into its own
environment; create that venv with `--system-site-packages` rather than
installing into your project's.

*Scope rule, not a list:* anything that parses untrusted input, renders external
data, runs a subprocess, or touches a privileged path is security-sensitive.
When you change such a module — `tools/dendro-repo-helper.py`,
`dendro/core/repository_addition.py`, `dendro/core/repository_deletion.py`,
`dendro/core/dnf5daemon.py`, `dendro/core/transaction_controller.py`,
`dendro/core/package_metadata.py`, the `dendro/core/flatpak_*.py` family, or anything in
`dendro/ui/` that builds subprocess arguments — run `ruff check`, `ruff format --check`,
and `bandit -lll` on those files directly, even if CI's list has not caught up.

### Unit & Headless Qt Tests

Always run with isolated XDG state (above) and never against your real config:

```bash
QT_QPA_PLATFORM=offscreen PYTHONPATH=. python3 -m pytest -q tests
```

**CI runs one process per test file, and reproduces that in this file too:**

```bash
for test_file in tests/test_*.py; do
  python3 -u -X faulthandler -m pytest -q "$test_file" || echo "FAILED $test_file"
done
```

Use that form, not a single-process run, when a failure looks non-deterministic.
A single Python process shares one Qt state across the entire test suite, so a fault takes the
whole interpreter with it and reports only the file that died — losing every
result after it. CI's `-u` is not cosmetic either: on a segfault the interpreter
dies before `atexit` flushes buffered pipes, so a crash once arrived with an
empty log. `-X faulthandler` prints the C stack that a bare exit 139 does not.

If a test file exits 139 (SIGSEGV) or 134 (SIGABRT) while its own summary says
every test passed, **the fault is in teardown, not in a test.** That is the exact
signature that sent earlier work chasing the wrong file: pytest printed
`94 passed` and the process died afterwards. Do not "fix" the test named in the
annotation; it is only the last line of a completed log.

### Translation Catalogs

```bash
# Coverage gate: fails on missing, stale, or empty entries in any catalog.
python3 tools/dendro-i18n.py check

# Coverage summary and the authoritative key list.
python3 tools/dendro-i18n.py stats
python3 tools/dendro-i18n.py list
```

`check` proves the catalogs agree with the *extracted* sources, which is not the
same as proving the interface is translated. Screenshot a real window, because a
whole class of strings stayed invisible until someone looked at one:

```python
# QT_QPA_PLATFORM=offscreen PYTHONPATH=. python3 this_file.py
from PyQt6.QtWidgets import QApplication

app = QApplication([])
from dendro.ui.i18n import install
from dendro.ui.main_window import MainWindow

install("de")  # or ru, hi, fr, es, pt_BR, pt_PT
window = MainWindow()
window.resize(1400, 900)
window.grab().save("/tmp/win_de.png")  # then read the image
```

Do the same for `DendroSettingsDialog` and `PackageInspectorPanel`; those hold
the constructor-argument copy that a green `check` used to hide.

Cover all five host topologies, not just the one the current machine reports.
`tests/test_i18n.py` builds each of them through the injectable
`HostEnvironmentProbe` (`FakeHostProbe` in `tests/test_host_environment.py`),
because a normal CI box only ever exercises one branch and the other four -
Atomic, read-only `/usr`, unbooted container, Flatpak sandbox - are exactly the
ones whose users see the banners.

### Desktop, AppStream & Flatpak Manifest Validation

```bash
desktop-file-validate data/io.github.xyasharx.Dendro.desktop
appstreamcli validate --no-net data/io.github.xyasharx.Dendro.metainfo.xml
flatpak-builder --show-manifest io.github.xyasharx.Dendro.yml >/dev/null
bash -n data/AppRun data/dendro.bash build_appimage.sh ci/prepare_appstream_validator.sh ci/smoke_test_appimage.sh
python3 -c 'import defusedxml.ElementTree as ET; ET.parse("data/org.dendro.policy")'
python3 tools/verify_release_tag.py --tag "v$(rpmspec -q --qf '%{VERSION}' dendro.spec)"
```

---

## 8. Testing & Container Boundaries

- **Mocked host boundaries in unit tests:** The test suite uses a fake typed D-Bus transport and mocked subprocess/Flatpak responses. Unit tests must **never** execute real RPM/DNF transactions, require Polkit prompts, or depend on a locally installed `flatpak` binary.
- **No host-escape hacks in containers:** Inside desktop containers without systemd PID 1, system D-Bus, and `org.rpm.dnf.v0` (such as `toolbox` or `webtop`), package transactions are unsupported. **Never** mount the host D-Bus socket, host RPM database, or host filesystem, and never pass `--privileged` to work around this. Test real DNF5/Polkit/Flatpak transactions only on a booted Fedora host or VM.
- **Keep the CI matrix on the supported Fedora window:** `.github/workflows/ci.yml` runs the job in `fedora:<version>` containers for every release the project claims to support. The matrix is not cosmetic: COPR (`xyasharx/dendro`) publishes the RPM to `fedora-44`, `fedora-45`, and `fedora-rawhide` chroots, so any release users can install from must be one CI actually exercises. When a release reaches GA, add it here and to the COPR chroots. When a release reaches end-of-life, move the supported floor in `README.md`/`SECURITY.md`, this matrix, and the COPR chroots together in one change; an expired image tag makes the job fail at `dnf install` before any test runs. Never leave a release published but untested, and never quietly drop a release that is still supported.

---

## 9. Localisation Invariants

Dendro ships its own JSON message catalogs instead of Qt Linguist `.qm` files. `.qm` requires `lrelease`, which would add a Qt linguist toolchain dependency to the RPM build and to every contributor's machine; JSON needs nothing beyond the standard library and stays reviewable in a diff.

- **Every user-facing string goes through `tr()`.** Import it with `from dendro.core.i18n import tr`. Do not use `self.tr()`: the majority of Dendro's vocabulary lives in module-level tables (category labels, sidebar sections, classification evidence), which a per-object Qt lookup cannot see. One mechanism, not two.
- **Never translate at import time.** `dendro/core/taxonomy.py` stores English *message ids* in its frozen registry and exposes `label_text` / `tooltip_text` properties that translate on read. Assigning `tr(...)` into a module-level constant freezes it to whatever locale was active during import, so a language switch silently stops working. Compute translated text inside a method or property.
- **Plurals go through `tr_plural(singular, plural, count)`.** Each language declares its own boundary in `plural_boundary`; English's "one vs many" rule is wrong for several supported languages.
- **Coverage is enforced in CI.** Run `python tools/dendro-i18n.py check` after touching any user-visible string. It fails on missing, stale, and empty entries. `python tools/dendro-i18n.py list` prints the authoritative key list; `stats` shows per-locale coverage. `tests/test_i18n.py` asserts the same invariants, so a drifted catalog fails the test suite before CI does.
- **Adding a language:** add the locale to `SUPPORTED_LOCALES`, `LOCALE_ENDONYMS`, and `LOCALE_NAMES` in `dendro/core/i18n.py`; ensure `[tool.setuptools.package-data]` in `pyproject.toml` covers `locales/*.json`; create `dendro/locales/<locale>.json` with full coverage; confirm every word in `LOCALE_ENDONYMS` is the genuine native spelling. German must use `ä ö ü ß`, not `ae oe ue ss`; French, Spanish, and Portuguese must be fully accented; Hindi and Russian must ship real script, not `\u` escapes. Three tests assert these.
- **Typography and script are part of accuracy.** Spanish keeps `¿` and `¡` on questions and exclamations, French uses its own spacing before `:` and `;`, and the quote characters follow each locale rather than the English `"`. A catalogue that reads as translated but is punctuated like English is a defect, not a nuance.
- **Do not translate:** taxonomy identifiers, icon names, format tokens, product and project names (DNF5, Flatpak, COPR, RPM Fusion, Fedora), and proper nouns such as `Tcl/Tk`, `R & CRAN`, `TeX & LaTeX`. `tests/test_i18n.py` allow-lists exactly these as legitimately unchanged.
- **Never retranslate inside a signal.** `install(locale)` walks `QApplication.allWidgets()` and calls `retranslate()` on every live widget that defines one, but it does that on the *next event-loop turn*, never inline. A language change normally begins in a widget's own handler (the Preferences combo box emits `currentIndexChanged`), and retranslating the tree from there runs every hook with signal delivery still on the stack — including hooks on the widget that emitted it. That crashed on two Fedora Qt builds, on different tests, and not on a third; deferring costs one turn and removes the class of failure. Any test that switches languages must let the loop turn once before asserting.
- **Live switching:** `dendro/ui/i18n.py` owns a `LocaleManager`. There is deliberately **no registration list**: an opt-in registry only covers objects that existed at startup, so a dialog opened after the switch, or a panel whose author forgot to register it, silently keeps the old language. Membership is "is this widget alive", which cannot be forgotten. `MainWindow._apply_language_choice` therefore does not enumerate children; it only refreshes the things with no widget of their own (the window title and the running status message).
- **`retranslate()` must not destroy widgets, and must not re-enter.** Patch text in place. The first implementation tore the tab pages down and re-ran `_init_ui()`; on Fedora 45 that segfaulted, because the combo box delivering the `currentIndexChanged` signal that triggered the rebuild was deleted underneath the handler. It crashed on one Fedora version and not the others, which is the worst kind of bug to leave in. Two further rules follow from the same class of bug, and both are enforced in `dendro/ui/i18n.py::LocaleManager.retranslate_all` rather than left to each hook:
  - A widget already being retranslated is skipped, so a hook that ends up calling `install()` again cannot call itself. The Preferences dialog sits on the signal path that starts the sweep, so "retranslate while retranslating" is a reachable state, not a hypothetical; without the guard it recurses until the stack runs out.
  - `sip.isdeleted(widget)` is checked before the hook is looked up, and a `RuntimeError` from a widget torn down mid-sweep ends that widget rather than the sweep. `allWidgets()` is allowed to still list a destroyed C++ object.
- **A `retranslate()` hook must not resize its own window synchronously.** Re-fitting the layout while a combo box is delivering the signal that changed the language is a re-entrant layout change, and the text it measures is a frame behind in some Qt builds. `DendroSettingsDialog` defers the re-fit with `QTimer.singleShot(0, ...)` behind a `sip.isdeleted` check. Translated text is a different length, so the re-fit itself is required, not optional: the dialog widens from 563px in German to 714px in Hindi.
- **`retranslate()` must rewrite labels, not only tooltips.** `HeaderBar.retranslate` refreshed seven tooltips and left all eighteen button labels in English, because they were written once in `_init_ui`. A widget built at startup needs every piece of its displayed text re-applied, and a test that only checks tooltips will pass while the UI is half translated. `tests/test_i18n.py` now asserts both, per locale.
- **A label carrying a count has to keep the count on the widget.** `f"Updates ({count})"` is invisible to the extractor and never translates; a one-off `tr(...)` loses the number when the language changes. Store the count (`self._available_count`) and rebuild the label in `retranslate`, using a `{count}` placeholder in the message id. Both the number and the language then survive either order of change.
- **A `QAction` is not a widget.** `QApplication.allWidgets()` cannot return the search field's trailing action, so the sweep never reaches it: its text and tooltip must be re-applied explicitly inside the owning widget's `retranslate`.
- **Prose in a tooltip belongs in a row table, not a markup blob.** The search-filter reference was one module-level constant of English HTML: outside the catalog (an id containing `<b>` is not translatable) and frozen at import. It is now `SEARCH_FILTER_ROWS` — `(message, shell, has_values)` — rendered by `search_filter_tooltip()` on every read. Literal tokens the user types live in `SEARCH_FILTER_VALUES` and are identical in every locale; the extractor reads column 0 via `_DISPLAY_TABLES`.
- **A translator's placeholder must never hold markup.** `{grammar}` in a catalog is filled from `SEARCH_FILTER_VALUES`, so a translation that writes its own `<code>` inside a placeholder has its braces rejected by the shell. Put the word in the prose and let the shell supply the markup.

- **Counts come from the source, not from memory.** `tools/dendro-i18n.py stats` is the number to quote; docs that repeat a string count go stale the next time a message is added.
- **`dendro.core.i18n` owns the active locale.** `LocaleManager.locale` reads it rather than caching a second copy; two stores drift the moment anything calls `set_active_locale()` directly, and then `translate()` and the manager disagree about which language is live.
- **Widget constructors take display text positionally.** `QLabel("…")`, `QCheckBox("…")`, `QGroupBox("…")`, `QPushButton("…")` and `QAction` are the bulk of the dialog copy and `tools/dendro-i18n.py` collects them, but only when they are wrapped: write `QLabel(tr("…"))`. A bare literal is invisible to the extractor and ships in English.
- **Text built from a variable needs a declared id.** When a caption is passed through a helper (`field_name("License:")`), the extractor cannot see the call site. Either wrap at the call (`field_name(tr("License:"))`) or list the ids in a module-level tuple that the tool reads (`COLUMN_HEADERS`, `_STATS_CARD_MESSAGES`).
- **Do not hide translatable words inside markup.** `<b>License:</b>` is rejected as non-prose, so the caption never reaches a catalog. Use an object name (`AboutFieldName`) and style it in the stylesheet instead.
- **`retranslate()` must not re-measure against English.** The inspector's field-name gutter is a fixed pixel width; measure it from the painted (`tr()`-ed) labels, or a wider translation such as Russian "Архитектура" is clipped.
- **Font coverage:** Hindi needs a Devanagari-capable font, so `dendro.spec` recommends `google-noto-sans-devanagari-fonts`. Without it the UI renders placeholder boxes on minimal installations.

---

## 10. Packaging & Change-Sync Checklist

When your changes touch cross-cutting parts of the project, keep these synchronized:

- **Version bumps — core metadata and documentation surfaces pinned by tests.** Keep `pyproject.toml` (canonical), `dendro.spec` (`Version:`, `Release: 1`, and top `%changelog`), the newest `<release>` in `data/io.github.xyasharx.Dendro.metainfo.xml`, `docs/index.html` (`softwareVersion`), `AGENTS.md`, `SECURITY.md`, and the version badge in `data/screenshots/architecture.svg` in sync. `tests/test_entrypoint.py` and `tests/test_project_docs.py` enforce version parity across metadata and policy docs before a tag is created.
- **Action pins:** every `uses:` in `.github/workflows/` is a full 40-character commit SHA with a `# vX.Y.Z` comment on the same line, and `.github/dependabot.yml` proposes the weekly grouped bumps. Change the SHA and the comment together: a comment that disagrees with the SHA is how the audit trail rots. Keep each workflow's default `permissions: contents: read` and grant write scopes only to the three jobs that need them (Pages deploy, release publish, pin refresh), and never reach for `pull_request_target` or `workflow_run`. `tests/test_ci_workflow_contract.py` enforces all of that, plus that `setup-python` in the release and pin-refresh workflows tracks the CPython `build_appimage.sh` bundles, so a runtime bump cannot leave the toolchain on an older interpreter.
- **Test-tool floors track Fedora, not PyPI.** CI installs `ruff`, `python3-mypy`, `python3-pytest`, and `python3-pytest-qt` from Fedora packages — only `bandit` comes from PyPI, because Fedora stopped packaging it — so `pyproject.toml`'s `test` extra and `requirements.txt` must never demand more than the supported releases provide. At the last audit Fedora 44 and Fedora 45 carried pytest 8.4.2 and 9.1.1, pytest-qt 4.5.0, ruff 0.17.7, and mypy 1.18.2, while PyPI's newest were pytest 9.2.0, pytest-qt 4.5.0, ruff 0.17.8, mypy on its 2.x line, and bandit 1.9.4. The gap is real: `[tool.mypy]` and the tree must stay clean under both mypy lines, and `ruff format --check` must agree between both ruff builds. Re-read the ceilings from `packages.fedoraproject.org` before touching a floor; `tests/test_toolchain_floors.py` fails if a floor climbs past the recorded ceiling, if the CI install list stops matching the table, or if `requirements.txt` drifts from the extra.
- **Releasing.** The tag drives everything: pushing a `v*.*.*` tag runs `.github/workflows/release.yml`, which runs `tools/verify_release_tag.py` (tag must equal `project.version`), builds the AppImage and distributions, publishes the release with all assets, and triggers COPR. Publish a version bump through a PR and let CI pass **before** tagging; a tag that fails validation publishes nothing and the tag must then be deleted, which is a worse position than a red PR. Never re-use or move a pushed tag.
- **Release notes are curated, not generated.** The workflow creates the release with GitHub's auto-generated notes; the maintainer then replaces the body with hand-written notes. Match the existing shape: an opening paragraph, `### Highlights`, themed sections, `### Upgrade notes`, `## What's Changed` (one line per PR, in the `* title by @author in <url>` form), the `**Full Changelog**` link, and `### Special Thanks`. Never put a contributor's or tool's name in the title, body, or branch.
- **Build backend and its floor:** `pyproject.toml` builds through `setuptools.build_meta` with `requires = ["setuptools>=77"]`, and that floor is exactly what the PEP 639 metadata needs — an SPDX `license` expression plus `license-files`. Verified by building the tree: setuptools 76.1.0 fails with "`project.license` must be valid exactly by one definition", while 77.0.1 (77.0.0 was yanked), 80.10.2 (what Fedora 44 and 45 ship) and 84.2.1 (what the release workflow pins) all emit Metadata-Version 2.4 with `License-Expression: GPL-3.0-or-later`. Keep the RPM's `BuildRequires: python3-setuptools` equal to that floor rather than above it, keep `setup.py` limited to the provenance `cmdclass` hooks (no `setup_requires`, no `setup.cfg`/`MANIFEST.in` shadowing `pyproject.toml`), and keep `python -m build --no-isolation` in the release job so the pinned backend is the one that actually builds. `tests/test_build_requirements.py` enforces the floor, the backend identity, the release pins, the updater's fallback floor and the shared license expression.
- **New Python modules or data files:** Verify inclusion in `pyproject.toml`/`setup.py`, `dendro.spec` (`%files`), `io.github.xyasharx.Dendro.yml` (`cp -a ...`), and `build_appimage.sh`.
- **Message catalogs:** translation catalogs live under `dendro/locales/*.json` inside the package tree and travel automatically with wheels, sdists, RPMs (`%%pyproject_save_files`), Flatpak, and AppImage (`dendro/core/i18n.py` discovers them via package paths / `importlib.resources` and falls back to `/usr/share/dendro/locales`). Keep `build_appimage.sh`'s catalog verification aligned when bundling.
- **New runtime dependencies:** Update `requirements.txt`, `dendro.spec` (`Requires:`), `io.github.xyasharx.Dendro.yml` (offline hash-pinned source if not in `PyQt.BaseApp`, such as `defusedxml` and `jeepney`), and `README.md`.
- **AppImage CPython runtime archive:** `build_appimage.sh` pins python-build-standalone's `install_only_stripped` archive — documented upstream as equivalent to `install_only` without debug symbols, which removes ~39 MB from the published download — on the baseline `x86_64` target, and `tools/update_release_pins.py` resolves only that flavor. Do not move to plain `install_only`, to a `pgo+lto`/`full` archive (the `install_only` flavors already use the fastest available build configuration), or to `x86_64_v2`/`v3` (those crash on CPUs older than ~2008/~2013). The updater's metadata cap and page size must stay above python-build-standalone's real listing size (~991 assets and ~2.2 MB of JSON per release); a cap that is too low makes every weekly refresh fail, so no pin is ever refreshed.
- **AppImage packaging tools:** `build_appimage.sh` pins `appimagetool` and the `type2-runtime` from **tagged** GitHub releases, never the moving `continuous` or `old` assets, and hands the runtime over with `--runtime-file` plus `APPIMAGETOOL_RUNTIME_FILE`; without both, appimagetool downloads a mutable runtime at packaging time and the recorded hash stops describing the first executable code in the published AppImage. `tools/update_release_pins.py` refreshes every AppImage pin from GitHub's per-asset `sha256` digest and PyPI's own digests, so no downloaded artifact is hashed by hand. The bundled XCB helper libraries are Ubuntu 22.04 (`jammy`) pool packages chosen to match the release workflow's `ubuntu-22.04` build runner, so moving the runner means re-pinning those libraries in the same change; `tests/test_appimage_toolchain_contract.py` enforces that pairing along with the archive flavor, wheel interpreter tags, and offline `--require-hashes` install.
- **Qt stack per surface:** the RPM uses Fedora's packaged PyQt6 — 6.11.0 with qt6-qtbase 6.11.3 on Fedora 44, 6.12.1 with qt6-qtbase 6.12.1 on Fedora 45 (both reported by the CI jobs' "Qt stack under test" annotation) — while the AppImage pins PyQt6 6.12.2 with PyQt6-Qt6 6.12.1 in `build_appimage.sh`, and the Flatpak runs PyQt6 6.11.0 from `com.riverbankcomputing.PyQt.BaseApp` 6.11 — the newest BaseApp branch Flathub publishes, whose own PyQt6 source is capped at `<6.12` — so `runtime-version`, `sdk`, and `base-version` in `io.github.xyasharx.Dendro.yml` move together and the Flatpak is the oldest surface. Because those differ, newer Qt hints are probed at runtime and never assumed: `QStyleHints.setColorScheme` (6.8, `theme_coordinator._sync_native_color_scheme`), `QAccessibleHints.contrastPreference` (6.10) and `motionPreference` (6.12, both via `styles._qt_accessibility_matches`), each with a portal or GTK/KDE fallback. Keep the PyQt6 floor identical in `pyproject.toml` and `dendro.spec` (`tests/test_build_requirements.py` enforces it), and keep the reduced-motion chain in `styles.is_system_reduced_motion` working on Qt < 6.12.
- **Search syntax or shortcuts changes:** Update `dendro/core/models.py`/`dendro/core/taxonomy.py`, tests, and `README.md` tables together.
- **Commit style:** Follow the repository's scoped conventional format (e.g., `fix(ui): ...`, `feat(taxonomy): ...`, `docs: ...`, `release: ...`), keeping changes focused and accompanied by regression tests.
