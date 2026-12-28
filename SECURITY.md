# Security Policy

Security is a core design constraint for **Dendro** (`io.github.xyasharx.Dendro`), because package management and repository configuration sit directly adjacent to root-level host state on Fedora Linux.

---

## Supported Versions

Security fixes are backported only to the active release line and supported Fedora platforms:

| Version / Target | Support Status | Notes |
| --- | --- | --- |
| Latest `2.x` release (`2.28.0`, `main`) | Supported | Receives security fixes and GitHub Security Advisories |
| Earlier `2.x` / `1.x` releases | Unsupported | Upgrade to the latest release; no backports |
| Fedora 44+ (`dnf5daemon-server >= 5.4.10.0`, `python3-rpm >= 6.0`) | Supported | Requires supported `dnf5daemon-server`, `python3-rpm`, and `polkit` |
| End-of-life Fedora releases | Unsupported | Upstream platform packages no longer receive fixes |

**Distribution scope:**
- **Native RPM (COPR `xyasharx/dendro`):** Full feature set on traditional mutable Fedora RPM hosts, including the three constrained Polkit helpers (`tools/dendro-repo-helper.py`, `tools/dendro-versionlock-helper.py`, `tools/dendro-mark-helper.py` + `data/org.dendro.policy`).
- **AppImage / Source checkout:** Uses the host's DNF5 system daemon (`org.rpm.dnf.v0`) on mutable Fedora hosts; the three RPM-only Polkit helpers (repository files, versionlock rules, and install-reason marks) are intentionally absent and unsupported outside RPM installations. On Fedora Atomic / OSTree, native composefs `bootc`, and read-only `/usr` hosts, operates strictly in read-only RPM inspection + Flatpak + user-space AppImage management mode.
- **Flatpak:** Targets traditional mutable Fedora DNF5 hosts through `--system-talk-name=org.rpm.dnf.v0` only; host RPM database reads, Flatpak management, the AppImage companion manager, and the RPM-only Polkit helpers are unavailable inside the sandbox.
- **Unbooted containers (`toolbx`, `distrobox`):** Read-only container RPM and DNF5 inspection only; `org.rpm.dnf.v0` and Polkit helpers are refused when the container does not run its own booted `systemd` PID 1.

---

## Reporting a Vulnerability

**Please do not open a public GitHub issue, pull request, or forum thread for an unpatched security vulnerability.**

### Preferred Channel: GitHub Private Vulnerability Reporting

Submit reports privately through GitHub Security Advisories:

- **Report URL:** `https://github.com/xyasharx/Dendro/security/advisories/new`

*(Maintainer note: If an encrypted email or PGP contact is later added, document it here; otherwise, GitHub Private Vulnerability Reporting keeps the report, discussion, and CVE/advisory coordination private between reporter and maintainer.)*

### What to Include

To speed up triage, please include as much of the following as possible:

1. **Installation form & version:** RPM (COPR), Flatpak, AppImage, or source checkout, plus full output of `dendro --version` (includes release version, Git commit, and Git tree ID).
2. **Environment:** Fedora version, desktop session (`Wayland` / `X11`), and `dnf5daemon-server` / `polkit` / `flatpak` versions (if relevant).
3. **Affected boundary & impact:** Which component or trust boundary is affected (e.g., Polkit repository helper, DNF5 transaction plan integrity, the Flatpak privilege path, signing-key trust prompts, Flatpak sandbox permissions, metadata XML parsing, URL/origin verification, or build/packaging).
4. **Reproduction:** Minimal step-by-step reproduction instructions, sample `.repo`/XML/package metadata input, or proof-of-concept.

### Disclosure & Response Process

- **Initial acknowledgement:** Within **3 business days**.
- **Triage & severity assessment:** Within **7 days**, including confirmation of whether the issue falls within Dendro's trust boundary or upstream Fedora components.
- **Coordinated disclosure:** Fixes are prepared privately in a GitHub Security Advisory temporary fork, tested across affected packaging targets (`dendro.spec`, `io.github.xyasharx.Dendro.yml`, `build_appimage.sh`), and published alongside a release and advisory (with CVE assignment when appropriate).
- **Credit:** Reporters may choose to be credited in the published advisory and release notes or remain anonymous.

---

## Trust Model & Scope

Dendro is explicitly structured around least privilege. Security reports affecting the following boundaries are **in scope**:

### In-Scope Security Boundaries

1. **Constrained Repository, Versionlock & Install-Reason Helpers, COPR Shorthand & Polkit Policy**
   (`tools/dendro-repo-helper.py`, `tools/dendro-versionlock-helper.py`, `tools/dendro-mark-helper.py`, `data/org.dendro.policy`, `dendro/core/repository_addition.py`, `dendro/core/repository_deletion.py`, `dendro/core/versionlock.py`, `dendro/core/versionlock_runner.py`, `dendro/core/mark_runner.py`)
   - Any bypass of the repo helper's option allowlist, HTTPS source requirement, GPG signature enforcement (`gpgcheck`), or duplicate repository ID checks.
   - Any bypass of `tools/dendro-versionlock-helper.py` path confinement (/etc/dnf/versionlock.toml), `O_NOFOLLOW` root-ownership checks, immutable-host gating, or DNF5 versionlock TOML schema/condition/comparator validation (`epoch`/`evr`/`arch`).
   - Any bypass of `tools/dendro-mark-helper.py` reason allowlist (`user`, `dependency`, `weak`), package-spec validation, immutable-host gating, `libdnf5` `Repo.Type_SYSTEM`-only restriction, or `HostOperationGate` serialization.
   - Any bypass in `resolve_copr_shorthand` (`copr:owner/project`, `owner/project`, `@group/project`) allowing non-HTTPS origins, off-host redirects, path traversal (`..`), whitespace, control characters, or arbitrary command/local-path injection.
   - Path traversal, symlink/TOCTOU races, or non-atomic/overwrite bugs affecting `/etc/yum.repos.d/`.
   - Discrepancies between the unprivileged `.repo` content validated in the UI/fetch path and what the root helper actually writes.
   - Any code path allowing non-RPM distributions (Flatpak, AppImage, source checkout) to spawn or reach a host helper.

2. **DNF5 Daemon Transactions, Release Upgrades, Offline Lifecycle & Operation Serialization**
   (`dendro/core/dnf5daemon.py`, `dendro/core/transaction_controller.py`, `dendro/core/operation_gate.py`, `dendro/core/fedora_releases.py`, `dendro/core/release_upgrade_readiness.py`, `dendro/core/offline_diagnostics.py`, `dendro/core/system_reboot.py`, `dendro/core/restart_awareness.py`, `dendro/ui/transaction_plan_dialog.py`, `dendro/ui/system_upgrade_dialog.py`, `dendro/ui/downgrade_dialog.py`, `dendro/ui/groups_dialog.py`, `dendro/ui/offline_banner.py`, `dendro/ui/offline_diagnostics_dialog.py`, `dendro/ui/restart_banner.py`)
   - Any ability to execute or stage a transaction different from the resolved and retained plan displayed to the user (including single/batch installs, removals, reinstalls, downgrades, distro-syncs, history undo/reverse plans, Comps group plans, local `.rpm` paths, or `system-upgrade` plans).
   - Bypasses of `/etc/dnf/protected.d/` protected-package removal warnings.
   - Any regression introducing privileged `dnf` CLI execution (`pkexec dnf ...` / `sudo dnf ...`) instead of `org.rpm.dnf.v0`.
   - Any bypass allowing host restart calls (`org.freedesktop.login1`) or `dnf5 needs-restarting` probes from Flatpak, Fedora Atomic/OSTree, composefs `bootc`, read-only `/usr`, or unbooted containers, or triggering `Reboot(True)` without user confirmation.
   - Concurrency/race conditions circumventing `dendro/core/operation_gate.py`.

3. **Flatpak Privilege Path, Remotes, Runtime Cleanup, Masks, History, Repair & Permissions**
   (`dendro/core/flatpak_system_update.py`, `dendro/core/flatpak_system_uninstall.py`, `dendro/core/flatpak_runtime_removal.py`, `dendro/core/flatpak_uninstall.py`, `dendro/core/flatpak_maintenance.py`, `dendro/core/flatpak_remotes.py`, `dendro/core/flatpak_permissions.py`, `dendro/core/flatpak_advanced.py`, `dendro/core/flatpak_cancel.py`)
   - Any attempt by Dendro to escalate privilege itself — `sudo`, `pkexec`, a setuid path, or `flatpak-spawn --host` — instead of letting **Flatpak's own Polkit helper** authorize the operation (including keeping system-wide `flatpak repair` strictly `--dry-run` in-app and surfacing a copyable terminal command instead of wrapping `flatpak repair --system` in `pkexec`/`sudo`).
   - Dendro reading, storing, or echoing a password; or `--noninteractive` appearing on any **system-wide** Flatpak invocation (`install`, `update`, `uninstall`, `remote-*`), where it suppresses the Polkit prompt and fails the operation instead of authorizing it. (On `--user` operations the flag only suppresses progress output and is legitimate.)
   - Any non-HTTPS remote source URL, embedded credentials, whitespace/control characters, or argument injection in `flatpak_remotes.py` or `flatpak_permissions.py` (including INI separator or option injection via filesystem/env/D-Bus/portal tokens).
   - Any permissions path attempting system-wide or `/etc` override edits rather than strictly scoping to `--user` overrides and portal resets.
   - A system-wide uninstall, update, runtime cleanup, or remote mutation that does not route through `dendro/core/operation_gate.py`, and so can race a DNF5 transaction or another Flatpak operation.
   - Deletion of another user's application data, or a `--delete-data` path that is not scoped to the calling user.
   - Argument injection into the `flatpak` invocation, and any code path that invokes `flatpak` from a thread that blocks the Qt event loop while it prompts.

4. **Repository Signing-Key Trust Prompts**
   (`dendro/ui/key_import_dialog.py`, `dendro/core/repository_addition.py`, `dendro/core/repository_deletion.py`)
   - A prompt that can be satisfied by an unintended default: it must decline on Escape *and* on Enter, and a prompt that cannot be displayed must **decline** rather than trust an unseen key.
   - A "remember my choice" path that records trust the user did not grant, or that widens to keys other than the one whose fingerprint was shown.
   - Any discrepancy between the key identity, fingerprint, or download source displayed and the key the daemon actually imports.
   - Letting a key prompt stall the transaction until the daemon times out, instead of answering it.

5. **Flatpak Sandbox & Packaging Integrity**
   (`io.github.xyasharx.Dendro.yml`, `build_appimage.sh`, `dendro.spec`)
   - Unintended Flatpak permission expansion (anything beyond `--system-talk-name=org.rpm.dnf.v0` on the system bus, host filesystem mounts, `flatpak-spawn --host`, or host RPM MIME claims).
   - Unpinned, unverified, or non-reproducible external downloads in `io.github.xyasharx.Dendro.yml` or `build_appimage.sh`.

6. **Untrusted Metadata, XML, Catalogs, Package Icons, Advisories & Repository Origin Parsing**
   (`dendro/core/package_metadata.py`, `dendro/core/package_icons.py`, `dendro/ui/package_icons.py`, `dendro/ui/advisory_dialog.py`, repository origin validation)
   - XML entity expansion (XXE / Billion Laughs) or unbounded memory/CPU/decompression bombs across Comps XML, AppStream 1.0 XML, DEP-11 YAML, and `.zck`/`.zst` metadata streams (must use streaming `defusedxml` and bounded reads).
   - Any bypass in `dendro/core/package_icons.py` or `dendro/ui/package_icons.py` fetching AppStream `remote` icon URLs over the network, bypassing `O_NONBLOCK` regular-file / `.svgz` decompression / `QImageReader` dimension bounds, rendering unsafe SVG constructs, executing AppImages or extracting symlinks to disk during optional `unsquashfs` extraction, or writing AppImage cache files outside `$XDG_CACHE_HOME/dendro/package-icons/appimage/` with mode wider than `0600`.
   - Spoofing Fedora, COPR, or RPM Fusion trust badges/origins via URL path, query, user-info (`@`), or lookalike hostname tricks rather than strict parsed `baseurl` hostname matching.
   - Rendering unescaped repository advisory descriptions as HTML or building clickable CVE/Bugzilla links from unvalidated, unencoded identifiers.

7. **Subprocess, Host-Environment, CLI, Network Checks, Manifest Export/Import & External Helpers**
   (`dendro/cli.py`, `dendro/core/backend.py`, `dendro/core/host_environment.py`, `dendro/core/host_support.py`, `dendro/core/rpmostree_status.py`, `dendro/core/rpm_inspection.py`, `dendro/core/restart_awareness.py`, `dendro/core/network_updates.py`, `dendro/core/system_manifest.py`, `dendro/core/manifest_import.py`, `dendro/ui/manifest_export_dialog.py`, `dendro/core/process_utils.py`, `dendro/ui/external_links.py`, Flatpak helpers)
   - Argument injection, unsafe shell invocation (`shell=True`), missing `--` option terminators, or leaking AppImage `LD_LIBRARY_PATH` / `PYTHONHOME` / `QT_PLUGIN_PATH` variables when launching external desktop URL handlers (`DENDRO_ORIG_*` restoration in `data/AppRun` / `dendro/core/process_utils.py`).
   - Executing package scriptlets or mutating host state when inspecting a local `.rpm` file path (`dendro/core/rpm_inspection.py` / `dendro/main.py`).
   - Any bypass allowing live `org.rpm.dnf.v0` mutations or `tools/dendro-repo-helper.py` execution on Fedora Atomic / OSTree (including unlocked `usroverlay`), native composefs `bootc` deployments (including `bootc usr-overlay`), or read-only `/usr` hosts, or allowing container-to-host system-bus cross-talk from an unbooted container.
   - Any bypass allowing scheduled `network_updates.py` checks to mutate host packages silently or bypass `QNetworkInformation` metered-connection deferral when enabled.
   - Injection of Kickstart directives, TOML keys, control characters, or accidental leakage of secrets/credentials/machine IDs in `dendro/core/system_manifest.py` exports; or any bypass in `dendro/core/manifest_import.py` accepting Kickstart imports or mutating host state without handing off to the retain-and-confirm DNF5 transaction plan.
   - Any path in `dendro/cli.py` performing package/host mutations or bypassing host-environment guardrails (the CLI subcommands `diagnostics`, `manifest export`, `repos`, `search`, `updates`, and `list` are strictly read-only).
   - Any code path in `dendro/core/rpmostree_status.py` performing privileged mutations, invoking root-privileged `bootc status`, connecting to `rpm-ostree` transaction sockets, or trusting caller environment variables for host capability gating.
   - Any bypass in `dendro/core/appimage_elf.py`, `dendro/core/appimage_inventory.py`, `dendro/core/appimage_updater.py`, or `dendro/core/appimage_workers.py` executing untrusted AppImage binaries during inspection/desktop integration, allowing non-HTTPS downloads or redirects, skipping `.zsync` SHA-1 / SHA-256 / ELF verification prior to `os.replace`, installing AppImages with permissions wider than owner-only `0700`, scanning system directories (`/usr`, `/etc`, `/opt`), or invoking root-privileged `am` instead of user-space `appman`/`app-manager`.

### Out of Scope / Non-Vulnerabilities

The following are generally **not** considered vulnerabilities in Dendro:

- **Upstream component bugs:** Vulnerabilities inside `dnf5daemon-server`, `libdnf5`, `librpm`, `polkit`, `flatpak`, `PyQt6`, or Qt itself should be reported to Fedora / Red Hat Bugzilla or the respective upstream project (though reports explaining how Dendro triggers or amplifies an upstream bug are welcome).
- **Expected Polkit-authorized actions:** Installing, updating, or removing packages, adding/removing a signed HTTPS `.repo` file, editing /etc/dnf/versionlock.toml, or updating package install reasons after the user explicitly authenticates to Polkit.
- **Malicious third-party repositories or packages:** Risks arising from a user intentionally adding an untrusted repository or installing untrusted packages/scriptlets (Dendro exposes `%pre`/`%post`/`%preun`/`%postun` scriptlets for user review prior to installation).
- **Container / non-systemd limitations:** Unavailability of DNF5/Polkit mutations inside unbooted containers (e.g., `toolbox`, `webtop`) lacking systemd PID 1 and system D-Bus.
- **Build provenance strings:** `dendro --version` reports the source snapshot's Git commit and tree ID for diagnostics; it is not a cryptographic attestation of the build environment.

---

## Defensive Controls & Verification

Dendro relies on layered preventive checks in development and CI (`.github/workflows/ci.yml`):

- **Static & dependency security:** GitHub CodeQL (workflow and Python), Dependabot (`.github/dependabot.yml`) and the scheduled pin updater (`.github/workflows/update-release-pins.yml`) for dependencies and pinned actions, GitHub secret scanning and code scanning, and `bandit -lll` over `dendro`, `tools`, and `setup.py`. Actions are pinned by commit SHA.
- **Hardened parsing & pinned inputs:** Streaming `defusedxml` for all catalog XML, hash-pinned (`sha256`) offline Flatpak runtime dependencies, and checksum-verified AppImage build inputs. Build provenance (`dendro --version`) reports the Git commit and tree ID for diagnostics; it is not a build attestation, and is out of scope as a claim of one.
- **Privilege isolation:** Host mutations go exclusively through `org.rpm.dnf.v0` (for DNF5), Flatpak's own Polkit helper (system-wide Flatpak), or the three single-purpose RPM-only Polkit helpers (`dendro-repo-helper`, `dendro-versionlock-helper`, `dendro-mark-helper`). Dendro never holds root, never reads a password, and serialises every host-affecting operation through `dendro/core/operation_gate.py`.
- **No live host mutations in CI:** `tests/` uses a typed fake D-Bus transport and mocked subprocess/Flatpak responses, so the suite runs in containers without Polkit, system D-Bus, or a real package database. A test that needs any of those is a bug in the test.
- **The trust model is a test surface, not just prose:** the invariants above — declining key prompts, no `sudo`/`pkexec`/`flatpak-spawn` in the Flatpak path, `--user`-only Flatpak permission overrides, strict `baseurl`/COPR hostname matching, `TRADITIONAL_FEDORA`-only reboot/`needs-restarting` gating, sanitized Kickstart/TOML/JSON manifest export, `operation_gate.py` serialization, and read-only behaviour on Atomic/OSTree/composefs `bootc` — are asserted by the suite, so a regression fails CI rather than shipping.
