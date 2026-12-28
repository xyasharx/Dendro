<div align="center">
<p align="center">
  <img src="io.github.xyasharx.Dendro.svg" width="110" height="110" alt="Dendro application logo">
</p>

# Dendro

**Dendro is a graphical package manager for Fedora Linux** with a dependency
tree explorer: browse installed RPM packages, trace what requires what, and review
the full DNF5 transaction plan before anything changes.

[**Project site**](https://xyasharx.github.io/Dendro/) &mdash; the same information
as a page, if you would rather read it in a browser.

[![Fedora](https://img.shields.io/badge/Platform-Fedora%2044%2B%20%7C%20Rawhide-3c6eb4?logo=fedora&logoColor=white)](https://fedoraproject.org)
[![Fedora COPR](https://copr.fedorainfracloud.org/coprs/xyasharx/dendro/package/dendro/status_image/last_build.png)](https://copr.fedorainfracloud.org/coprs/xyasharx/dendro/)
[![CI & QA](https://github.com/xyasharx/Dendro/actions/workflows/ci.yml/badge.svg)](https://github.com/xyasharx/Dendro/actions/workflows/ci.yml)
[![Latest Release](https://img.shields.io/github/v/release/xyasharx/Dendro?logo=github&color=blue)](https://github.com/xyasharx/Dendro/releases/latest)
<br>
[![Python](https://img.shields.io/badge/Python-3.12%2B-blue?logo=python&logoColor=white)](https://www.python.org/)
[![GUI](https://img.shields.io/badge/GUI-PyQt6-41cd52?logo=qt&logoColor=white)](https://riverbankcomputing.com/software/pyqt/)
[![AppImage](https://img.shields.io/badge/Packaging-AppImage-success?logo=linux&logoColor=white)](https://github.com/xyasharx/Dendro/releases)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)

<p align="center">
  <a href="https://xyasharx.github.io/Dendro/">Website</a> &middot;
  <a href="#installation">Install</a> &middot;
  <a href="#screenshots">Screenshots</a> &middot;
  <a href="#what-dendro-does">Features</a> &middot;
  <a href="#how-it-works">How it works</a> &middot;
  <a href="#search-syntax">Search</a> &middot;
  <a href="#how-dendro-compares-to-other-fedora-package-tools">Comparison</a> &middot;
  <a href="#frequently-asked-questions">FAQ</a> &middot;
  <a href="#development">Development</a>
</p>

</div>

Dendro is a package manager for Fedora, built for people who want to see what
they are changing before it happens. Browse everything installed on the system,
follow a dependency down to the library it actually needs, and review the
resolved transaction plan, including its download and disk-size impact, before
anything is applied.

It reads local RPM and DNF5 metadata for inspection, and performs package
changes through Fedora's own DNF5 system daemon on `org.rpm.dnf.v0`, so the
daemon keeps ownership of RPM locking and Polkit authorization. Dendro never
builds a privileged `dnf` command line to make a transaction happen.

Flatpak apps and runtimes are managed in a separate window and never mixed into
the RPM tree. See [Flatpak](#flatpak-apps-and-runtimes).

User-space AppImages are managed in a separate window and never mixed into the
RPM tree or DNF transactions. See [AppImages](#appimage-applications).

> **Up-to-date & security-first stack:** Dendro is actively maintained against
> the latest upstream releases, APIs, and security practices across every layer
> it builds on — **Fedora** (44+ / Rawhide & Atomic), **DNF5**
> (`dnf5daemon-server` & `libdnf5`), **`librpm`** (including **RPM 6** 64-bit
> metadata and OpenPGP v6 key verification), **Python 3.12+** (with current
> CPython & dependencies in the AppImage), **Qt 6 / PyQt6**, **`jeepney`**,
> **`defusedxml`**, **AppStream 1.0**, and **Flatpak**. Keeping the codebase and
> its underlying libraries as current as possible — alongside Polkit privilege
> separation, HTTPS-only repository validation, SHA-256-pinned AppImage inputs,
> and CI static and security checks (`ruff`, `mypy`, `bandit`, and CodeQL) —
> gives users modern Fedora features with strong day-to-day security.

<div align="center">
  <img src="data/screenshots/main_window.webp" alt="Dendro showing the package tree, category sidebar, and package inspector" width="100%">
</div>

---

## Installation

Dendro needs Fedora 44 or newer with `dnf5daemon-server` 5.4.10.0 or newer,
`python3-rpm` 6.0 or newer (RPM 6 headers and `RPMTAG_OPENPGP` inspection), and
`polkit`.

### COPR repository (recommended)

```bash
sudo dnf copr enable xyasharx/dendro -y
sudo dnf install dendro -y
dendro
```

The RPM pulls in `dnf5daemon-server`, `dnf5daemon-server-polkit`, and the rest
of the DNF5 runtime, and installs the three constrained RPM-only helpers
(repository files, versionlock rules, and install-reason marks) with their
Polkit policy (`org.dendro.policy`).

### Standalone AppImage

Download `Dendro-x86_64.AppImage` from the
[latest release](https://github.com/xyasharx/Dendro/releases/latest):

```bash
chmod +x Dendro-x86_64.AppImage
./Dendro-x86_64.AppImage
```

The AppImage bundles the application, not a package-management service. Package
changes still go through your host's DNF5 daemon, and the RPM-only Polkit
helpers (adding/removing repository files, editing versionlock rules, and
updating install reasons) are unavailable here. It is not a portable package
manager for non-RPM distributions.

### From source

```bash
sudo dnf install -y git python3 python3-defusedxml python3-gobject python3-jeepney \
  python3-pyqt6-base python3-rpm dnf5 dnf5daemon-server dnf5daemon-server-polkit \
  polkit appstream qt6-qtwayland-adwaita-decoration
git clone https://github.com/xyasharx/Dendro.git
cd Dendro
python3 -m dendro
```

Dendro draws its own icons. A few menu and button icons come from your desktop's
icon theme and are omitted rather than replaced when the theme lacks them; on a
minimal desktop, install the fallback:

```bash
sudo dnf install -y adwaita-icon-theme
```

On GNOME Wayland, `qt6-qtwayland-adwaita-decoration` provides Qt's Adwaita
window title bar so double-clicking the title bar maximizes and restores the
window; Fedora Workstation normally pulls it in automatically, while Toolbox
containers and minimal installs without `gnome-shell` omit it and fall back to
Qt's built-in `bradient` decoration, which has no title-bar double-click action.
Double-clicking empty background space in Dendro's toolbar also toggles
maximize/restore, and running `dendro -d` enables Qt plugin and Wayland
decoration diagnostics on standard error (overriding Fedora's default
`qtlogging.ini` suppression).

### Keep the daemon reachable

D-Bus activates the daemon on first use, so an inactive service before the first
request is normal. To confirm the package contract:

```bash
rpm -q dnf5daemon-server dnf5daemon-server-polkit
rpm -ql dnf5daemon-server | grep -F '/org.rpm.dnf.v0.service'
test -S /run/dbus/system_bus_socket && echo 'system D-Bus is available'
```

For a fuller check, see [Diagnosing the DNF5 daemon](#diagnosing-the-dnf5-daemon).

---

## Screenshots

<div align="center">
  <img src="data/screenshots/main_window.webp" alt="Dendro in dark mode: package tree, category sidebar, and inspector showing Required By" width="100%">
  <p><b>Dark mode</b> &mdash; browse the package tree, filter by category, and inspect any package's files, scriptlets, and reverse dependencies.</p>

  <img src="data/screenshots/main_window_light.webp" alt="Dendro in light mode: file list for the Firefox package" width="100%">
  <p><b>Light mode</b> &mdash; the same session with the Files tab open, showing every installed file for a package.</p>
</div>

---

## What Dendro does

Fedora packages no longer carry a category tag, and no single metadata source
covers everything on a desktop. Dendro classifies packages from real evidence in
their manifests, and when the evidence is missing it says so instead of guessing.
That is what makes the sidebar trustworthy rather than decorative.

### Explore and inspect

- **RPM and DNF5 inspection** reads installed metadata locally through `librpm`
  and queries the system through the DNF5 daemon and CLI. Native calls are
  guarded by `RPM_GLOBAL_LOCK`; missing optional bindings lower the feature set
  explicitly instead of failing quietly.
- **Browsable Comps groups & local `.rpm` files** opens Fedora Comps software
  collections and environments (`Ctrl+G`) via `org.rpm.dnf.v0.comps.Group` and
  local Comps XML, and lets you inspect or stage local `.rpm` packages directly
  from the toolbar (`Ctrl+O`) or CLI.
- **Capabilities & multi-hop dependency navigation** adds a dedicated
  **Capabilities** inspector tab (`Provides`, `Requires`, `Recommends`,
  `Suggests`, `Enhances`, `Supplements`, `Conflicts`), expands multi-hop
  forward dependency trees, and follows dependencies or **Required By** entries
  across the system.
- **Reverse dependency resolution** checks provided capabilities and ELF sonames
  such as `libssl.so.3()(64bit)`, not only literal package names.
- **File ownership lookup** resolves a path like `/usr/bin/git` or
  `/usr/lib64/libc.so.6`, or a `file:` prefix, to the package that owns it.
- **Maintainer scriptlets & changelogs** shows `%pre`, `%post`, `%preun`, and
  `%postun` from the RPM header alongside RPM changelogs with recognised CVE
  and Bugzilla links before anything changes.
- **File integrity check & configuration drift scanner** (`rpm -V` & `.rpmnew`/`.rpmsave`) runs under a stable C locale inside a
  virtualized file manifest table, identifies `%config` files via `RPMTAG_FILEFLAGS`, scans `.rpmnew` and `.rpmsave` siblings in a read-only unified diff viewer (`Ctrl+Shift+D`), and distinguishes unreadable root-only paths (`[UNREADABLE]`)
  from genuinely missing or modified files.
- **Desktop launcher validation** uses RPM header directory indexes
  (`DIRINDEXES`/`OLDFILENAMES`) and Desktop Entry 1.5 metadata to tell a
  desktop launcher under `/usr/share/applications/` apart from an autostart
  entry or a background service.
- **Offline HiDPI app icons & package logos** displays real application icons
  across the main package tree, inspector, local `.rpm` dialog, Flatpak
  inventory and remotes (viewport-lazy), and AppImage manager, decoded
  asynchronously from local AppStream 1.0/DEP-11, `.desktop`, XDG icon theme,
  Flatpak icon cache, and (when `squashfs-tools` / `unsquashfs` is installed)
  non-executing Type-2 AppImage extraction. Libraries, CLI tools, system
  packages, and Flatpak runtimes fall back to bundled category glyphs, and
  AppStream `remote` icon URLs are never fetched.

### Change packages safely

- **Daemon-backed transactions** resolve install (including per-package version
  and source repository selection via `Select Version / Repository…` /
  `Versions…` backed by `repo_ids`), remove, upgrade, **Reinstall**,
  **Downgrade** (with repository version picker), and **Distro-sync**
  requests—single or multi-selection batch queued—through `dnf5daemon-server`,
  show the daemon's structured plan with an optional **Transaction note**
  recorded in DNF5 history (`Goal.do_transaction` `comment`), and execute only
  that retained plan after you confirm it.
- **Plan sizes & protected-package warnings** shows download and net disk-size
  impact alongside explicit removal warnings read independently from
  `/etc/dnf/protected.d/`.
- **Security advisories** asks the daemon's `Advisory` interface which published
  advisories affect installed packages whose fix is not yet installed, lists
  severity, title, affected NEVRA, and validated clickable CVE or Bugzilla
  references, and lets you queue security-only updates or trigger remediation
  directly.
- **Full offline update lifecycle, diagnostics & `systemd-logind` reboot** stages
  download-only plans (`org.rpm.dnf.v0.Offline`) with interactive Polkit
  authorization, exposes an inline banner and diagnostics dialog distinguishing
  scheduled, pre-staged, interrupted, and invalidated prepared states (with
  prior-attempt journal logs and a Flatpak-safe manual command fallback), lets
  you switch `reboot` / `poweroff` finish actions or cancel/clear staged runs,
  and triggers a confirmation-gated `systemd-logind` reboot to apply from
  `dnf5-offline-transaction.service`.
- **Guided Fedora system release upgrade (`Ctrl+Shift+U`)** discovers available
  target releases, runs read-only pre-stage readiness safeguards (host, network,
  disk-space, and enabled third-party repository checks plus plan-level
  safeguards in the review dialog), and resolves an offline `system-upgrade`
  transaction (`upgrade` or `distrosync`) through DNF5 daemon.
- **Post-update restart, session & service awareness** evaluates executed plans
  alongside bounded read-only `dnf5 needs-restarting` probes on booted
  traditional Fedora hosts to show an inline banner when a reboot, desktop
  session relogin, or systemd unit restart is needed.
- **Rich transaction history (`Ctrl+H`)** inspects full package/EVR diffs,
  recent timeline filters, package linkage back into the inspector, and
  reversible/undo transaction plan previews.
- **Queued changes & repository key trust prompt** keep staged changes across
  category filters and searches, while key prompts display OpenPGP fingerprints
  and signing identities and decline by default on `Esc` or `Enter`.

### Find packages

- **On-demand remote search & scope toggle** queries enabled Fedora, RPM
  Fusion, and COPR repositories without loading every available package into the
  tree, keeps the newest candidate per `(name, arch, repository)` so queuing a
  remote candidate row pins that exact version and repository, lets you toggle
  search scope between **All packages** and the current category, and lets you
  filter by capabilities (`provides:`, `whatprovides:`, `whatrequires:`) or
  pending security severity (`security:`, `severity:`).
- **Filter syntax** narrows the tree by architecture, status, security
  advisory, category, evidence source, ecosystem, capability, size, repository,
  or license. See [Search syntax](#search-syntax).

### Manage the system

- **Repositories, granular cache control & COPR shorthand** enables, disables,
  lists, and manages repository caches (`Refresh Metadata` / `expire-cache`,
  `Clean Downloaded Packages` / `packages`, and `Clean All Caches` / `all` via
  `Base.clean_with_options`) through the DNF5 daemon, guides you to disable
  package-owned configurations under `/etc/distro.repos.d` or
  `/usr/share/dnf5/repos.d` instead of deleting them, and adds third-party repos
  from either direct HTTPS `.repo` URLs or COPR shorthands
  (`copr:owner/project`, `owner/project`, `@group/project`).
- **Running-kernel-safe old kernel cleanup (`Kernels`)** inspects installed
  multi-version `kernel*` / `installonlypkg` packages via `Rpm.list_fd`,
  identifies and locks the currently running kernel (`os.uname().release` and
  `kernel-uname-r`), and queues older selected kernel NEVRAs through
  `Rpm.remove` + `Goal.resolve` so you review the exact daemon plan before
  execution.
- **DNF5 package versionlock management (`Ctrl+Shift+L`)** parses `/etc/dnf/versionlock.toml` (schema `1.0`), flags locked packages in the tree (`VERSIONLOCKED` pill and `status:locked` / `Versionlocked` category), displays matching rules in the inspector, and lets RPM installations add locks, exclude versions, delete rules, or clear locks via a dedicated Polkit-authorized helper (`dendro-versionlock-helper`).
- **DNF5 install-reason visibility & marking (`user` / `dependency` / `weak`)** surfaces exact package reasons from DNF5 daemon (`User`, `Dependency`, `Weak Dependency`, `Group`, `External`) in the inspector and search filters (`status:user`, `status:dep`, `status:weak`, `status:group`), and lets traditional RPM installations toggle `user`, `dependency`, or `weak` via `dendro-mark-helper` (`libdnf5` API + Polkit).
- **Repository origin validation** classifies Fedora, COPR, and RPM Fusion origins
  from parsed `baseurl` hostnames, so a matching string in a path, query,
  user-info field, or lookalike hostname is not treated as official.
- **Scheduled metered-aware update checks** runs periodic checks (default every
  6 hours; configurable to `1h`, `6h`, `12h`, `24h`, or startup/manual only)
  with optional tray alerts while inspecting Qt `QNetworkInformation` state to
  pause automatic checks on metered connections.
- **Optional close to tray** can be enabled in Preferences to keep Dendro
  running when the main window is closed. Choose **Quit** from the tray menu to
  exit; the option is off by default.
- **Reproducible system manifest export & import compare (`Ctrl+E`)** exports
  sanitized explicitly installed RPMs, active third-party and COPR repos, Fedora
  Atomic `rpm-ostree` layered/overridden state, and Flatpak apps and remotes to
  **JSON**, **TOML**, or **Kickstart** (`.ks`) without secrets or host IDs. You
  can also import a Dendro **JSON** or **TOML** manifest in preview-only mode to
  compare it against the current system, run an optional read-only availability
  check, and hand missing packages off into a normal reviewable DNF5 install
  plan (Kickstart import is rejected).
- **Themes & high-contrast palettes** follow the desktop (using XDG Desktop
  Portal colour-scheme & contrast settings, with fallback for XFCE and
  portal-less desktops) or pin Light/Dark explicitly, including automatic
  **High-Contrast Light** and **High-Contrast Dark** palettes, collapsible
  inspector overview headers, and segmented pill tabs.
- **Languages** follow your desktop, or can be pinned in Preferences. Dendro
  ships Spanish, Brazilian and European Portuguese, French, German, Hindi, and
  Russian alongside English, and switches language without a restart.

### Flatpak, separately

- **Flatpak apps and runtimes** live in their own window, opened from the header.
  They are never mixed into the RPM tree, categories, or DNF transactions.

### AppImage, separately

- **AppImage applications** live in their own companion window, opened from
  **AppImage Manager…** in the header. They stay in user space and never mix
  into the RPM tree, categories, or DNF transactions.

---

## How it works

Three ideas explain most of Dendro's behaviour: what it is allowed to change, how
it decides a package's category, and how it keeps the interface responsive.

### What Dendro will not change

Package changes require a writable Fedora system. Dendro classifies the runtime
environment from kernel and filesystem state (`/.flatpak-info`, container marker
files, `/proc/1/comm`, `/run/ostree-booted`, `/sysroot/composefs`,
`/proc/self/mountinfo`, and `statvfs('/usr')`) rather than from environment
variables, and adjusts what it enables accordingly.

| Environment | Package changes | Local RPM inspection | Repositories |
| --- | --- | --- | --- |
| Fedora RPM installation (writable) | Through `org.rpm.dnf.v0` | Yes | Enable/disable through the daemon; file add/remove through the installed helper |
| Source checkout, wheel, or AppImage on writable Fedora | Needs the host DNF5 daemon | Only on an RPM host | Enable/disable needs the host daemon; file add/remove unavailable |
| Fedora Atomic, composefs `bootc`, or read-only `/usr` (any install form) | Disabled; the image owns `/usr` | Yes, including OSTree provenance (where present) and `rpm -V --nomtime` | Disabled, to prevent override drift |
| Unbooted container (`toolbx`, `distrobox`, Podman/Docker without systemd) | Disabled; refuses a forwarded host bus | The container's own RPM and DNF5 data | Disabled |

On Fedora Atomic desktops (Silverblue, Kinoite, Sway Atomic, Budgie Atomic,
COSMIC Atomic, IoT, CoreOS) and native composefs `bootc` image-mode hosts,
running Dendro on the host enters **Read-Only RPM Mode**: live transactions,
update checks, repository overrides, and the repository helper are disabled,
even if a volatile `usroverlay` or `bootc usr-overlay` is active, so `/usr` and
`/etc` cannot drift from the immutable deployment. Browsing, dependency trees,
local `.rpm` inspection, `rpm -V --nomtime`, Comps data from
`/var/cache/rpm-ostree`, deployment and layered-package inspection through
`org.projectatomic.rpmostree1` (via read-only `jeepney` D-Bus `Properties.Get` when
`rpm-ostreed` is active), full Flatpak management, and user-space AppImage
management stay available. Across all constrained hosts (Atomic/OSTree,
composefs `bootc`, read-only `/usr`, and unbooted containers), the host mode
banner also surfaces read-only native-workflow guidance and documentation links.

The Flatpak manifest grants only `--system-talk-name=org.rpm.dnf.v0`. It does not
use `flatpak-spawn --host`, a host filesystem mount, generic system-bus access,
or a generic Polkit action.

### How packages are classified

Fedora deprecated the RPM `Group:` tag in 2012, Comps groups are aimed at
install-time selections, and AppStream covers graphical applications only. What
remains is libraries, daemons, drivers, and terminal tools with no category
anywhere in their metadata. Dendro aggregates AppStream 1.0 XML and DEP-11 YAML
catalogs, zchunk/zstd Comps XML, `org.rpm.dnf.v0.comps.Group`, XDG Desktop
Entry 1.5 semantics, `RPMTAG_DIRINDEXES`/`OLDFILENAMES` path matching, and O(1)
indexed capability lookups as inputs into its rule engine.

Dendro answers this in two phases. First it establishes the **physical delivery
archetype**, what the package actually installs, from its file manifest: a
desktop application is one that ships a launcher under `/usr/share/applications/`,
a kernel module ships under `/usr/lib/modules/`, and a package is only called a
C/C++ shared library when its metadata positively exposes a shared-object
capability. Then it assigns a **functional domain** from the archetype, using
XDG categories for desktop applications, POSIX operational roles for CLI tools,
and virtual capabilities for language runtimes.

```text
[ RPM manifest & virtual capabilities ]
                 |
                 v
  Phase 1: physical archetype (FHS filesystem audit)
    core system, hardware driver, desktop app, system daemon,
    development SDK, GUI toolkit, media codec, language runtime,
    CLI tool, shared library, static assets, system data,
    repository sources, needs classification
                 |
                 v
  Phase 2: functional domain (XDG / POSIX roles)
    desktop apps  ->  XDG main categories
    CLI tools     ->  POSIX operational roles
    runtimes      ->  virtual capabilities & ecosystems
```

Some packages barely reveal their role: entry-point RPMs like `git`,
directory-owning `*-filesystem` packages, and repository-release packages.
Dendro first looks for narrow evidence such as `/etc/yum.repos.d`,
`/usr/share/zoneinfo`, or X.Org font and driver directories, and only then a
reviewable fallback role policy keyed on an exact package identity or a
constrained well-known namespace. Known multi-role layouts are handled explicitly
in `PACKAGE_TAXONOMY_OVERRIDES`. It never assigns a category because a name ends
in `-data`, `-common`, or `-filesystem`.

When the evidence is not there, the package goes to **Needs Classification** and
the inspector shows what was available and why it was not enough. That is a
deliberate result, not a failure. The same registry drives the sidebar labels,
filters, badge counts, and category removal guidance, so those views cannot drift
apart when a category changes.

`dendro/core/ecosystems.py` is the single declarative registry for language and platform
evidence, distinguishing strong RPM capabilities and well-known runtime paths
from a conservative name fallback. Every verified ecosystem tag stays attached,
so a service or development package remains findable by ecosystem without
overwriting its primary role. If several manifest ecosystems conflict and no
package namespace resolves the role, the result stays **Needs Classification**
with an explanation rather than being decided by rule order.

Remote metadata often carries virtual capabilities but not installed paths,
desktop launchers, or AppStream facts, so installed, local-file, and remote
packages can be classified from different amounts of evidence. The DNF5 search
adapter frames newline-valued `Provides:` records safely; the legacy DNF4 adapter
stays scalar-only until an equally safe contract exists. A package seen through
different scopes can therefore land in a different category, and Dendro says so
rather than pretending the answer is uniform. Command-directory paths alone are
hints: an executable classification requires RPM file-mode metadata identifying a
regular file with an execute bit. Likewise, only a direct regular `.service` unit
file provides service-unit evidence; other unit types, drop-ins, symlinks and
directories do not. These modes describe package metadata, not current host file
contents or whether a service is running. Remote file lists generally lack modes,
so they cannot establish these facts. Saved taxonomy-audit JSONL may include
aligned integer `file_modes` alongside `file_paths`; older records without modes
remain valid but provide only path hints. A local RPM or remote candidate's
desktop ID is not verified against a launcher installed on the host; visibility
may be unknown. Remote classification carries the candidate's repository and
RPM identity and excludes AppStream records with a different known catalog
origin. Catalog records with an absent or generic origin remain weaker evidence;
a catalog architecture identifies the catalog's target, not necessarily every
RPM's architecture. Neither origin nor AppStream release data establishes the
candidate's exact RPM version, and classification provenance notes this
limitation. Remote search keeps the newest available candidate per repository for
the same package name and architecture, so repository and version selection is
available through the Versions dialog or by queuing a specific remote candidate.
Associated XDG categories are retained as searchable tags (for example,
`tag:database` or `tag:xdg:development`) with AppStream or desktop-entry source
labels in the inspector. These are metadata memberships, not proof of package
identity or of a primary function; multiple matched components can contribute.
The sidebar still uses one selected tree path. Main XDG categories mapped to
different functional domains, a lone ambiguous `Database` or `Emulator`, and
unknown desktop function stay under **All Desktop Applications**, rather than inventing a
utility or ranking main categories. Additional-category and other legacy leaf
precedence rules remain heuristic; the inspector explains the leaf separately
from the primary role.

Role conflict tracking is an initial, bounded audit of desktop and service or
security manifest rules alongside the selected rule. The current selected role
still follows legacy first-match precedence (including unscoped exact-name
policies); a conflict is not automatically resolved and candidates are not an
exhaustive enumeration. Companion/source inheritance and other rule conflicts
still require review. Do not treat an absence of reported conflicts as proof of
unambiguous classification.

When a desktop application has no
XDG categories, recognized MIME handlers can suggest a functional subcategory.
If those handlers point to multiple domains, Dendro keeps the application under
**All Desktop Applications** without choosing a specific subcategory; the
inspector explains the ambiguity. MIME types are not ranked by their order, and
summary text does not break this tie.
A MIME handler capability by itself does not establish a visible desktop
application: it is only a subcategory hint after independent desktop evidence.

Comps is auxiliary installation-group evidence, not an exclusive package
ontology. Equally strong conflicting mapped domains do not choose a winner by
metadata order; other evidence may resolve the role, otherwise it remains
unclassified. The index retains membership type, conditions, architecture
restrictions and source information when supplied. XML architecture-restricted
memberships cannot alone establish a domain without a known target base
architecture; daemon group repository IDs are group-level provenance, not a
per-package repository attribution.

[DNF's unneeded-package result](https://dnf5.readthedocs.io/en/latest/commands/autoremove.8.html)
does not prove that a package is safe to remove: it may still be useful to a
workflow or configuration outside RPM dependencies.
Likewise, an empty reverse-dependency query and a package's inferred category do
not prove removal safety. Dendro labels these cases for review and retains the
protected-package checks and DNF-resolved transaction plan.

### How the interface stays responsive

Blocking local queries and daemon work run off the Qt event loop on
`QThreadPool`. Capability and provider lookups are cached in memory and in a
persistent SQLite WAL cache at `${XDG_CACHE_HOME:-~/.cache}/dendro/capabilities_v6.db`. Local RPM inspection is separate from the DNF5 daemon client, and
the transaction controller and host-operation gate serialize daemon-backed
operations with the constrained helper's lifecycle. Window placement clamps
both startup and restored sizes to the desktop's available workarea, while
scrollable inspector views and a responsive wrapping header allow narrow
half-screen window tiling without clipping.

Flatpak is its own layer: workers run the fixed `/usr/bin/flatpak` command as
your user, with a clean environment and no shell, and parse standard output only.
Progress reaches the window through queued Qt signals. Every result carries its
request serial, so a superseded result is dropped rather than overwriting a
newer one.

AppImage work is also off the event loop. Inventory scans, update checks, and
downloads run on `QThreadPool` with the same queued signals and request serials,
read ELF metadata directly, and never leave user space. Offline package icons
likewise decode asynchronously on a dedicated bounded `QThreadPool` with LRU
caching, and optional AppImage icon extraction caches decoded bytes under
`${XDG_CACHE_HOME:-~/.cache}/dendro/package-icons/appimage/` with mode `0600`.

<div align="center">
  <img src="data/screenshots/architecture.svg" alt="Dendro subsystem data flow" width="100%">
</div>

### Flatpak apps and runtimes

The **Flatpak** button opens a separate window. Flatpak packages never enter the
RPM tree, categories, or DNF transactions. The window uses `/usr/bin/flatpak`,
which Dendro does not require at install time:

```bash
sudo dnf install flatpak
```

- Lists installed apps and runtimes with version, branch, origin, size, and
  whether they are installed for your user or system-wide.
- Updates individual apps or runs full user/system Flatpak updates, comparing
  versions before and after so the result says what changed rather than only
  that Flatpak exited successfully. Uninstalling can also remove the calling
  user's app data, and unused runtimes can be pruned cleanly via dry-run
  **Unused runtime cleanup** (`flatpak uninstall --unused`) or alongside app
  removal when no other app depends on them.
- **Remotes browser and app installer** lets you inspect, add (verified HTTPS
  `.flatpakrepo` sources), enable, disable, and remove user or system remotes,
  and search or install applications directly from configured remotes.
- **Per-user sandbox & portal permissions** inspects effective static and XDG
  portal permissions across network, sockets, devices, filesystems, and D-Bus
  APIs, letting you toggle or reset per-user overrides (`flatpak override
  --user`) without elevating or altering system-wide `/etc` config.
- Shows progress as steps with Flatpak's own percentage, speed, and time left.
  **Cancel** stops a system-wide change, which may leave it partly applied, so
  refresh afterwards.
- Inside a Flatpak sandbox it reports the feature as unavailable and never uses
  `flatpak-spawn --host`, `sudo`, or `pkexec`.

System-wide changes run through Flatpak's own helper, which raises the Polkit
prompt; Dendro never handles your password. Flatpak 1.16.4 or newer is required,
1.18.6 is recommended, and Dendro shows a notice on older versions. The
recommendation is a security floor, not a feature gate: Flatpak 1.18.4 fixed
CVE-2026-97023 to CVE-2026-97029 (privileged file handling during install,
token visibility, temporary-directory permissions, `.desktop`/D-Bus allowlists)
and 1.18.6 fixed CVE-2026-133842 (extra data installing setuid root files) and
CVE-2026-133845 (a sandbox escape through `flatpak-portal`), all reachable
through the installs and updates Dendro starts. Fedora 44 ships 1.18.6 and
Fedora 45 ships `flatpak-1.19.0^really1.18.6` (the 1.18.6 code), so both satisfy
it; Dendro reads `flatpak --version` rather than RPM package versions, because
that EVR would otherwise claim 1.19. Every option Dendro passes is checked
against the version it probed, so a newer-only flag such as `flatpak list
--bytes` (1.19.1+) is simply omitted on older releases. The Flatpak packaging
targets writable Fedora DNF5 hosts; for Fedora Atomic, use the AppImage.

### AppImage applications

The **AppImage Manager…** action in the header opens an isolated companion
window. AppImage binaries never enter the RPM tree, categories, or DNF
transactions. Dendro never scans `/usr`, `/etc`, or `/opt` for them, and never
asks for a password to manage them.

- Scans configurable user-owned folders (by default `~/Applications` and
  `~/.local/bin`, to depth 2) for Type 1 and Type 2 AppImages. Dendro reads the
  ELF file itself: type magic, payload filesystem (SquashFS or DwarFS), and any
  embedded `.upd_info` locator. No extra helper binary is required.
- Reads AppManager metadata (`installations.json` and `custom.json`) so
  binaries installed outside Dendro still show their recorded update source.
- Adds a local `.AppImage` to a user folder (file picker or drag-and-drop)
  without overwriting an existing same-named file, toggles the executable bit,
  creates or removes a user-space `.desktop` launcher, inspects metadata, and
  deletes the binary without touching the RPM database.
- Checks for updates over HTTPS `.zsync` and GitHub Releases, verifies any
  published SHA-1 or SHA-256 digest, writes owner-only (`0700`) permissions,
  then replaces the existing file with an atomic rename. When `squashfs-tools`
  (`unsquashfs`) is installed, embedded Type-2 AppImage icons are read without
  executing the binary or extracting symlinks to disk.
- An optional GitHub Personal Access Token raises GitHub's unauthenticated
  60-request/hour cap to 5,000. Tokens are stored in the desktop Secret
  Service (`org.freedesktop.secrets`) when a keyring is available, otherwise in
  `${XDG_CONFIG_HOME:-~/.config}/dendro/github_pat` with mode `0600`. Unchanged GitHub responses are
  cached with ETags so they do not spend quota.
- When GitHub returns 403 or 429, a banner shows when the quota resets. Direct
  `.zsync` checks that do not use GitHub continue.

Inside a Flatpak sandbox the companion is unavailable, matching other host-only
tools. On Fedora Atomic it remains available, because AppImages live in user
space.

### Adding a repository file

The Repositories dialog accepts either a direct HTTPS URL to a `.repo` file or
a validated COPR shorthand (`copr:owner/project`, `owner/project`, or
`@group/project`), which Dendro deterministically expands to Fedora's official
COPR HTTPS `.repo` URL for the running release before download. It never
accepts a `dnf copr` command, a local file path, or an arbitrary shell command.
The `.repo` URL is fetched as your user, with a bounded response, UTF-8
requirement, and normalised line endings, before Polkit authorisation. The
installed helper then permits only a small repository-option allowlist, requires
HTTPS sources and package-signature verification, rejects duplicate IDs, and
creates one root-owned file under `/etc/yum.repos.d` atomically without
overwriting.

This is RPM-installation-only: a Flatpak, AppImage, or source checkout has no
installed helper and must not launch a host helper. After the helper reports
back, Dendro refreshes the daemon-backed repository list instead of assuming a
local file change altered daemon state.

### Build identity

`dendro --version` reports the release version with labelled Git commit and tree
IDs when available. Source checkouts read them from Git; wheel, RPM, Flatpak, and
AppImage builds stamp the same data at build time. A `dirty` marker means tracked
files changed after the reported commit. This identifies the source snapshot; it
does not certify the build environment or binary reproducibility.

Read-only CLI commands are also available for diagnostics and inventory
(`dendro diagnostics --json`, `dendro repos`, `dendro search <query>`,
`dendro updates`, `dendro list`, `dendro manifest export -o manifest.json`).
These commands do not start the GUI and do not perform package mutations.

### Diagnosing the DNF5 daemon

If Dendro reports:

```text
DNF5 daemon is unavailable: the name org.rpm.dnf.v0 was not provided by any .service files
```

the system bus visible to Dendro cannot locate the activation service. On a
booted Fedora system:

```bash
rpm -q dnf5daemon-server dnf5daemon-server-polkit
rpm -ql dnf5daemon-server 2>/dev/null | grep -F '/org.rpm.dnf.v0.service'
test -S /run/dbus/system_bus_socket && echo 'system D-Bus is available'
ps -p 1 -o pid,comm,args=
sudo systemctl start dnf5daemon-server.service
systemctl status --no-pager dnf5daemon-server.service
```

A desktop container is not a supported package-management target. It would need
its own system D-Bus, DNF5 activation, Polkit policy, and lifecycle; a graphical
shell is not enough. `lscr.io/linuxserver/webtop:fedora-kde`, for example, is a
desktop container rather than a booted Fedora installation. Installing the daemon
packages there identifies a missing contract but does not make it a supported
system. Use a Fedora VM or installed desktop for repository and update testing
when PID 1 is not systemd. Do not mount the host bus socket, RPM database, or
filesystem into the container, and do not use `--privileged` to bypass the
boundary.

---

## How Dendro compares to other Fedora package tools

Fedora ships several ways to manage packages. They are not alternatives to each
other so much as tools for different jobs, and most people end up with more than
one installed.

| | What it is good at | Where Dendro differs |
| :--- | :--- | :--- |
| **`dnf` (command line)** | Scripting, anything on a server, exact control | Dendro is a GUI over the same DNF5 daemon, not a replacement. The tree, filters, plan review, Comps groups, history diffs, offline staging, and guided release upgrades are for when you want to *see* the effect of a change before running it. |
| **GNOME Software / KDE Discover** | Finding and installing end-user applications from a curated catalogue | Dendro works with the packages you already have: all of them, including libraries, daemons, development packages and RPM Fusion. Its categories come from evidence in the package manifests, not from an app-store listing. |
| **`dnfdragora`** | A traditional DNF package browser | Dendro shows dependency relationships as a tree, classifies packages by what they actually install, and reviews the resolved transaction plan with download and disk-size impact before applying it. |
| **`rpm -q --whatrequires` / `rpm -V`** | Precise answers on the command line | Dendro exposes file ownership, reverse dependencies and `rpm -V --nomtime` verification in the same window as the package, without a terminal. |
| **`rpm-ostree`** | Managing deployments on Fedora Atomic | Dendro reads OSTree deployment state, layered packages and overrides read-only, and deliberately refuses to mutate an immutable host. |

Dendro never builds a privileged `dnf` command line. Every package change goes
through `org.rpm.dnf.v0`, so the DNF5 daemon keeps ownership of RPM locking and
Polkit authorization — the same mechanism `dnf` uses.

---

## Search syntax

The search bar filters installed packages as you type, resolves file ownership
directly, and queries enabled repositories on demand. Combine filters with
whitespace, for example `arch:noarch status:available`; every filter must match.

| Query | Description |
| :--- | :--- |
| `firefox` | Matches package names, summaries, and descriptions |
| `/usr/bin/git` or `file:/usr/lib64/libc.so.6` | RPM file-ownership lookup; selects the owning package |
| <kbd>Enter</kbd> on `blender` | Searches enabled repositories for uninstalled packages to review and install |
| `type:gui`, `type:cli` (`interface:`) | Interface form factor: desktop app, CLI tool, daemon (`service`), or library |
| `pillar:apps`, `pillar:hardware` (`parent:`) | Primary system pillar |
| `sub:desktop_internet` (`subcategory:`) | Granular subcategory key |
| `status:update`, `status:upgradable` | Installed packages with pending updates |
| `security:yes`, `severity:critical` | Pending security updates (`security:yes`/`no`) or severity (`critical`, `important`, `moderate`, `low`, `none`) |
| `status:user`, `status:manual` | Explicitly installed packages, including layered or overridden ones on Fedora Atomic |
| `status:dep`, `status:dependency`, `status:weak`, `status:group` | Packages installed as dependencies, weak dependencies, or group members |
| `status:layered`, `status:override`, `status:base` | OSTree deployment provenance on Fedora Atomic hosts |
| `status:locked`, `status:versionlocked` | Packages matched by active `/etc/dnf/versionlock.toml` rules |
| `status:orphan` | Unneeded leaf dependencies |
| `status:queued` | Packages staged for installation, removal, upgrade, reinstall, downgrade, or distro-sync |
| `arch:x86_64`, `arch:noarch` | Target CPU architecture |
| `cat:graphics_drivers`, `cat:cli_general`, `cat:unclassified` (`category:`) | The same registered category rule the sidebar uses |
| `evidence:appstream`, `evidence:insufficient_metadata` (`source:`) | Strongest classification evidence source |
| `scope:remote_metadata`, `scope:installed_manifest` (`metadata:`) | Facts available during classification |
| `tag:python`, `tag:rust`, `tag:database` | Ecosystem or associated XDG category |
| `provides:libssl.so.3`, `whatprovides:/usr/bin/jq`, `whatrequires:openssl-libs` | RPM capability / file / reverse-dependency matching locally and on remote Enter search |
| `size:>100M`, `size:<50K` | Installed disk size in `B`, `K`, `M`, or `G` |
| `repo:copr`, `repo:fusion` | Installed from COPR or RPM Fusion |
| `license:gpl`, `license:mit` | Software license identifier |

---

## Keyboard shortcuts

| Shortcut | Action |
| :--- | :--- |
| <kbd>Ctrl</kbd> + <kbd>F</kbd> | Focus the search bar |
| <kbd>F1</kbd> | Open the search filter reference and clickable examples (when the search bar has focus) |
| <kbd>Ctrl</kbd> + <kbd>B</kbd> | Toggle or restore the category sidebar |
| <kbd>Ctrl</kbd> + <kbd>R</kbd> | Reload and re-index the system RPM database |
| <kbd>Ctrl</kbd> + <kbd>H</kbd> | Open DNF transaction history |
| <kbd>Ctrl</kbd> + <kbd>G</kbd> | Open browsable Fedora Comps software groups |
| <kbd>Ctrl</kbd> + <kbd>Shift</kbd> + <kbd>U</kbd> | Open the guided Fedora system release upgrade assistant |
| <kbd>Ctrl</kbd> + <kbd>O</kbd> | Open a local `.rpm` package file |
| <kbd>Ctrl</kbd> + <kbd>E</kbd> | Export or import/compare a reproducible system manifest (JSON, TOML, or Kickstart export) |
| <kbd>Ctrl</kbd> + <kbd>Shift</kbd> + <kbd>L</kbd> | Open DNF5 `/etc/dnf/versionlock.toml` rule manager |
| <kbd>Ctrl</kbd> + <kbd>Shift</kbd> + <kbd>D</kbd> | Open read-only `.rpmnew` / `.rpmsave` configuration drift scanner |
| <kbd>Ctrl</kbd> + <kbd>I</kbd> | Toggle the package inspector panel |
| <kbd>Ctrl</kbd> + <kbd>,</kbd> | Open Preferences & About Dendro |
| <kbd>F11</kbd> | Toggle fullscreen window mode |
| <kbd>Enter</kbd> | Search enabled repositories for the query text |
| <kbd>Space</kbd> | Queue or unqueue install, remove, or upgrade for the selected package (when the package tree has focus) |
| Double-click | Jump to a package from the dependency tree, Capabilities, or **Required By** list |

---

## Development

Fedora 44 and 45 ship everything below except Bandit, which is test-only:

```bash
sudo dnf install -y appstream desktop-file-utils flatpak-builder mypy \
  python3-defusedxml python3-devel python3-gobject python3-jeepney python3-pip \
  python3-pyqt6-base python3-pytest python3-pytest-qt python3-rpm \
  pyproject-rpm-macros python3-pyyaml python3-setuptools python3-wheel rpm rpm-build ruff

python3 -m venv --system-site-packages .dendro-ci-venv
.dendro-ci-venv/bin/python -m pip install "bandit>=1.7"
```

Building the wheel or the RPM needs **setuptools 77 or newer**: the PEP 639
license metadata (`license = "GPL-3.0-or-later"` with `license-files`) is what
previous releases reject, and 77.0.1 is the oldest such release still on PyPI.
Fedora 44 and 45 both ship 80.10.2, and the release workflow builds with 84.2.1;
`python -m build --no-isolation` after `pip install "setuptools>=77"` reproduces
it anywhere else. The AppImage and Flatpak surfaces copy the source tree instead
of building a wheel, so they never need setuptools at all.

### Running the checks CI runs

```bash
XDG_CONFIG_HOME="$(mktemp -d)"
XDG_CACHE_HOME="$(mktemp -d)"
export XDG_CONFIG_HOME XDG_CACHE_HOME
trap 'rm -rf "$XDG_CONFIG_HOME" "$XDG_CACHE_HOME"' EXIT

python3 -m compileall -q dendro tools setup.py
ruff check .
ruff format --check .
python3 -m mypy
python3 tools/dendro-i18n.py check
bash -n data/AppRun data/dendro.bash build_appimage.sh \
  ci/prepare_appstream_validator.sh ci/smoke_test_appimage.sh
python3 -c 'import defusedxml.ElementTree as ET; ET.parse("data/org.dendro.policy")'
.dendro-ci-venv/bin/python -m bandit -q -c pyproject.toml -r dendro tools setup.py -lll
QT_QPA_PLATFORM=offscreen PYTHONPATH=. python3 -m pytest -q tests
desktop-file-validate data/io.github.xyasharx.Dendro.desktop
appstreamcli validate --no-net data/io.github.xyasharx.Dendro.metainfo.xml
flatpak-builder --show-manifest io.github.xyasharx.Dendro.yml >/dev/null
```

The unit suite uses a fake typed D-Bus transport and does not execute a real RPM
transaction. The Flatpak tests use fake command runners and a fixed binary check,
so they run without Flatpak installed. Before a release, exercise the daemon,
Polkit, and Flatpak lifecycle on a configured Fedora host, including a refused
Polkit prompt from a non-administrator account.

### Auditing taxonomy coverage

On a Fedora RPM host, generate a reproducible summary of the installed corpus
before changing taxonomy rules:

```bash
python3 tools/dendro-taxonomy-audit.py \
  --installed-rpm-database \
  --with-system-catalogs \
  --output taxonomy-audit.json
```

The audit reads RPM metadata only and never runs package payloads. Its
unresolved clusters are an evidence-discovery aid, not automatic category
assignments. `automatically_classified` counts decisions whose evidence is not
`insufficient_metadata`; it does not measure correctness, and an incorrect
decision increases it too. The report also counts
associated XDG categories and conflicts among a bounded set of evaluated role
candidates; these counts are not a complete conflict audit. Saved JSONL corpora
can be audited with `--input corpus.jsonl`.

#### Evaluating labelled examples

`tools/dendro-taxonomy-evaluate.py corpus.json` evaluates independently supplied,
versioned labels rather than deriving expected values from the classifier. **No
reviewed Fedora gold corpus is shipped yet**: the evaluator and synthetic tests
are infrastructure, not an accuracy claim. Before interpreting scores, domain
reviewers must collect and document representative cases across Fedora releases,
architectures, repositories (including third-party), scopes, mixed roles and
ambiguities, with review independent of the classification decisions. Preserve
input and provenance snapshots, split development and held-out cases, and review
and version label changes rather than silently updating them to pass a gate.
`review_status` and reviewer fields record assertions supplied by the corpus;
the tool cannot verify the reviewer, independence, source authenticity, sampling
representativeness or correctness of labels. For example, this is a synthetic
**draft**, not a reviewed Fedora package or a benchmark:

```json
{
  "schema_version": 1,
  "corpus_version": "synthetic-example-1",
  "review_status": "draft",
  "cases": [{
    "case_id": "unknown-remote-example",
    "record": {"name": "opaque-example", "input_scope": "remote_metadata"},
    "expected_primary": "__abstain__",
    "expected_leaf": null
  }]
}
```

The corpus is a JSON object with `schema_version: 1`, `corpus_version`,
`review_status` (`draft` or `reviewed`) and `cases`. Each case contains a unique
`case_id`, `record` in the `PackageClassificationRecord` schema (including an
explicit `input_scope`), and `expected_primary` and `expected_leaf`. Each
expectation is a registered category ID, `"__abstain__"` when the reviewer expects
no specific decision, or `null` when it is not scored. The desktop parent
`user_apps` is a primary category, but at leaf level it counts as abstention.
Reviewed cases require `distribution`, `reviewer`, `justification`, nonempty
`sources` references and at least one scored expectation. Optional `epoch`,
`version`, `release` and `comparison_group` identify cross-scope comparisons;
a group requires identical nonempty name, epoch, version, release, architecture,
repository and distribution, with at most one case per scope. Such a match is
still a corpus assertion, not independently verified RPM identity. A difference
between scopes is shown, not automatically considered an error.

For each dimension the report includes counts, accuracy, abstention rate,
accuracy given a non-abstaining decision, per-label precision and recall, and a
confusion matrix whose rows are expected labels and columns are predictions.
Unscored `null` labels are excluded; expected abstention is a scored outcome.
Precision and recall use the standard TP/(TP+FP) and TP/(TP+FN) definitions;
confusion-matrix orientation follows the
[scikit-learn documentation](https://scikit-learn.org/stable/modules/generated/sklearn.metrics.confusion_matrix.html).
Undefined ratios are JSON `null`, not zero. Results are also sliced by scope,
distribution, architecture, repository and **primary-role** evidence, with
per-case predictions and bounded role candidates for inspection. These are
unweighted descriptive results for the submitted sample, not population
estimates or confidence intervals.

The CLI uses only the supplied RPM facts, with empty AppStream/Comps catalogs
and no host desktop lookup, and records that evidence context and the SHA-256 of
the corpus bytes. It does not yet replay catalog snapshots, so it cannot measure
full production AppStream/Comps classification or established real-world
accuracy. Capture the same classifier revision and environment for comparisons.
Optional `--min-primary-accuracy`, `--min-leaf-accuracy`,
`--max-primary-abstention-rate` and `--max-leaf-abstention-rate` gates fail closed
for draft corpora, undefined metrics or fewer than `--min-scored` examples.
Choose thresholds and sample sizes through review; an abstention ceiling alone
can reward unsupported guesses. No accuracy gate is enabled by default.

### Translating Dendro

Every user-facing string is written in English in the code and looked up in a
JSON catalog under `dendro/locales/`. Adding or fixing a translation needs no
build tools, no Qt linguist, and no extraction step:

```bash
# Show every string that needs a translation.
python3 tools/dendro-i18n.py list

# Check that each catalog still covers the code. Non-zero exit means drift.
python3 tools/dendro-i18n.py check

# Per-language coverage summary.
python3 tools/dendro-i18n.py stats
```

A catalog maps the English source text to the translation, so a translator can
see exactly which string they are changing:

```json
{
  "locale": "pt_BR",
  "plural_boundary": 2,
  "plurals": {
    "item": { "one": "item", "other": "itens" }
  },
  "messages": {
    "System Up to Date": "Sistema atualizado"
  }
}
```

Languages with multi-form CLDR cardinal rules (such as Russian `one`/`few`/`many`/`other`) supply those forms under `"plurals"`, falling back to `"plural_boundary"` when omitted.

Shipped languages are English, Spanish, Brazilian Portuguese, European
Portuguese, French, German, Hindi, and Russian. Brazilian and European
Portuguese are separate catalogs rather than one shared file, because they
differ in ordinary vocabulary (`arquivo`/`ficheiro`, `tela`/`ecrã`,
`usuário`/`utilizador`), in how the progressive is formed, and in which
preposition a verb takes. To add a language, create
`dendro/locales/<locale>.json` with full coverage, register the locale in
`dendro/core/i18n.py`, and ensure `[tool.setuptools.package-data]` in
`pyproject.toml` covers it so packaged builds ship it. `tests/test_i18n.py` fails if a
catalog drifts behind the code, repeats the English text, ships an empty value,
leaves German transliterated as `ae`/`oe`/`ue`, drops the opening `¿` from a
Spanish question, or stops writing Russian and Hindi in their own scripts.

Accuracy is part of the work, not a finishing touch. A translation that reads
like English with the words swapped is a defect: plurals follow each language's
own rule, quoted interface text uses `« »` in Russian and the local convention
elsewhere, and terminology stays consistent — *package*, *repository*,
*transaction*, and *daemon* are never alternated with synonyms in the same
catalog. `python3 tools/dendro-i18n.py check` proves the catalogs match the
code; only a screenshot proves the window is actually translated, so run one in
a non-English locale before calling a translation done.

### Building packages

```bash
# RPM: archive the tree using the name dendro.spec expects
version="$(rpmspec -q --qf '%{VERSION}' dendro.spec)"
mkdir -p "$HOME/rpmbuild/SOURCES"
git archive --format=tar.gz --prefix="Dendro-${version}/" HEAD \
  > "$HOME/rpmbuild/SOURCES/dendro-${version}.tar.gz"
rpmbuild -ba dendro.spec

# AppImage: x86_64 only, verifies its pinned downloads before use
sudo dnf install -y appstream desktop-file-utils curl dpkg findutils tar
bash build_appimage.sh
sha256sum Dendro-x86_64.AppImage
```

### Repository layout

```text
dendro/   Application package (main.py, core/ RPM/DNF/Flatpak/AppImage logic, ui/ PyQt6 interface)
data/     Desktop entry, AppStream metadata, Polkit policy, man page, icons, screenshots
tools/    Repository/versionlock/mark helpers, taxonomy audit & evaluation, i18n, pin updater, release-tag check
tests/    Unit and headless Qt tests
```

The primary modules are `dendro/cli.py` (read-only CLI),
`dendro/core/rpm_inspection.py` and `dendro/core/*_workers.py`
(re-exported through `dendro/core/backend.py` for RPM and DNF5 reads),
`dendro/core/package_classifier.py` (evidence-aware taxonomy and removal guidance),
`dendro/core/package_icons.py` and `dendro/ui/package_icons.py` (offline HiDPI icon
resolution and async decode), `dendro/core/ecosystems.py` (the declarative
ecosystem registry), `dendro/core/dnf5daemon.py` with
`dendro/core/dnf5daemon_{types,transport,parsers}.py` (typed `org.rpm.dnf.v0`
client), `dendro/core/fedora_releases.py`,
`dendro/core/release_upgrade_readiness.py`, `dendro/core/offline_diagnostics.py`,
`dendro/core/host_support.py`, `dendro/core/system_reboot.py`,
`dendro/core/restart_awareness.py`, `dendro/core/network_updates.py`,
`dendro/core/system_manifest.py`, `dendro/core/manifest_import.py`,
`dendro/core/flatpak_{maintenance,remotes,permissions}.py`,
`dendro/core/github_api.py`, `dendro/core/appimage_{elf,inventory,updater,workers}.py`,
`dendro/ui/appimage_dialog.py`,
`dendro/ui/inspector_panel.py` (metadata, capabilities, virtualized manifest & `rpm -V`,
scriptlets, CVEs, multi-hop dependencies), and `dendro/ui/main_window.py` with
`dendro/ui/main_window_*.py` and `dendro/ui/window_placement.py` (controller, layout, and dialogs).

---

## Frequently asked questions

### Is Dendro a replacement for `dnf`?

No. Dendro is a graphical front end to the same Fedora DNF5 system daemon that
`dnf` talks to, and it is meant for the times you want to see the effect of a
change before making it. For scripting and remote servers, use `dnf`.

### Does Dendro run as root?

Never. The Daemon, not Dendro, holds the RPM lock and asks Polkit for
authorization. Dendro has no setuid component, never reads or stores your
password, and never constructs a privileged `dnf` command line.

### Does it work on Fedora Silverblue, Kinoite, or other Atomic desktops?

Yes, in a deliberately limited mode. On Fedora Atomic or any host with a
read-only `/usr`, package changes are disabled because the image owns `/usr`.
Browsing, dependency trees, local `.rpm` inspection, `rpm -V --nomtime`,
deployment and layered-package inspection, full Flatpak management, and
user-space AppImage management still work.

### Do I need `dnf5daemon-server`?

Yes. Package changes go through the DNF5 daemon on `org.rpm.dnf.v0`, which is
what keeps Polkit authorization and RPM locking in Fedora's own code rather than
in a GUI running as your user. `sudo dnf install dnf5daemon-server` if it is
missing.

### Can Dendro manage Flatpak applications?

Yes, in a separate window, and Flatpak apps are never mixed into the RPM
dependency tree. You can list apps and runtimes, update or uninstall them,
prune unused runtimes (`flatpak uninstall --unused`), manage remotes and
install apps, and configure per-user sandbox permissions. System-wide Flatpak
operations are authorized by Flatpak's own Polkit helper.

### Can Dendro manage AppImage applications?

Yes, in an isolated companion window opened from **AppImage Manager…**. Dendro
scans user folders such as `~/Applications` and `~/.local/bin`, reads embedded
Type 1/2 update metadata and AppManager records, and updates binaries over
HTTPS `.zsync` and GitHub Releases. An optional GitHub token can be stored in
the desktop keyring. AppImages never mix into the RPM tree, and this remains
available on Fedora Atomic.

### Which languages does the interface support?

English is the source language. Dendro also ships Spanish, Brazilian Portuguese,
European Portuguese, French, German, Hindi, and Russian, and can switch language
without restarting the application.

### How is Dendro installed?

The recommended route is the [COPR repository](#copr-repository-recommended),
which keeps Dendro updated through `dnf`. A standalone AppImage is available from
the [releases page](https://github.com/xyasharx/Dendro/releases), and Dendro can
be run from source.

### How are packages categorised without category metadata?

Fedora packages no longer carry a category tag, so Dendro classifies them from
evidence in their manifests — where files are installed, what ELF objects they
export, and which language ecosystems they belong to. When the evidence is
missing it says `Needs Classification` and shows why, instead of guessing.

---

## Contributing

Bug reports, technical suggestions, and pull requests are welcome.

1. Fork the repository.
2. Create a branch: `git checkout -b feature/your-feature`.
3. Make the change and add or update tests where behaviour changes.
4. Run the checks in [Development](#development).
5. Commit, push, and open a pull request.

Changes that touch classification rules should include the audit output
described in [Auditing taxonomy coverage](#auditing-taxonomy-coverage).

---

## License

GNU General Public License v3.0 (GPL-3.0-or-later). See [LICENSE](LICENSE).
