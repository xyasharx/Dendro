"""Structured handoff guidance for host environments Dendro cannot mutate.

Dendro's package-management boundary is intentionally strict: it manages Fedora
RPM packages through DNF5 only on supported mutable hosts, and it never tries to
mutate an immutable ``/usr`` through the live DNF transaction path.  This module
turns that boundary into actionable, read-only guidance so constrained hosts can
still point users at the native workflow for their platform.

The data here is descriptive only.  It must never be used to construct or
execute privileged commands automatically.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Final

from dendro.core.host_environment import HostEnvironmentKind
from dendro.core.i18n import tr

if TYPE_CHECKING:
    from dendro.core.host_environment import HostEnvironment


@dataclass(frozen=True, slots=True)
class NativeWorkflowAction:
    """One recommended native next step for a constrained host."""

    label: str
    detail: str = ""
    command: str = ""
    url: str = ""


@dataclass(frozen=True, slots=True)
class HostSupportGuidance:
    """Read-only handoff guidance for a host support boundary."""

    summary: str
    actions: tuple[NativeWorkflowAction, ...] = ()
    docs_url: str = ""
    docs_label: str = ""


_ATOMIC_DESKTOP_DOCS_URL: Final[str] = (
    "https://docs.fedoraproject.org/en-US/atomic-desktops/getting-started/"
)
_ATOMIC_UPDATES_DOCS_URL: Final[str] = (
    "https://docs.fedoraproject.org/en-US/atomic-desktops/updates-upgrades-rollbacks/"
)
_BOOTC_DOCS_URL: Final[str] = "https://docs.fedoraproject.org/en-US/bootc/"
_BOOTC_GETTING_STARTED_URL: Final[str] = (
    "https://docs.fedoraproject.org/en-US/bootc/getting-started/"
)
_FLATPAK_DOCS_URL: Final[str] = "https://docs.fedoraproject.org/en-US/flatpak/"


def native_workflow_guidance(
    environment: HostEnvironment,
) -> HostSupportGuidance | None:
    """Return native workflow handoff guidance for ``environment``.

    Returns ``None`` when the host has no Dendro-managed mutation boundary that
    needs handoff guidance (for example, a normal mutable Fedora RPM host).
    """

    if environment.kind is HostEnvironmentKind.ATOMIC_OSTREE:
        return HostSupportGuidance(
            summary=tr(
                "Dendro keeps RPM package changes read-only on Fedora Atomic/OSTree hosts. "
                "Use the native image and application workflows for changes instead of live DNF mutations."
            ),
            actions=(
                NativeWorkflowAction(
                    label=tr("Install GUI applications with Flatpak"),
                    detail=tr(
                        "Preferred for desktop applications. Flatpak apps update independently from the base OS image."
                    ),
                    command="flatpak install flathub <app-id>",
                    url=_FLATPAK_DOCS_URL,
                ),
                NativeWorkflowAction(
                    label=tr("Use Toolbx or Distrobox for CLI/dev tools"),
                    detail=tr(
                        "Install compilers, CLI tools, and project dependencies inside a mutable container instead of layering them on the host."
                    ),
                    command="toolbox enter",
                    url=_ATOMIC_DESKTOP_DOCS_URL,
                ),
                NativeWorkflowAction(
                    label=tr("Layer host packages only when necessary (rpm-ostree)"),
                    detail=tr(
                        "Use package layering sparingly for host-level needs such as drivers or VPN clients. Layering creates a new deployment and requires a reboot (or --apply-live for a temporary live change). Dendro does not perform rpm-ostree mutations."
                    ),
                    command="rpm-ostree install <package>",
                    url=_ATOMIC_DESKTOP_DOCS_URL,
                ),
                NativeWorkflowAction(
                    label=tr("Apply OS updates as atomic deployments"),
                    detail=tr(
                        "System updates are delivered as OSTree deployments, not per-package live DNF transactions."
                    ),
                    command="rpm-ostree upgrade",
                    url=_ATOMIC_UPDATES_DOCS_URL,
                ),
            ),
            docs_url=_ATOMIC_DESKTOP_DOCS_URL,
            docs_label=tr("Fedora Atomic Desktop documentation"),
        )

    if environment.kind is HostEnvironmentKind.READ_ONLY_USR:
        if environment.bootc_composefs:
            return HostSupportGuidance(
                summary=tr(
                    "Dendro keeps RPM package changes read-only on bootc image-mode hosts. "
                    "Use bootc/image workflows for OS changes instead of mutating /usr."
                ),
                actions=(
                    NativeWorkflowAction(
                        label=tr("Apply OS updates with bootc"),
                        detail=tr(
                            "bootc deploys updated bootable container images as the system OS."
                        ),
                        command="bootc upgrade",
                        url=_BOOTC_DOCS_URL,
                    ),
                    NativeWorkflowAction(
                        label=tr("Switch to a different OS image with bootc"),
                        detail=tr(
                            "Use this to rebase the host to another bootable container image."
                        ),
                        command="bootc switch <image>",
                        url=_BOOTC_GETTING_STARTED_URL,
                    ),
                    NativeWorkflowAction(
                        label=tr(
                            "Build a derived image for persistent package changes"
                        ),
                        detail=tr(
                            "For persistent RPM changes, build a derived Containerfile/image and deploy it with bootc. Do not treat a transient overlay as a durable package-management workflow."
                        ),
                        url=_BOOTC_DOCS_URL,
                    ),
                    NativeWorkflowAction(
                        label=tr("Use Flatpak/containers for applications"),
                        detail=tr(
                            "Prefer Flatpak for GUI apps and Toolbx/Distrobox for CLI development tools when possible."
                        ),
                        url=_FLATPAK_DOCS_URL,
                    ),
                ),
                docs_url=_BOOTC_DOCS_URL,
                docs_label=tr("Fedora bootc documentation"),
            )

        return HostSupportGuidance(
            summary=tr(
                "Dendro keeps RPM package changes read-only because /usr is mounted read-only on this host. "
                "Use the operating system's native image or deployment workflow for changes."
            ),
            actions=(
                NativeWorkflowAction(
                    label=tr("Use the OS-native update/deployment workflow"),
                    detail=tr(
                        "This host appears to be immutable or image-managed. Apply updates through the platform's supported deployment mechanism rather than live RPM mutations."
                    ),
                ),
                NativeWorkflowAction(
                    label=tr("Use Flatpak/containers for applications"),
                    detail=tr(
                        "Where available, prefer Flatpak for GUI apps and Toolbx/Distrobox for CLI development tools."
                    ),
                    url=_FLATPAK_DOCS_URL,
                ),
            ),
            docs_url="",
            docs_label="",
        )

    if environment.kind is HostEnvironmentKind.UNBOOTED_CONTAINER:
        return HostSupportGuidance(
            summary=tr(
                "Dendro treats this unbooted container as an inspection target, not a package-management target. "
                "This avoids cross-talk with the host system bus and unintended host mutations."
            ),
            actions=(
                NativeWorkflowAction(
                    label=tr(
                        "Run Dendro on the host or a booted system for package changes"
                    ),
                    detail=tr(
                        "Use a normal Fedora host, a booted systemd container, or the host's own package-management tools for mutations."
                    ),
                ),
                NativeWorkflowAction(
                    label=tr("Use this view for read-only inspection"),
                    detail=tr(
                        "Installed RPM inspection and local metadata views remain available inside the container."
                    ),
                ),
            ),
            docs_url="",
            docs_label="",
        )

    if environment.kind is HostEnvironmentKind.FLATPAK_SANDBOX:
        return HostSupportGuidance(
            summary=tr(
                "Flatpak Dendro can manage packages through the permitted DNF5 system service, but it cannot launch host privileged helper tools for repository file or versionlock edits."
            ),
            actions=(
                NativeWorkflowAction(
                    label=tr(
                        "Use a native Dendro install for privileged helper workflows"
                    ),
                    detail=tr(
                        "Repository file add/delete and versionlock/mark helper actions require a native host install that can launch the packaged helpers through Polkit."
                    ),
                ),
                NativeWorkflowAction(
                    label=tr(
                        "Manage repository files on the host directly when needed"
                    ),
                    detail=tr(
                        "If you cannot use a native Dendro install, use the host's supported repository configuration workflow (for example, dnf config-manager or the distro's documented repo setup)."
                    ),
                ),
            ),
            docs_url="",
            docs_label="",
        )

    return None


def format_guidance_text(
    guidance: HostSupportGuidance, *, include_commands: bool = True
) -> str:
    """Render guidance as plain text for dialogs/banners."""

    lines: list[str] = [guidance.summary]
    action_urls: set[str] = set()
    if guidance.actions:
        lines.append("")
        lines.append(tr("Recommended native workflows:"))
        for action in guidance.actions:
            lines.append(f"- {action.label}")
            if action.detail:
                lines.append(f"  {action.detail}")
            if include_commands and action.command:
                lines.append(f"  {tr('Example:')} {action.command}")
            if action.url:
                lines.append(f"  {tr('Docs:')} {action.url}")
                action_urls.add(action.url)
    if guidance.docs_url and guidance.docs_url not in action_urls:
        lines.append("")
        lines.append(f"{tr('Docs:')} {guidance.docs_url}")
    return "\n".join(lines)


__all__ = (
    "HostSupportGuidance",
    "NativeWorkflowAction",
    "format_guidance_text",
    "native_workflow_guidance",
)
