"""Tests for constrained-host native workflow guidance.

These tests protect the support boundary: Dendro must explain what to do on
hosts it cannot mutate, without offering or executing unsafe mutation paths.
"""

from __future__ import annotations

from dendro.core import host_support
from dendro.core.host_environment import HostEnvironment, HostEnvironmentKind
from dendro.core.host_support import (
    HostSupportGuidance,
    NativeWorkflowAction,
    format_guidance_text,
    native_workflow_guidance,
)


def _atomic_env() -> HostEnvironment:
    return HostEnvironment(
        kind=HostEnvironmentKind.ATOMIC_OSTREE,
        os_pretty_name="Fedora Silverblue 43",
        ostree_booted=True,
        usr_read_only=True,
    )


def _bootc_env() -> HostEnvironment:
    return HostEnvironment(
        kind=HostEnvironmentKind.READ_ONLY_USR,
        os_pretty_name="Fedora bootc",
        usr_read_only=True,
        bootc_composefs=True,
    )


def _readonly_usr_env() -> HostEnvironment:
    return HostEnvironment(
        kind=HostEnvironmentKind.READ_ONLY_USR,
        os_pretty_name="Example Immutable OS",
        usr_read_only=True,
    )


def _unbooted_container_env() -> HostEnvironment:
    return HostEnvironment(
        kind=HostEnvironmentKind.UNBOOTED_CONTAINER,
        os_pretty_name="Fedora Linux 43 (Container Image)",
        in_container=True,
        container_booted_systemd=False,
    )


def test_traditional_host_has_no_mutation_handoff() -> None:
    assert native_workflow_guidance(HostEnvironment.traditional()) is None


def test_atomic_ostree_guidance_points_to_native_workflows() -> None:
    guidance = native_workflow_guidance(_atomic_env())

    assert guidance is not None
    assert "read-only" in guidance.summary.lower()
    assert "dnf" in guidance.summary.lower()

    labels = [action.label for action in guidance.actions]
    assert any("flatpak" in label.lower() for label in labels)
    assert any(
        "toolbx" in label.lower() or "distrobox" in label.lower() for label in labels
    )
    assert any("rpm-ostree" in label.lower() for label in labels)
    assert any("update" in label.lower() for label in labels)

    commands = [action.command for action in guidance.actions]
    assert "rpm-ostree upgrade" in commands
    assert any(cmd.startswith("rpm-ostree install") for cmd in commands)

    urls = [action.url for action in guidance.actions if action.url]
    assert urls
    assert all(url.startswith("https://") for url in urls)
    assert any("atomic-desktops" in url for url in urls)
    assert guidance.docs_url.startswith("https://")

    rendered = format_guidance_text(guidance)
    assert "Recommended native workflows:" in rendered
    assert "rpm-ostree upgrade" in rendered
    assert "https://" in rendered


def test_bootc_guidance_uses_bootc_workflow_not_dnf_mutation() -> None:
    guidance = native_workflow_guidance(_bootc_env())

    assert guidance is not None
    assert "bootc" in guidance.summary.lower()
    labels = " ".join(action.label.lower() for action in guidance.actions)
    details = " ".join(action.detail.lower() for action in guidance.actions)
    commands = [action.command for action in guidance.actions]

    assert "bootc upgrade" in commands
    assert any("bootc switch" in cmd for cmd in commands)
    assert (
        "derived image" in labels
        or "derived image" in details
        or "containerfile" in details
    )
    assert "dnf install" not in " ".join(commands).lower()
    assert guidance.docs_url == "https://docs.fedoraproject.org/en-US/bootc/"
    assert any(
        action.url.startswith("https://docs.fedoraproject.org/en-US/bootc/")
        for action in guidance.actions
    )


def test_generic_readonly_usr_guidance_is_conservative() -> None:
    guidance = native_workflow_guidance(_readonly_usr_env())

    assert guidance is not None
    assert "read-only" in guidance.summary.lower()
    commands = [action.command for action in guidance.actions if action.command]
    # Generic immutable hosts: do not guess a platform-specific mutation command.
    assert commands == []
    assert any(
        "native" in action.label.lower() or "workflow" in action.label.lower()
        for action in guidance.actions
    )


def test_unbooted_container_guidance_is_inspection_only() -> None:
    guidance = native_workflow_guidance(_unbooted_container_env())

    assert guidance is not None
    assert "inspection" in guidance.summary.lower()
    rendered = format_guidance_text(guidance).lower()
    assert "host" in rendered
    assert "booted" in rendered
    assert "read-only inspection" in rendered


def test_flatpak_sandbox_guidance_explains_helper_boundary() -> None:
    guidance = native_workflow_guidance(HostEnvironment.flatpak())

    assert guidance is not None
    rendered = format_guidance_text(guidance).lower()
    assert "privileged helper" in rendered
    assert "repository" in rendered
    assert "native dendro install" in rendered


def test_host_environment_exposes_native_workflow_handoff() -> None:
    assert HostEnvironment.traditional().native_workflow_handoff() == ""

    handoff = _atomic_env().native_workflow_handoff()
    assert "rpm-ostree upgrade" in handoff
    assert "Recommended native workflows:" in handoff


def test_format_guidance_text_keeps_distinct_top_level_docs_url_without_duplicating() -> (
    None
):
    distinct = HostSupportGuidance(
        summary="Read-only host.",
        actions=(NativeWorkflowAction(label="Use native tool"),),
        docs_url="https://docs.fedoraproject.org/en-US/example/",
    )
    rendered = format_guidance_text(distinct)
    assert rendered.endswith("Docs: https://docs.fedoraproject.org/en-US/example/")

    atomic = native_workflow_guidance(_atomic_env())
    assert atomic is not None
    atomic_text = format_guidance_text(atomic)
    assert not atomic_text.endswith(f"\n\nDocs: {atomic.docs_url}")

    assert set(host_support.__all__) == {
        "HostSupportGuidance",
        "NativeWorkflowAction",
        "format_guidance_text",
        "native_workflow_guidance",
    }
