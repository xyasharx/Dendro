from __future__ import annotations

from types import SimpleNamespace

from dendro.core.dnf5daemon_types import (
    DnfRepository,
    TransactionItem,
    TransactionPlan,
    TransactionRequest,
)
from dendro.core.fedora_releases import CurrentFedoraRelease
from dendro.core.host_environment import HostEnvironment, HostEnvironmentKind
from dendro.core.release_upgrade_readiness import (
    DiskSpaceCheck,
    ReadinessSeverity,
    RepoRiskSummary,
    _disk_space_findings,
    _probe_network,
    analyze_plan_repo_impact,
    assess_release_upgrade_plan_readiness,
    assess_release_upgrade_readiness,
    classify_repo_origin,
    plan_impact_findings,
    summarize_repositories,
)


def _repo(
    repo_id: str,
    *,
    name: str = "",
    enabled: bool = True,
    baseurl: str = "",
    metalink: str = "",
    mirrorlist: str = "",
    urls: tuple[str, ...] = (),
) -> DnfRepository:
    return DnfRepository(
        identifier=repo_id,
        name=name or repo_id,
        enabled=enabled,
        baseurl=baseurl,
        repo_file=f"/etc/yum.repos.d/{repo_id}.repo",
        urls=urls,
        baseurls=(baseurl,) if baseurl else (),
        metalink=metalink,
        mirrorlist=mirrorlist,
    )


def _plan(
    items: list[TransactionItem], *, download: int = 0, delta: int = 0
) -> TransactionPlan:
    return TransactionPlan(
        token="tok",
        session_path="/org/rpm/dnf/v0/Session/1",
        request=TransactionRequest(
            system_upgrade_releasever="45", system_upgrade_mode="distrosync"
        ),
        items=tuple(items),
        resolver_result=0,
        warnings=(),
        critical_removals=(),
    )


class _PlanWithSizes:
    """Small shim to control download/install size properties for tests."""

    def __init__(self, plan: TransactionPlan, download: int, delta: int) -> None:
        self._plan = plan
        self.download_size_total_bytes = download
        self.install_size_delta_bytes = delta
        self.items = plan.items
        self.request = plan.request

    def __getattr__(self, name):
        return getattr(self._plan, name)


def test_classify_repo_origin_fedora_by_id() -> None:
    assert classify_repo_origin(_repo("fedora")) == "fedora"
    assert classify_repo_origin(_repo("updates")) == "fedora"
    assert classify_repo_origin(_repo("updates-testing")) == "fedora"


def test_classify_repo_origin_fedora_by_url() -> None:
    repo = _repo(
        "my-fedora",
        metalink="https://mirrors.fedoraproject.org/metalink?repo=fedora-43&arch=x86_64",
    )
    assert classify_repo_origin(repo) == "fedora"


def test_classify_repo_origin_third_party() -> None:
    assert (
        classify_repo_origin(
            _repo(
                "rpmfusion-free",
                metalink="https://mirrors.rpmfusion.org/metalink?repo=free-fedora-43",
            )
        )
        == "third_party"
    )
    assert (
        classify_repo_origin(
            _repo(
                "google-chrome",
                baseurl="https://dl.google.com/linux/chrome/rpm/stable/x86_64",
            )
        )
        == "third_party"
    )


def test_classify_repo_origin_unknown_without_urls() -> None:
    assert classify_repo_origin(_repo("local-custom")) == "unknown"


def test_classify_repo_origin_does_not_match_lookalike_domains() -> None:
    assert (
        classify_repo_origin(
            _repo(
                "evil-fedora-lookalike",
                baseurl="https://fedoraproject.org.evil.example/linux/releases/43/",
            )
        )
        == "third_party"
    )
    assert (
        classify_repo_origin(
            _repo(
                "evil-rpmfusion-lookalike",
                metalink="https://mirrors.evilrpmfusion.org/metalink?repo=free-fedora-43",
            )
        )
        == "third_party"
    )
    assert (
        classify_repo_origin(
            _repo(
                "subdomain-trick",
                mirrorlist="https://download.fedoraproject.org.attacker.com/mirrorlist",
            )
        )
        == "third_party"
    )


def test_summarize_repositories_keeps_enabled_flag() -> None:
    summaries = summarize_repositories(
        [
            _repo(
                "fedora",
                metalink="https://mirrors.fedoraproject.org/metalink?repo=fedora-43",
            ),
            _repo(
                "rpmfusion-free",
                enabled=False,
                metalink="https://mirrors.rpmfusion.org/metalink?x=1",
            ),
        ]
    )
    assert [s.origin for s in summaries] == ["fedora", "third_party"]
    assert [s.enabled for s in summaries] == [True, False]


def test_disk_space_findings_reports_blocker_when_download_does_not_fit() -> None:
    checks = [
        DiskSpaceCheck(
            path="/var/lib/dnf",
            label="cache",
            available_bytes=2 * 1024**3,
            total_bytes=10 * 1024**3,
        ),
        DiskSpaceCheck(
            path="/",
            label="root",
            available_bytes=2 * 1024**3,
            total_bytes=20 * 1024**3,
        ),
    ]
    findings = _disk_space_findings(
        checks, in_flatpak=False, required_download_bytes=5 * 1024**3
    )
    assert any(f.severity is ReadinessSeverity.BLOCKER for f in findings)
    assert any("Not enough free space" in f.title for f in findings)


def test_disk_space_findings_reports_warning_when_tight() -> None:
    checks = [
        DiskSpaceCheck(
            path="/var/lib/dnf",
            label="cache",
            available_bytes=6 * 1024**3,
            total_bytes=20 * 1024**3,
        ),
    ]
    findings = _disk_space_findings(
        checks, in_flatpak=False, required_download_bytes=5 * 1024**3
    )
    assert any(f.severity is ReadinessSeverity.WARNING for f in findings)
    assert not any(f.severity is ReadinessSeverity.BLOCKER for f in findings)


def test_disk_space_findings_reports_ok_when_enough_space() -> None:
    checks = [
        DiskSpaceCheck(
            path="/var/lib/dnf",
            label="cache",
            available_bytes=30 * 1024**3,
            total_bytes=100 * 1024**3,
        ),
    ]
    findings = _disk_space_findings(
        checks, in_flatpak=False, required_download_bytes=5 * 1024**3
    )
    assert any(f.severity is ReadinessSeverity.OK for f in findings)


def test_disk_space_findings_unavailable_in_flatpak() -> None:
    findings = _disk_space_findings(
        [], in_flatpak=True, required_download_bytes=5 * 1024**3
    )
    assert len(findings) == 1
    assert findings[0].severity is ReadinessSeverity.UNAVAILABLE
    assert "Flatpak" in findings[0].title


def test_disk_space_findings_preliminary_when_no_plan_size() -> None:
    checks = [
        DiskSpaceCheck(
            path="/var/lib/dnf",
            label="cache",
            available_bytes=30 * 1024**3,
            total_bytes=100 * 1024**3,
        ),
    ]
    findings = _disk_space_findings(
        checks, in_flatpak=False, required_download_bytes=None
    )
    assert any(f.severity is ReadinessSeverity.INFO for f in findings)
    assert any("preliminary" in f.title.lower() for f in findings)


def test_probe_network_flatpak_unavailable() -> None:
    finding = _probe_network(in_flatpak=True)
    assert finding.severity is ReadinessSeverity.UNAVAILABLE
    assert "Flatpak" in finding.title


def test_probe_network_success() -> None:
    class _Resp:
        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def read(self, n=-1):
            return b"" if n == 0 else b"{}"

    class _Opener:
        def open(self, req, timeout=None):
            return _Resp()

    finding = _probe_network(
        in_flatpak=False,
        url="https://example.test/releases.json",
        opener_builder=lambda handler: _Opener(),
        redirect_handler_cls=lambda **kwargs: object(),
        request_cls=lambda *a, **k: SimpleNamespace(),
    )
    assert finding.severity is ReadinessSeverity.OK


def test_probe_network_failure() -> None:
    class _Opener:
        def open(self, req, timeout=None):
            raise OSError("no route")

    finding = _probe_network(
        in_flatpak=False,
        url="https://example.test/releases.json",
        opener_builder=lambda handler: _Opener(),
        redirect_handler_cls=lambda **kwargs: object(),
        request_cls=lambda *a, **k: SimpleNamespace(),
    )
    assert finding.severity is ReadinessSeverity.WARNING
    assert "could not be confirmed" in finding.title.lower()


def test_assess_readiness_blocks_non_fedora() -> None:
    report = assess_release_upgrade_readiness(
        current_release=CurrentFedoraRelease(
            distro_id="ubuntu", version_id="24.04", pretty_name="Ubuntu 24.04"
        ),
        target_releasever="45",
        environment=HostEnvironment.traditional(os_pretty_name="Ubuntu"),
        repositories=[],
        in_flatpak=False,
        probe_network=False,
    )
    assert report.has_blockers
    assert any("Fedora systems" in f.title for f in report.findings)


def test_assess_readiness_blocks_atomic_host() -> None:
    report = assess_release_upgrade_readiness(
        current_release=CurrentFedoraRelease(
            distro_id="fedora", version_id="43", pretty_name="Fedora Linux 43"
        ),
        target_releasever="44",
        environment=HostEnvironment(
            kind=HostEnvironmentKind.ATOMIC_OSTREE, os_pretty_name="Fedora Silverblue"
        ),
        repositories=[],
        in_flatpak=False,
        probe_network=False,
    )
    assert report.has_blockers
    assert any(
        "rpm-ostree" in f.title.lower() or "Atomic" in f.title for f in report.findings
    )


def test_assess_readiness_warns_on_enabled_third_party_repos() -> None:
    report = assess_release_upgrade_readiness(
        current_release=CurrentFedoraRelease(
            distro_id="fedora", version_id="43", pretty_name="Fedora Linux 43"
        ),
        target_releasever="44",
        environment=HostEnvironment.traditional(os_pretty_name="Fedora Linux 43"),
        repositories=[
            _repo(
                "fedora",
                metalink="https://mirrors.fedoraproject.org/metalink?repo=fedora-43",
            ),
            _repo(
                "google-chrome",
                baseurl="https://dl.google.com/linux/chrome/rpm/stable/x86_64",
            ),
        ],
        in_flatpak=False,
        probe_network=False,
        disk_usage_fn=lambda path: SimpleNamespace(
            free=50 * 1024**3, total=100 * 1024**3
        ),
        exists_fn=lambda path: True,
    )
    assert any(
        f.severity is ReadinessSeverity.WARNING
        and "Third-party repositories" in f.title
        for f in report.findings
    )
    assert [r.repo_id for r in report.enabled_third_party_repos] == ["google-chrome"]


def test_analyze_plan_repo_impact_flags_third_party_packages() -> None:
    plan = _plan(
        [
            TransactionItem(
                object_type="Package",
                action="Upgrade",
                reason="User",
                attributes={},
                package={
                    "name": "chrome",
                    "version": "1",
                    "release": "1",
                    "arch": "x86_64",
                    "repo_id": "google-chrome",
                },
            ),
            TransactionItem(
                object_type="Package",
                action="Remove",
                reason="Dependency",
                attributes={},
                package={
                    "name": "old-pkg",
                    "version": "1",
                    "release": "1",
                    "arch": "noarch",
                },
            ),
        ]
    )
    summaries = [
        RepoRiskSummary(
            repo_id="fedora", name="Fedora", enabled=True, origin="fedora", url_hint=""
        ),
        RepoRiskSummary(
            repo_id="google-chrome",
            name="Google Chrome",
            enabled=True,
            origin="third_party",
            url_hint="",
        ),
    ]
    impact = analyze_plan_repo_impact(plan, summaries)
    assert any("chrome" in item for item in impact.third_party_package_nevras)
    assert any("old-pkg" in item for item in impact.removed_package_nevras)
    findings = plan_impact_findings(impact)
    assert any("Third-party packages" in f.title for f in findings)
    assert any("removed or replaced" in f.title for f in findings)


def test_assess_release_upgrade_plan_readiness_uses_plan_download_size() -> None:
    plan = _PlanWithSizes(
        _plan([], download=10 * 1024**3, delta=2 * 1024**3),
        download=10 * 1024**3,
        delta=2 * 1024**3,
    )
    report = assess_release_upgrade_plan_readiness(
        plan=plan,
        target_releasever="45",
        repo_summaries=(),
        in_flatpak=False,
        disk_usage_fn=lambda path: SimpleNamespace(
            free=3 * 1024**3, total=20 * 1024**3
        ),
        exists_fn=lambda path: True,
    )
    assert any(f.severity is ReadinessSeverity.BLOCKER for f in report.findings)
    assert any("Not enough free space" in f.title for f in report.findings)
