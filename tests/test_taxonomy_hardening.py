"""QtGui-free regression tests for Component 5 taxonomy, ecosystems, and policies."""

from __future__ import annotations

import re
from types import MappingProxyType, SimpleNamespace

import pytest

from dendro.core import (
    ecosystems,
    package_taxonomy_policies,
    taxonomy,
    taxonomy_registry,
    taxonomy_schema,
)
from dendro.core.i18n import active_locale, set_active_locale
from dendro.core.package_types import PackageState


def test_c5_modules_declare_valid_all_exports() -> None:
    assert "RoleCandidate" in taxonomy_schema.__all__
    for module in (
        taxonomy,
        taxonomy_schema,
        taxonomy_registry,
        ecosystems,
        package_taxonomy_policies,
    ):
        exports = module.__all__
        assert exports
        missing = [name for name in exports if not hasattr(module, name)]
        assert missing == [], (module.__name__, missing)


def test_c5_registry_mappings_and_policy_sets_are_immutable() -> None:
    for mapping in (
        taxonomy_schema.PILLAR_SPECS,
        taxonomy_schema._DEFAULT_REMOVAL_RISK_BY_PILLAR,
        taxonomy_schema._REMOVAL_RISK_OVERRIDES,
        taxonomy_registry.CATEGORY_SPECS,
        taxonomy_registry.CATEGORY_LABELS,
        taxonomy_registry.PILLAR_LABELS,
        taxonomy._FLAG_CATEGORY_IDS,
        taxonomy._TAG_CATEGORY_IDS,
        package_taxonomy_policies.PACKAGE_TAXONOMY_OVERRIDES,
        ecosystems._CAPABILITY_PARENS_INDEX,
        ecosystems._DIR_PREFIX_INDEX,
        ecosystems._EXACT_PACKAGE_NAME_INDEX,
        ecosystems._PACKAGE_PREFIX_BY_FIRST_CHAR,
    ):
        assert isinstance(mapping, MappingProxyType)
        with pytest.raises(TypeError):
            mapping["__injected__"] = None  # type: ignore[index]

    for protected_set in (
        package_taxonomy_policies.DEFAULT_SYSTEM_ROOT_PILLARS,
        package_taxonomy_policies.DEFAULT_FEDORA_CORE_PACKAGES,
        package_taxonomy_policies.FEDORA_SYSTEM_ROOT_PILLARS,
    ):
        assert isinstance(protected_set, frozenset)


def test_live_registries_pass_expanded_integrity_validators() -> None:
    assert taxonomy.registry_integrity_errors() == ()
    assert ecosystems.ecosystem_registry_integrity_errors() == ()
    assert package_taxonomy_policies.package_role_policy_integrity_errors() == ()


def test_queued_state_names_cover_every_package_state_queued_member() -> None:
    expected = frozenset(
        member.name for member in PackageState if member.name.startswith("QUEUED_")
    )
    assert expected == taxonomy._QUEUED_STATE_NAMES


def test_taxonomy_input_scope_label_translates_unknown_fallback() -> None:
    original = active_locale()
    try:
        set_active_locale("en")
        assert (
            taxonomy_schema.taxonomy_input_scope_label("not-a-scope")
            == taxonomy_schema.TaxonomyInputScope.UNKNOWN.label
        )
        set_active_locale("de")
        assert (
            taxonomy_schema.taxonomy_input_scope_label("not-a-scope")
            == taxonomy_schema.TaxonomyInputScope.UNKNOWN.label
        )
    finally:
        set_active_locale(original)


def test_pillar_label_is_case_insensitive_like_category_spec() -> None:
    assert taxonomy.pillar_label("PILLAR_APPS") == taxonomy.pillar_label("pillar_apps")
    assert taxonomy.pillar_label("missing_pillar", fallback="Custom") == "Custom"


def test_category_matches_and_sidebar_handle_none_secondary_tags() -> None:
    pkg = SimpleNamespace(
        parent_pillar="pillar_cli",
        primary_category="cli_tools",
        sub_category="cli_general",
        is_cli_tool=True,
        secondary_tags=None,
    )
    assert taxonomy.category_matches(pkg, "python_pkgs") is False
    assert "cli_tools" in taxonomy.matching_sidebar_categories(pkg)


@pytest.mark.parametrize(
    ("pillar", "primary", "sub"),
    [
        ("pillar_maintenance", "queued", "queued"),
        ("pillar_maintenance", "all", "all"),
        ("pillar_apps", "pillar_apps", "desktop_internet"),
        ("pillar_cli", "cli_tools", "orphans"),
    ],
)
def test_validate_classification_path_rejects_non_output_categories(
    pillar: str, primary: str, sub: str
) -> None:
    with pytest.raises(ValueError, match="not a valid classifier output"):
        taxonomy.validate_classification_path(pillar, primary, sub)


def test_registry_integrity_catches_uppercase_facet_and_duplicate_facet_tags(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bad_facet = taxonomy_schema.CategorySpec(
        identifier="BadFacet",
        label="",
        tooltip="",
        icon_names=("",),
        kind=taxonomy_schema.CategoryKind.FACET,
        pillar="pillar_maintenance",
        flag_attribute=" ",
    )
    dup_tag = taxonomy_schema.CategorySpec(
        identifier="dup_python",
        label="Dup",
        tooltip="Dup",
        icon_names=("text-x-python",),
        kind=taxonomy_schema.CategoryKind.TAXONOMY,
        pillar="pillar_libs",
        facet_tag="Python",
        removal_risk=taxonomy_schema.RemovalRiskLevel.LOW,
    )
    monkeypatch.setattr(
        taxonomy,
        "_CATEGORY_SPECS",
        (*taxonomy._CATEGORY_SPECS, bad_facet, dup_tag),
    )
    monkeypatch.setattr(
        taxonomy,
        "_REMOVAL_RISK_OVERRIDES",
        MappingProxyType({"nonexistent_cat": taxonomy_schema.RemovalRiskLevel.LOW}),
    )
    monkeypatch.setattr(
        taxonomy,
        "_DEFAULT_REMOVAL_RISK_BY_PILLAR",
        MappingProxyType({"nonexistent_pillar": taxonomy_schema.RemovalRiskLevel.LOW}),
    )
    errors = "\n".join(taxonomy.registry_integrity_errors())
    assert "must be non-empty, stripped, and lowercase" in errors
    assert "lacks complete presentation metadata" in errors
    assert "invalid flag_attribute" in errors
    assert "shared by" in errors
    assert "nonexistent_cat" in errors
    assert "nonexistent_pillar" in errors


def test_ecosystem_spec_normalizes_prefixes_and_ignores_empty_entries() -> None:
    spec = ecosystems.EcosystemSpec(
        "demo",
        "demo_pkgs",
        "Demo",
        "Demo",
        capability_prefixes=("", "Demo("),
        directory_prefixes=("", "/usr/share/Demo/"),
        exact_package_names=("", "Demo"),
        package_name_prefixes=("", "Demo-"),
    )
    assert spec.matches_capability("demo(foo)") is True
    assert spec.matches_capability("other(foo)") is False
    assert spec.matches_capability("") is False
    assert spec.matches_directory("/usr/share/demo/sub") is True
    assert spec.matches_directory("/etc/passwd") is False
    assert spec.matches_directory("/") is False
    assert spec.matches_package_name("demo") is True
    assert spec.matches_package_name("demo-lib") is True
    assert spec.matches_package_name("other") is False
    assert spec.matches_package_name("") is False


def test_ecosystem_non_python_pattern_specs_are_not_shadowed_by_python_fast_path(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    extra = ecosystems.EcosystemSpec(
        "custom",
        "custom_pkgs",
        "Custom",
        "Custom",
        capability_patterns=(re.compile(r"^python3dist\(custom-", re.IGNORECASE),),
        directory_patterns=(re.compile(r"^/usr/lib/python3\.13/site-packages/custom"),),
        package_name_patterns=(re.compile(r"^python3-custom-"),),
    )
    monkeypatch.setattr(ecosystems, "_OTHER_CAPABILITY_PATTERN_SPECS", (extra,))
    monkeypatch.setattr(ecosystems, "_OTHER_DIR_PATTERN_SPECS", (extra,))
    monkeypatch.setattr(ecosystems, "_OTHER_PACKAGE_PATTERN_SPECS", (extra,))

    assert ecosystems.ecosystem_ids_for_capability("python3dist(custom-pkg)") == {
        "python",
        "custom",
    }
    assert ecosystems.ecosystem_ids_for_directory(
        "/usr/lib/python3.13/site-packages/custom/mod"
    ) == {"python", "custom"}
    assert ecosystems.ecosystem_ids_for_package_name("python3-custom-pkg") == {
        "python",
        "custom",
    }


def test_ecosystem_integrity_catches_non_normalized_and_unknown_bundled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bad_spec = ecosystems.EcosystemSpec(
        "bad",
        "bad_pkgs",
        "Bad",
        "Bad",
        capability_prefixes=("Bad(",),
        directory_prefixes=("relative/path/",),
        exact_package_names=("Mixed",),
        package_name_prefixes=("",),
    )
    monkeypatch.setattr(
        ecosystems, "ECOSYSTEM_SPECS", (*ecosystems.ECOSYSTEM_SPECS, bad_spec)
    )
    monkeypatch.setattr(
        ecosystems,
        "BUNDLED_ECOSYSTEM_CAPABILITY_PATTERNS",
        (("ghost", re.compile(r"^bundled\(ghost\(")),),
    )
    errors = "\n".join(ecosystems.ecosystem_registry_integrity_errors())
    assert "non-normalized capability prefix" in errors
    assert "invalid directory prefix" in errors
    assert "non-normalized exact package name" in errors
    assert "non-normalized package name prefix" in errors
    assert "unknown ecosystem 'ghost'" in errors


def test_package_role_spec_ignores_empty_inputs_and_empty_matchers() -> None:
    spec = package_taxonomy_policies.PackageRoleSpec(
        "demo",
        taxonomy_schema.PackageArchetype.CLI_UTILITY,
        "pillar_cli",
        "cli_tools",
        "Demo",
        exact_package_names=("",),
        package_name_prefixes=("", "demo-"),
        package_name_suffixes=("", "-tool"),
    )
    assert spec.match_priority("") is None
    assert spec.match_priority("   ") is None
    assert spec.match_priority("unrelated") is None
    assert spec.match_priority("demo-app") == (2, 5)
    assert spec.match_priority("my-tool") == (1, 5)


def test_policy_integrity_catches_prefix_suffix_ties_and_override_defects(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    spec_a = package_taxonomy_policies.PackageRoleSpec(
        "role_a",
        taxonomy_schema.PackageArchetype.CLI_UTILITY,
        "pillar_cli",
        "cli_tools",
        "   ",
        exact_package_names=("bash",),
        package_name_prefixes=("shared-", "Bad-"),
        package_name_suffixes=("-shared",),
    )
    spec_b = package_taxonomy_policies.PackageRoleSpec(
        "role_b",
        taxonomy_schema.PackageArchetype.SYSTEM_DATA,
        "pillar_system",
        "system_data",
        "Valid rationale",
        package_name_prefixes=("shared-",),
        package_name_suffixes=("-shared",),
    )
    monkeypatch.setattr(
        package_taxonomy_policies, "FALLBACK_PACKAGE_ROLE_SPECS", (spec_a, spec_b)
    )
    monkeypatch.setattr(
        package_taxonomy_policies,
        "PACKAGE_TAXONOMY_OVERRIDES",
        MappingProxyType(
            {
                "UpperCase": (
                    taxonomy_schema.PackageArchetype.SYSTEM_DATA,
                    "pillar_maintenance",
                    "queued",
                    "queued",
                    "",
                ),
                "bash": (
                    taxonomy_schema.PackageArchetype.CORE_SYSTEM,
                    "pillar_system",
                    "fedora_core",
                    "fedora_core",
                    "Shell",
                ),
            }
        ),
    )
    errors = "\n".join(package_taxonomy_policies.package_role_policy_integrity_errors())
    assert "empty rationale" in errors
    assert "non-normalized prefix 'Bad-'" in errors
    assert "package-role prefix 'shared-' is owned by both" in errors
    assert "package-role suffix '-shared' is owned by both" in errors
    assert (
        "protected root pillar 'bash' conflicts with fallback role 'role_a'" in errors
    )
    assert "taxonomy override key 'UpperCase' is non-normalized" in errors
    assert "not a valid classifier output" in errors
    assert "duplicates fallback role 'role_a'" in errors
