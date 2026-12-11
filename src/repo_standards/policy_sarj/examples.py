from __future__ import annotations

from dataclasses import dataclass
from itertools import starmap
from typing import Annotated, ClassVar

from pydantic import BaseModel, ConfigDict, Field, NonNegativeInt

from repo_standards.core.models import (
    DEFAULT_MAXIMUM_ADDED_WORDS,
    DocumentationComparison,
    DocumentationConfig,
    FixtureId,
    GeneratedDocument,
    GitObjectId,
    InputProvenance,
    MakefileComparison,
    MakefileMetric,
    Manifest,
    MigrationComparison,
    PackageEvidence,
    PublicAssetReferenceEvidence,
    PullRequestCommitHistoryConfig,
    PullRequestConfig,
    PullRequestReviewPolicyConfig,
    PullRequestTemplate,
    RepositoryId,
    RepositoryInspection,
    RepositorySnapshot,
    RuleId,
    ScriptReferenceEvidence,
    TrackedFileEvidence,
    TrackedText,
)
from repo_standards.core.parser import parse_manifest_bytes

from .documentation import (
    ADDED_MARKDOWN_RULE_ID,
    GENERATED_DOCUMENTATION_RULE_ID,
    LOCAL_LINKS_RULE_ID,
    MAKE_TARGETS_RULE_ID,
    MARKDOWN_ONLY_RULE_ID,
    MARKDOWN_WORD_GROWTH_RULE_ID,
)
from .frontend import (
    CONFLICTING_FRONTEND_CONFIGS_RULE_ID,
    NEXTJS_ROUTE_BOUNDARIES_RULE_ID,
    NEXTJS_ROUTER_TOPOLOGY_RULE_ID,
    UNREFERENCED_PUBLIC_ASSETS_RULE_ID,
    is_public_asset_candidate,
)
from .images import UNDECLARED_IMAGES_RULE_ID
from .javascript import UNTYPED_JAVASCRIPT_RULE_ID
from .local_residue import LOCAL_RESIDUE_RULE_ID
from .makefiles import MAKEFILE_GROWTH_RULE_ID
from .migrations import MIGRATION_CONSOLIDATION_RULE_ID, migration_roots
from .policy import CROSS_PACKAGE_DUPLICATES_RULE_ID, RULES, SarjPolicy
from .pull_request_templates import PULL_REQUEST_TEMPLATE_SECTIONS_RULE_ID
from .scripts import UNREFERENCED_SCRIPT_RULE_ID, is_script_candidate
from .terraform import MODULE_CLUSTER_RULE_ID, MODULE_LAYOUT_RULE_ID


_SHA1_HEX_LENGTH = 40


class _MakefileExampleSource(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(extra="forbid", strict=True)

    base: dict[str, Annotated[int, Field(ge=0)]]
    head: dict[str, Annotated[int, Field(ge=0)]]


class _PathComparisonExampleSource(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(extra="forbid", strict=True)

    base: tuple[str, ...]
    head: tuple[str, ...]


class _MarkdownOnlyExampleSource(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(extra="forbid", strict=True)

    changed: tuple[str, ...]


class _WordGrowthExampleSource(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(extra="forbid", strict=True)

    added_words: NonNegativeInt


class _LocalLinksExampleSource(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(extra="forbid", strict=True)

    tracked: tuple[str, ...]
    readme: str


class _MakeTargetsExampleSource(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(extra="forbid", strict=True)

    makefile: str
    readme: str


class _PullRequestTemplateExampleSource(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(extra="forbid", strict=True)

    required: tuple[str, ...]
    template: str | None


class _TrackedFilesExampleSource(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(extra="forbid", strict=True)

    tracked: tuple[str, ...]
    manifest: str


class _FrontendExampleSource(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(extra="forbid", strict=True)

    tracked: tuple[str, ...]
    files: dict[str, str] = Field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class RuleExampleCase:
    fixture_id: FixtureId
    rule_id: RuleId
    flagged: str
    passes: str


def rule_example_cases() -> tuple[RuleExampleCase, ...]:
    return tuple(
        RuleExampleCase(example.example_id, rule.rule_id, example.before, example.after)
        for rule in RULES
        for example in rule.examples
    )


def run_rule_example(fixture_id: FixtureId, source: str) -> tuple[RuleId, ...]:
    case = next((case for case in rule_example_cases() if case.fixture_id == fixture_id), None)
    if case is None:
        message = f"unknown rule example: {fixture_id}"
        raise ValueError(message)
    if case.rule_id == MAKEFILE_GROWTH_RULE_ID:
        return _run_makefile_comparison(source)
    if case.rule_id in {
        MARKDOWN_ONLY_RULE_ID,
        ADDED_MARKDOWN_RULE_ID,
        MARKDOWN_WORD_GROWTH_RULE_ID,
        GENERATED_DOCUMENTATION_RULE_ID,
        LOCAL_LINKS_RULE_ID,
        MAKE_TARGETS_RULE_ID,
        UNREFERENCED_SCRIPT_RULE_ID,
    }:
        return _run_documentation_example(case.rule_id, source)
    if case.rule_id in {
        CONFLICTING_FRONTEND_CONFIGS_RULE_ID,
        NEXTJS_ROUTER_TOPOLOGY_RULE_ID,
        NEXTJS_ROUTE_BOUNDARIES_RULE_ID,
        UNREFERENCED_PUBLIC_ASSETS_RULE_ID,
        MIGRATION_CONSOLIDATION_RULE_ID,
        PULL_REQUEST_TEMPLATE_SECTIONS_RULE_ID,
    }:
        return _run_structured_example(case.rule_id, source)
    if case.rule_id in {
        UNTYPED_JAVASCRIPT_RULE_ID,
        CROSS_PACKAGE_DUPLICATES_RULE_ID,
        UNDECLARED_IMAGES_RULE_ID,
        LOCAL_RESIDUE_RULE_ID,
        MODULE_CLUSTER_RULE_ID,
        MODULE_LAYOUT_RULE_ID,
    } and source.lstrip().startswith("{"):
        context = _TrackedFilesExampleSource.model_validate_json(source)
        return _run_snapshot(
            context.tracked, manifest=parse_manifest_bytes(context.manifest.encode())
        )
    return _run_repository_path(source)


def _run_structured_example(rule_id: RuleId, source: str) -> tuple[RuleId, ...]:
    if rule_id == MIGRATION_CONSOLIDATION_RULE_ID:
        context = _PathComparisonExampleSource.model_validate_json(source)
        manifest = Manifest(repository_id=RepositoryId("example-repository"), components=())
        return _run_snapshot(
            context.head,
            manifest=manifest,
            evidence=MigrationComparison(
                roots=migration_roots(manifest, (*context.base, *context.head)),
                base_files=tuple(
                    TrackedFileEvidence(path, "f" * _SHA1_HEX_LENGTH) for path in context.base
                ),
                head_files=tuple(
                    TrackedFileEvidence(path, "a" * _SHA1_HEX_LENGTH) for path in context.head
                ),
            ),
        )
    if rule_id == PULL_REQUEST_TEMPLATE_SECTIONS_RULE_ID:
        return _run_pull_request_template(source)
    return _run_frontend_example(rule_id, source)


def _run_documentation_example(rule_id: RuleId, source: str) -> tuple[RuleId, ...]:
    if rule_id in {LOCAL_LINKS_RULE_ID, UNREFERENCED_SCRIPT_RULE_ID}:
        return _run_readme_example(rule_id, source)
    if rule_id == MAKE_TARGETS_RULE_ID:
        make = _MakeTargetsExampleSource.model_validate_json(source)
        pages = (TrackedText("Makefile", make.makefile), TrackedText("README.md", make.readme))
        return _run_snapshot(("Makefile", "README.md"), pages=pages)
    if rule_id == MARKDOWN_WORD_GROWTH_RULE_ID:
        return _run_snapshot(
            ("README.md",),
            evidence=DocumentationComparison(
                maximum_added_pages=0,
                added_pages=(),
                maximum_added_words=DEFAULT_MAXIMUM_ADDED_WORDS,
                added_words=_WordGrowthExampleSource.model_validate_json(source).added_words,
            ),
        )
    if rule_id == GENERATED_DOCUMENTATION_RULE_ID:
        changed = _MarkdownOnlyExampleSource.model_validate_json(source).changed
        return _run_snapshot(
            ("docs/api.md", "openapi.json"),
            evidence=DocumentationComparison(
                maximum_added_pages=0, added_pages=(), changed_paths=changed
            ),
            manifest=Manifest(
                repository_id=RepositoryId("example-repository"),
                components=(),
                documentation=DocumentationConfig(
                    entrypoints=("README.md",),
                    generated=(GeneratedDocument("docs/api.md", "openapi.json", "make api-docs"),),
                ),
            ),
        )
    if rule_id == MARKDOWN_ONLY_RULE_ID:
        changed = _MarkdownOnlyExampleSource.model_validate_json(source).changed
        paths = (
            changed if all(path.casefold().endswith((".md", ".mdx")) for path in changed) else ()
        )
        return _run_snapshot(
            changed,
            evidence=DocumentationComparison(
                maximum_added_pages=0, added_pages=(), markdown_only_paths=paths
            ),
        )
    context = _PathComparisonExampleSource.model_validate_json(source)
    return _run_snapshot(
        context.head,
        evidence=DocumentationComparison(
            maximum_added_pages=0,
            added_pages=tuple(
                sorted(
                    path
                    for path in set(context.head) - set(context.base)
                    if path.casefold().endswith((".md", ".mdx"))
                )
            ),
        ),
    )


def _run_repository_path(source: str) -> tuple[RuleId, ...]:
    return _run_snapshot((source.strip(),))


def _run_frontend_example(rule_id: RuleId, source: str) -> tuple[RuleId, ...]:
    context = _FrontendExampleSource.model_validate_json(source)
    pages = tuple(starmap(TrackedText, sorted(context.files.items())))
    evidence = None
    if rule_id == UNREFERENCED_PUBLIC_ASSETS_RULE_ID:
        candidates = tuple(path for path in context.tracked if is_public_asset_candidate(path))
        evidence = PublicAssetReferenceEvidence(candidates, pages)
    return _run_snapshot(context.tracked, pages=pages, evidence=evidence)


def _run_readme_example(rule_id: RuleId, source: str) -> tuple[RuleId, ...]:
    context = _LocalLinksExampleSource.model_validate_json(source)
    pages = (TrackedText("README.md", context.readme),)
    evidence = None
    if rule_id == UNREFERENCED_SCRIPT_RULE_ID:
        candidates = tuple(path for path in context.tracked if is_script_candidate(path))
        evidence = ScriptReferenceEvidence(candidates, pages)
    return _run_snapshot(("README.md", *context.tracked), pages=pages, evidence=evidence)


def _run_makefile_comparison(source: str) -> tuple[RuleId, ...]:
    context = _MakefileExampleSource.model_validate_json(source)
    comparison = MakefileComparison(
        base_revision="f" * 40,
        base_tree_digest="e" * 40,
        basis="explicit",
        base_files=tuple(
            MakefileMetric(path=path, object_id="f" * 40, lines=lines)
            for path, lines in sorted(context.base.items())
        ),
        head_files=tuple(
            MakefileMetric(path=path, object_id="a" * 40, lines=lines)
            for path, lines in sorted(context.head.items())
        ),
        as_of=None,
    )
    return _run_snapshot(tuple(sorted(context.head)), evidence=comparison)


def _run_pull_request_template(source: str) -> tuple[RuleId, ...]:
    context = _PullRequestTemplateExampleSource.model_validate_json(source)
    path = ".github/pull_request_template.md"
    manifest = Manifest(
        repository_id=RepositoryId("example-repository"),
        components=(),
        pull_request=PullRequestConfig(
            commit_history=PullRequestCommitHistoryConfig(advisory_base_ref="main"),
            review_policy=PullRequestReviewPolicyConfig(
                migration_roots=(),
                required_checks=(),
                required_body_sections=context.required,
            ),
        ),
    )
    templates = () if context.template is None else (PullRequestTemplate(path, context.template),)
    return _run_snapshot(
        tuple(template.path for template in templates),
        manifest=manifest,
        templates=templates,
    )


def _run_snapshot(
    paths: tuple[str, ...],
    *,
    evidence: (
        MakefileComparison
        | MigrationComparison
        | DocumentationComparison
        | ScriptReferenceEvidence
        | PublicAssetReferenceEvidence
        | None
    ) = None,
    manifest: Manifest | None = None,
    templates: tuple[PullRequestTemplate, ...] = (),
    pages: tuple[TrackedText, ...] = (),
) -> tuple[RuleId, ...]:
    snapshot = RepositorySnapshot(
        manifest=manifest
        or Manifest(repository_id=RepositoryId("example-repository"), components=()),
        baseline=None,
        inspection=RepositoryInspection(
            source_revision="b" * 40,
            tree_digest="c" * 40,
            tracked_file_count=len(paths),
            packages=tuple(
                PackageEvidence("npm", path, None, private=True, workspace_root=False)
                for path in paths
                if path.rpartition("/")[2] == "package.json"
            ),
            workflow_paths=(),
            cloudbuild_paths=(),
            dockerfile_paths=(),
            terraform_modules=(),
            issues=(),
            tracked_files=tuple(
                TrackedFileEvidence(path=path, object_id="a" * 40) for path in paths
            ),
        ),
        provenance=InputProvenance(
            mode="git-tree",
            source_revision="b" * 40,
            tree_digest="c" * 40,
            manifest_path=".repo-lint/repository.toml",
            manifest_object_id=GitObjectId("d" * 40),
            manifest_digest="e" * 64,
        ),
        makefile_comparison=evidence if isinstance(evidence, MakefileComparison) else None,
        documentation_comparison=evidence
        if isinstance(evidence, DocumentationComparison)
        else None,
        pull_request_templates=templates,
        tracked_texts=pages,
        script_references=evidence if isinstance(evidence, ScriptReferenceEvidence) else None,
        public_asset_references=evidence
        if isinstance(evidence, PublicAssetReferenceEvidence)
        else None,
        migration_comparison=evidence if isinstance(evidence, MigrationComparison) else None,
    )
    diagnostics = SarjPolicy.evaluate_repository(snapshot)
    return tuple(sorted((item.rule_id for item in diagnostics), key=str))
