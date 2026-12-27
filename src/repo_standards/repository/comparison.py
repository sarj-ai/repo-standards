from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field, replace
from itertools import batched
from pathlib import PurePosixPath
from typing import TYPE_CHECKING, ClassVar, Literal

from repo_standards.core.errors import ConfigurationError
from repo_standards.core.inspection import (
    GitIdentity,
    TrackedBlob,
    git_parent_identity,
    git_revision_identity,
    read_tracked_blob_contents,
    tracked_files_for_identity,
)
from repo_standards.core.models import (
    ComparisonProvenance,
    DocumentationComparison,
    DocumentationConfig,
    MakefileComparison,
    MakefileMetric,
    MigrationComparison,
    PublicAssetReferenceEvidence,
    ScriptReferenceEvidence,
    TrackedFileEvidence,
    TrackedText,
)
from repo_standards.core.parser import parse_manifest_bytes
from repo_standards.core.pull_request_documentation import markdown_only_paths_for_revisions
from repo_standards.core.pull_request_size import attribute_paths
from repo_standards.policy_sarj.documentation import (
    ADDED_MARKDOWN_RULE_ID,
    GENERATED_DOCUMENTATION_RULE_ID,
    LOCAL_LINKS_RULE_ID,
    MAKE_TARGETS_RULE_ID,
    MARKDOWN_ONLY_RULE_ID,
    MARKDOWN_WORD_GROWTH_RULE_ID,
    is_make_source,
)
from repo_standards.policy_sarj.frontend import (
    CONFLICTING_FRONTEND_CONFIGS_RULE_ID,
    NEXTJS_ROUTE_BOUNDARIES_RULE_ID,
    NEXTJS_ROUTER_TOPOLOGY_RULE_ID,
    UNREFERENCED_PUBLIC_ASSETS_RULE_ID,
    is_public_asset_candidate,
    is_public_asset_referrer,
)
from repo_standards.policy_sarj.makefiles import (
    MAKEFILE_GROWTH_RULE_ID,
    is_makefile_path,
    physical_lines,
)
from repo_standards.policy_sarj.migrations import (
    MIGRATION_CONSOLIDATION_RULE_ID,
    dbmate_version_candidates,
    explicit_migration_roots,
    has_dbmate_directives,
    is_non_consolidatable_migration,
    migration_roots,
    protected_roots,
    wheel_migrations,
)
from repo_standards.policy_sarj.scripts import (
    UNREFERENCED_SCRIPT_RULE_ID,
    is_script_candidate,
    is_script_referrer,
)


if TYPE_CHECKING:
    from collections.abc import Collection, Iterable, Mapping
    from datetime import date
    from pathlib import Path

    from repo_standards.core.models import RepositorySnapshot
    from repo_standards.core.rule_reviews import RuleVersion


_BLOB_BATCH = 100


@dataclass(frozen=True, slots=True)
class _ExistingComparisonBase:
    kind: ClassVar[Literal["existing"]] = "existing"
    identity: GitIdentity
    basis: Literal["explicit", "last-commit", "staged"]


@dataclass(frozen=True, slots=True)
class _EmptyComparisonBase:
    kind: ClassVar[Literal["empty"]] = "empty"
    basis: Literal["empty", "staged"]
    identity: None = field(init=False, default=None)


type _ComparisonBase = _ExistingComparisonBase | _EmptyComparisonBase


_PACKAGE_MANIFEST_RULES = frozenset(
    {
        CONFLICTING_FRONTEND_CONFIGS_RULE_ID,
        NEXTJS_ROUTER_TOPOLOGY_RULE_ID,
        NEXTJS_ROUTE_BOUNDARIES_RULE_ID,
    }
)


def with_tracked_texts(
    root: Path, snapshot: RepositorySnapshot, *, enabled_rules: frozenset[RuleVersion]
) -> RepositorySnapshot:
    enabled = {item.rule_id for item in enabled_rules}
    needs_markdown = not enabled.isdisjoint({LOCAL_LINKS_RULE_ID, MAKE_TARGETS_RULE_ID})
    needs_package_json = not enabled.isdisjoint(_PACKAGE_MANIFEST_RULES)
    if not needs_markdown and not needs_package_json:
        return snapshot
    provenance = snapshot.provenance
    if provenance.mode == "worktree":
        ConfigurationError.fail(
            "Markdown, Make, and package-manifest checks require an exact Git tree or index"
        )
    identity = GitIdentity(provenance.source_revision, provenance.tree_digest, provenance.mode)
    paths = tuple(
        item.path
        for item in snapshot.inspection.tracked_files
        if (needs_markdown and item.path.endswith(".md"))
        or (MAKE_TARGETS_RULE_ID in enabled and is_make_source(item.path))
        or (needs_package_json and item.path.rpartition("/")[2] == "package.json")
    )
    pages = tuple(
        TrackedText(item.path, item.content.decode("utf-8", errors="replace"))
        for start in range(0, len(paths), _BLOB_BATCH)
        for item in read_tracked_blob_contents(
            root, paths[start : start + _BLOB_BATCH], identity=identity
        )
    )
    return replace(snapshot, tracked_texts=pages)


def with_documentation_comparison(
    root: Path,
    snapshot: RepositorySnapshot,
    *,
    enabled_rules: frozenset[RuleVersion],
    base_revision: str | None,
) -> RepositorySnapshot:
    rule_ids = {
        ADDED_MARKDOWN_RULE_ID,
        GENERATED_DOCUMENTATION_RULE_ID,
        LOCAL_LINKS_RULE_ID,
        MARKDOWN_ONLY_RULE_ID,
        MARKDOWN_WORD_GROWTH_RULE_ID,
    }
    if not any(item.rule_id in rule_ids for item in enabled_rules):
        return snapshot
    provenance = snapshot.provenance
    if provenance.mode == "worktree":
        ConfigurationError.fail("Documentation comparison requires an exact Git tree or index")
    head = GitIdentity(provenance.source_revision, provenance.tree_digest, provenance.mode)
    if provenance.comparison_basis is not None:
        base_revision = provenance.comparison_base_revision
    comparison_base = _comparison_base(root, head, base_revision)
    base = comparison_base.identity
    base_files = tracked_files_for_identity(root, base) if base else ()
    base_paths = frozenset(item.path for item in base_files)
    policy = DocumentationConfig(entrypoints=())
    if base is not None and provenance.manifest_path in base_paths:
        blob = read_tracked_blob_contents(root, (provenance.manifest_path,), identity=base)[0]
        policy = parse_manifest_bytes(blob.content).documentation or policy
    generated = tuple(item.path for item in policy.generated)
    head_pages = _markdown_objects(snapshot.inspection.tracked_files, generated)
    base_pages = _markdown_objects(base_files, generated)
    added_pages = tuple(sorted(head_pages.keys() - base_paths - set(policy.addition_exemptions)))
    markdown_only_paths = _markdown_only_paths(root, snapshot, comparison_base, enabled_rules)
    return replace(
        snapshot,
        documentation_comparison=DocumentationComparison(
            maximum_added_pages=policy.maximum_added_pages,
            added_pages=added_pages,
            markdown_only_paths=markdown_only_paths,
            maximum_added_words=policy.maximum_added_words,
            added_words=_added_words(root, head, base, head_pages, base_pages)
            if any(item.rule_id == MARKDOWN_WORD_GROWTH_RULE_ID for item in enabled_rules)
            else 0,
            changed_paths=_changed_paths(snapshot.inspection.tracked_files, base_files),
            linguist_generated=_linguist_generated(root, head, snapshot.inspection.tracked_files)
            if any(item.rule_id == GENERATED_DOCUMENTATION_RULE_ID for item in enabled_rules)
            else (),
        ),
        provenance=replace(
            provenance,
            comparison=ComparisonProvenance(
                revision=base.source_revision if base else "0" * len(head.source_revision),
                tree_digest=base.tree_digest if base else "0" * len(head.source_revision),
                basis=provenance.comparison_basis or comparison_base.basis,
            ),
        ),
    )


def _added_words(
    root: Path,
    head: GitIdentity,
    base: GitIdentity | None,
    head_pages: dict[str, str],
    base_pages: dict[str, str],
) -> int:
    head_objects = Counter(head_pages.values())
    base_objects = Counter(base_pages.values())
    unchanged = head_objects & base_objects
    added = _object_words(root, head, head_pages, head_objects - unchanged)
    removed = _object_words(root, base, base_pages, base_objects - unchanged) if base else 0
    return added - removed


def _changed_paths(
    head: Iterable[TrackedFileEvidence], base: Iterable[TrackedBlob]
) -> tuple[str, ...]:
    objects = {(item.path, item.object_id) for item in head}
    objects ^= {(item.path, item.object_id) for item in base}
    return tuple(sorted({path for path, _ in objects}))


def _linguist_generated(
    root: Path, head: GitIdentity, files: Iterable[TrackedFileEvidence]
) -> tuple[str, ...]:
    generated = attribute_paths(
        root,
        source="--cached" if head.mode == "git-index" else f"--source={head.tree_digest}",
        paths=tuple(item.path for item in files if item.path.casefold().endswith((".md", ".mdx"))),
        attribute="linguist-generated",
        values=frozenset({b"set", b"true"}),
    )
    return tuple(sorted(generated))


def _markdown_objects(
    files: Iterable[TrackedBlob | TrackedFileEvidence], generated: tuple[str, ...]
) -> dict[str, str]:
    return {
        item.path: item.object_id
        for item in files
        if item.path.casefold().endswith((".md", ".mdx"))
        and not any(item.path == path or item.path.startswith(f"{path}/") for path in generated)
    }


def _object_words(
    root: Path, identity: GitIdentity, pages: dict[str, str], objects: Counter[str]
) -> int:
    paths = tuple(sorted({oid: path for path, oid in pages.items() if oid in objects}.values()))
    words: dict[str, int] = {}
    for start in range(0, len(paths), _BLOB_BATCH):
        words.update(
            (item.object_id, len(item.content.split()))
            for item in read_tracked_blob_contents(
                root, paths[start : start + _BLOB_BATCH], identity=identity
            )
        )
    return sum(words[oid] * count for oid, count in objects.items())


def _markdown_only_paths(
    root: Path,
    snapshot: RepositorySnapshot,
    comparison_base: _ComparisonBase,
    enabled_rules: frozenset[RuleVersion],
) -> tuple[str, ...]:
    base = comparison_base.identity
    provenance = snapshot.provenance
    if (
        base is None
        or provenance.mode != "git-tree"
        or (provenance.comparison_basis or comparison_base.basis) != "explicit"
        or not any(item.rule_id == MARKDOWN_ONLY_RULE_ID for item in enabled_rules)
    ):
        return ()
    return markdown_only_paths_for_revisions(
        root, base=base.source_revision, head=provenance.source_revision
    )


def with_makefile_comparison(
    root: Path,
    snapshot: RepositorySnapshot,
    *,
    enabled_rules: frozenset[RuleVersion],
    base_revision: str | None,
    as_of: date | None,
) -> RepositorySnapshot:
    if not any(item.rule_id == MAKEFILE_GROWTH_RULE_ID for item in enabled_rules):
        return snapshot
    provenance = snapshot.provenance
    if provenance.mode == "worktree":
        ConfigurationError.fail("Makefile comparison requires an exact Git tree or index")
    head = GitIdentity(provenance.source_revision, provenance.tree_digest, provenance.mode)
    comparison_base = _comparison_base(root, head, base_revision)
    base = comparison_base.identity
    head_files = _metrics(root, head)
    comparison = MakefileComparison(
        base_revision=base.source_revision if base else "0" * len(head.source_revision),
        base_tree_digest=base.tree_digest if base else "0" * len(head.source_revision),
        basis=comparison_base.basis,
        base_files=_metrics(root, base, frozenset(item.path for item in head_files), head_files)
        if base
        else (),
        head_files=head_files,
        as_of=as_of,
    )
    return replace(
        snapshot,
        makefile_comparison=comparison,
        provenance=replace(
            provenance,
            comparison=ComparisonProvenance(
                comparison.base_revision, comparison.base_tree_digest, comparison.basis
            ),
        ),
    )


def with_migration_comparison(
    root: Path,
    snapshot: RepositorySnapshot,
    *,
    enabled_rules: frozenset[RuleVersion],
    base_revision: str | None,
) -> RepositorySnapshot:
    if not any(item.rule_id == MIGRATION_CONSOLIDATION_RULE_ID for item in enabled_rules):
        return snapshot
    provenance = snapshot.provenance
    if provenance.mode == "worktree":
        ConfigurationError.fail("Migration comparison requires an exact Git tree or index")
    head = GitIdentity(provenance.source_revision, provenance.tree_digest, provenance.mode)
    if provenance.comparison_basis is not None:
        base_revision = provenance.comparison_base_revision
    comparison_base = _comparison_base(root, head, base_revision)
    base = comparison_base.identity
    base_files = (
        tuple(
            TrackedFileEvidence(item.path, item.object_id)
            for item in tracked_files_for_identity(root, base)
        )
        if base is not None
        else ()
    )
    head_roots = migration_roots(
        snapshot.manifest, tuple(item.path for item in snapshot.inspection.tracked_files)
    )
    base_paths = tuple(item.path for item in base_files)
    if base is not None and provenance.manifest_path in base_paths:
        manifest_blob = read_tracked_blob_contents(
            root, (provenance.manifest_path,), identity=base
        )[0]
        base_manifest = parse_manifest_bytes(manifest_blob.content)
    else:
        base_manifest = None
    base_roots = migration_roots(base_manifest, base_paths)
    explicit_roots = tuple(
        sorted(
            set(explicit_migration_roots(base_manifest))
            | set(explicit_migration_roots(snapshot.manifest))
        )
    )
    comparison = MigrationComparison(
        protected_roots(base_roots, head_roots),
        base_files,
        snapshot.inspection.tracked_files,
        explicit_roots=explicit_roots,
    )
    return replace(
        snapshot,
        migration_comparison=_with_migration_content_evidence(root, head, comparison, head_roots),
        provenance=replace(
            provenance,
            comparison=ComparisonProvenance(
                revision=base.source_revision if base else "0" * len(head.source_revision),
                tree_digest=base.tree_digest if base else "0" * len(head.source_revision),
                basis=provenance.comparison_basis or comparison_base.basis,
            ),
        ),
    )


def _with_migration_content_evidence(
    root: Path,
    head: GitIdentity,
    comparison: MigrationComparison,
    roots: tuple[str, ...],
) -> MigrationComparison:
    changed = _changed_sql_paths(comparison, roots)
    candidates = {
        path for group in dbmate_version_candidates(comparison).values() for path in group
    }
    paths = tuple(sorted(changed | candidates))
    shipped = _migrations_in_adjacent_wheels(root, head, comparison, changed)
    flagged: set[str] = set()
    dbmate_paths: set[str] = set()
    for batch in batched(paths, _BLOB_BATCH, strict=False):
        blobs = read_tracked_blob_contents(root, tuple(batch), identity=head)
        flagged.update(
            item.path
            for item in blobs
            if item.path in changed
            and (
                is_non_consolidatable_migration(item.content)
                or item.content in shipped.get(PurePosixPath(item.path), ())
            )
        )
        dbmate_paths.update(
            item.path
            for item in blobs
            if item.path in candidates and has_dbmate_directives(item.content)
        )
    files = tuple(
        replace(item, non_consolidatable=item.path in flagged)
        if item.non_consolidatable != (item.path in flagged)
        else item
        for item in comparison.head_files
    )
    return replace(comparison, head_files=files, dbmate_paths=frozenset(dbmate_paths))


def _migrations_in_adjacent_wheels(
    root: Path, head: GitIdentity, comparison: MigrationComparison, changed: Collection[str]
) -> Mapping[PurePosixPath, Collection[bytes]]:
    folders = {PurePosixPath(path).parent for path in changed}
    shipped: defaultdict[PurePosixPath, set[bytes]] = defaultdict(set)
    for item in comparison.head_files:
        if not item.path.endswith(".whl"):
            continue
        beside = [folder for folder in folders if folder.parent == PurePosixPath(item.path).parent]
        if beside:
            wheel = read_tracked_blob_contents(root, (item.path,), identity=head)[0]
            for name, content in wheel_migrations(wheel.content).items():
                for folder in beside:
                    shipped[folder / name].add(content)
    return shipped


def _changed_sql_paths(comparison: MigrationComparison, roots: tuple[str, ...]) -> set[str]:
    if not roots:
        return set()
    prefixes = tuple(f"{root}/" for root in roots)
    known = {(item.path, item.object_id) for item in comparison.base_files}
    return {
        item.path
        for item in comparison.head_files
        if item.path.endswith(".sql")
        and item.path.startswith(prefixes)
        and (item.path, item.object_id) not in known
    }


def _comparison_base(root: Path, head: GitIdentity, base_revision: str | None) -> _ComparisonBase:
    if head.mode == "git-index":
        if _empty_revision(head.source_revision):
            return _EmptyComparisonBase("staged")
        return _ExistingComparisonBase(git_revision_identity(root, head.source_revision), "staged")
    if base_revision is not None:
        if _empty_revision(base_revision):
            return _EmptyComparisonBase("empty")
        return _ExistingComparisonBase(git_revision_identity(root, base_revision), "explicit")
    base = git_parent_identity(root, head)
    return (
        _EmptyComparisonBase("empty")
        if base is None
        else _ExistingComparisonBase(base, "last-commit")
    )


def _empty_revision(revision: str) -> bool:
    return len(revision) in {40, 64} and set(revision) == {"0"}


def _metrics(
    root: Path,
    identity: GitIdentity,
    surviving: frozenset[str] | None = None,
    known: tuple[MakefileMetric, ...] = (),
) -> tuple[MakefileMetric, ...]:
    blobs = tuple(
        blob
        for blob in tracked_files_for_identity(root, identity)
        if is_makefile_path(blob.path) and (surviving is None or blob.path in surviving)
    )
    line_counts = {item.object_id: item.lines for item in known}
    missing = tuple(blob.path for blob in blobs if blob.object_id not in line_counts)
    if missing:
        line_counts.update(
            (blob.object_id, physical_lines(blob.content))
            for blob in read_tracked_blob_contents(root, missing, identity=identity)
        )
    return tuple(
        MakefileMetric(blob.path, blob.object_id, line_counts[blob.object_id]) for blob in blobs
    )


def with_rule_inputs(
    root: Path,
    snapshot: RepositorySnapshot,
    *,
    enabled_rules: frozenset[RuleVersion],
    base_revision: str | None,
    as_of: date | None,
) -> RepositorySnapshot:
    snapshot = with_makefile_comparison(
        root,
        snapshot,
        enabled_rules=enabled_rules,
        base_revision=base_revision,
        as_of=as_of,
    )
    snapshot = with_migration_comparison(
        root, snapshot, enabled_rules=enabled_rules, base_revision=base_revision
    )
    snapshot = with_documentation_comparison(
        root, snapshot, enabled_rules=enabled_rules, base_revision=base_revision
    )
    snapshot = with_tracked_texts(root, snapshot, enabled_rules=enabled_rules)
    needs_scripts = any(item.rule_id == UNREFERENCED_SCRIPT_RULE_ID for item in enabled_rules)
    needs_public_assets = any(
        item.rule_id == UNREFERENCED_PUBLIC_ASSETS_RULE_ID for item in enabled_rules
    )
    if needs_scripts or needs_public_assets:
        return _with_reference_evidence(
            root,
            snapshot,
            include_scripts=needs_scripts,
            include_public_assets=needs_public_assets,
        )
    return snapshot


@dataclass(frozen=True, slots=True)
class _ReferenceCandidates:
    scripts: tuple[str, ...]
    assets: tuple[str, ...]


def _with_reference_evidence(
    root: Path,
    snapshot: RepositorySnapshot,
    *,
    include_scripts: bool,
    include_public_assets: bool,
) -> RepositorySnapshot:
    provenance = snapshot.provenance
    if provenance.mode == "worktree":
        ConfigurationError.fail("Reference checks require an exact Git tree or index")
    identity = GitIdentity(provenance.source_revision, provenance.tree_digest, provenance.mode)
    paths = tuple(item.path for item in snapshot.inspection.tracked_files)
    candidates = _reference_candidates(
        root,
        identity=identity,
        paths=paths,
        include_scripts=include_scripts,
        include_public_assets=include_public_assets,
    )
    if not candidates.scripts and not candidates.assets:
        return snapshot

    referrers = tuple(
        path
        for path in paths
        if (candidates.scripts and is_script_referrer(path))
        or (candidates.assets and is_public_asset_referrer(path))
    )
    texts = _read_referrer_texts(root, referrers, identity=identity)
    return replace(
        snapshot,
        script_references=(
            ScriptReferenceEvidence(candidates.scripts, texts)
            if candidates.scripts
            else snapshot.script_references
        ),
        public_asset_references=(
            PublicAssetReferenceEvidence(candidates.assets, texts)
            if candidates.assets
            else snapshot.public_asset_references
        ),
    )


def _reference_candidates(
    root: Path,
    *,
    identity: GitIdentity,
    paths: tuple[str, ...],
    include_scripts: bool,
    include_public_assets: bool,
) -> _ReferenceCandidates:
    raw_scripts = (
        tuple(path for path in paths if is_script_candidate(path)) if include_scripts else ()
    )
    raw_assets = (
        tuple(path for path in paths if is_public_asset_candidate(path))
        if include_public_assets
        else ()
    )
    all_raw = tuple(dict.fromkeys((*raw_scripts, *raw_assets)))
    if not all_raw:
        return _ReferenceCandidates((), ())
    source = "--cached" if identity.mode == "git-index" else f"--source={identity.tree_digest}"
    generated = attribute_paths(
        root,
        source=source,
        paths=all_raw,
        attribute="linguist-generated",
        values=frozenset({b"set", b"true"}),
    )
    return _ReferenceCandidates(
        scripts=tuple(path for path in raw_scripts if path not in generated),
        assets=tuple(path for path in raw_assets if path not in generated),
    )


def _read_referrer_texts(
    root: Path, referrers: tuple[str, ...], *, identity: GitIdentity
) -> tuple[TrackedText, ...]:
    return tuple(
        TrackedText(blob.path, blob.content.decode("utf-8", errors="replace"))
        for batch in batched(referrers, _BLOB_BATCH, strict=False)
        for blob in read_tracked_blob_contents(root, tuple(batch), identity=identity)
        if b"\0" not in blob.content
    )
