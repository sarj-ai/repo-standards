from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass
import io
from pathlib import PurePosixPath
import re
from typing import TYPE_CHECKING
import zipfile

from repo_standards.core.canonical import nearest_component
from repo_standards.core.models import (
    ComponentId,
    Diagnostic,
    RelatedLocation,
    Remediation,
    RuleId,
    SourceLocation,
)


if TYPE_CHECKING:
    from collections.abc import Mapping

    from repo_standards.core.models import (
        Manifest,
        MigrationComparison,
        RepositorySnapshot,
        RuleDefinition,
        TrackedFileEvidence,
    )


MIGRATION_CONSOLIDATION_RULE_ID = RuleId("repository/artifacts/migration-consolidation")
_FLYWAY_VERSION = re.compile(r"[VU]([0-9]+(?:[._][0-9]+)*)__[^/]+\.sql\Z")
_NESTED_REVISION_PARTS = 2
_MAX_WHEEL_MIGRATION_BYTES = 1_048_576
_DBMATE_MARKER = re.compile(r"--\s*migrate:(up|down)\b(.*)", re.IGNORECASE)
_DBMATE_FILENAME = re.compile(r"([0-9]{14})(?![0-9]).*\.sql")
_DBMATE_UP = re.compile(rb"^--[ \t]*migrate:up(?=[ \t\r]|$)", re.MULTILINE)
_DBMATE_DOWN = re.compile(rb"^--[ \t]*migrate:down(?=[ \t\r]|$)", re.MULTILINE)
_CONCURRENT_INDEX = re.compile(
    r"(?:CREATE\s+(?:UNIQUE\s+)?INDEX|DROP\s+INDEX)\s+CONCURRENTLY\b", re.IGNORECASE
)
_VALIDATE_ONLY = re.compile(
    r"(?:BEGIN|COMMIT|SET\s+LOCAL\s+(?:lock|statement)_timeout\s*(?:=|TO)\s*[^;\s]+"
    r"|ALTER\s+TABLE\s+\S+\s+VALIDATE\s+CONSTRAINT\s+\S+)\Z",
    re.IGNORECASE,
)
_AUTO_ROOT_EXCLUDED = frozenset(
    {
        "test",
        "tests",
        "testing",
        "__tests__",
        "fixture",
        "fixtures",
        "__fixtures__",
        "testdata",
        "example",
        "examples",
        "vendor",
        "node_modules",
        "generated",
    }
)


@dataclass(frozen=True, slots=True)
class _DbmateCollision:
    root: str
    version: str
    existing: tuple[str, ...]
    added: tuple[str, ...]

    @property
    def redundant_paths(self) -> tuple[str, ...]:
        return self.added if self.existing else self.added[1:]


def explicit_migration_roots(manifest: Manifest | None) -> tuple[str, ...]:
    roots = (
        {item.path for item in manifest.components if item.kind == "migration-set"}
        if manifest is not None
        else set[str]()
    )
    if (
        manifest is not None
        and manifest.pull_request is not None
        and manifest.pull_request.review_policy is not None
    ):
        roots.update(manifest.pull_request.review_policy.migration_roots)
    return tuple(sorted(roots))


def migration_roots(manifest: Manifest | None, paths: tuple[str, ...]) -> tuple[str, ...]:
    roots = set(explicit_migration_roots(manifest))
    for path in paths:
        if "migrations" not in path:
            continue
        parts = PurePosixPath(path).parts
        if _auto_discovery_excluded(parts):
            continue
        for index, part in enumerate(parts[:-1]):
            if part == "migrations":
                roots.add("/".join(parts[: index + 1]))
    return tuple(sorted(roots))


def _auto_discovery_excluded(parts: tuple[str, ...]) -> bool:
    return any(part.casefold() in _AUTO_ROOT_EXCLUDED for part in parts[:-1])


def protected_roots(base: tuple[str, ...], head: tuple[str, ...]) -> tuple[str, ...]:
    trusted = frozenset(base)
    return tuple(
        sorted(
            trusted
            | {
                root
                for root in head
                if not any(parent.as_posix() in trusted for parent in PurePosixPath(root).parents)
            }
        )
    )


def dbmate_version_candidates(
    comparison: MigrationComparison,
) -> dict[tuple[str, str], tuple[str, ...]]:
    roots = frozenset(comparison.roots)
    base_paths = {item.path for item in comparison.base_files}
    groups: dict[tuple[str, str], list[str]] = defaultdict(list)
    for item in comparison.head_files:
        root, _, name = item.path.rpartition("/")
        if root not in roots or name.endswith((".up.sql", ".down.sql")):
            continue
        if version := _DBMATE_FILENAME.fullmatch(name):
            groups[root, version[1]].append(item.path)
    return {
        coordinate: tuple(sorted(paths))
        for coordinate, paths in sorted(groups.items())
        if len(paths) > 1 and not base_paths.issuperset(paths)
    }


def has_dbmate_directives(content: bytes) -> bool:
    up = _DBMATE_UP.search(content)
    return up is not None and _DBMATE_DOWN.search(content, up.end()) is not None


def migration_diagnostics(
    snapshot: RepositorySnapshot, *, rule: RuleDefinition
) -> tuple[Diagnostic, ...]:
    comparison = snapshot.migration_comparison
    if comparison is None:
        return ()
    collisions = _dbmate_collisions(comparison)
    diagnostics = [_dbmate_diagnostic(item, snapshot.manifest, rule) for item in collisions]
    duplicates = {path for item in collisions for path in item.redundant_paths}
    for root, new_revisions in _new_revisions(snapshot).items():
        revisions = tuple(item for item in new_revisions if item.path not in duplicates)
        if len(revisions) <= 1:
            continue
        component = nearest_component(root, snapshot.manifest.components)
        diagnostics.append(
            Diagnostic(
                rule_id=rule.rule_id,
                rule_version=rule.version,
                severity=rule.severity,
                evidence_level="verified",
                component_id=component.component_id if component else ComponentId("repository"),
                subject_kind="new-migration-revisions",
                observed=str(len(revisions)),
                expected="one new logical SQL migration per stream",
                observed_value=len(revisions),
                expected_value=1,
                message=(
                    f"{root} adds {len(revisions)} SQL migrations; "
                    "consolidate compatible new revisions."
                ),
                path=revisions[0].path,
                manifest_anchor=f"migration_streams.{root}",
                location=SourceLocation(revisions[0].path, line=1),
                related_locations=tuple(
                    RelatedLocation(SourceLocation(item.path, line=1), "New logical SQL revision")
                    for item in revisions
                ),
                remediation=Remediation(
                    summary="Combine compatible unapplied migrations from this comparison.",
                    steps=(
                        "Preserve statement order and framework rollback and metadata contracts.",
                        "Never squash revisions already applied to a shared database.",
                        "Retain necessary execution boundaries with a reviewed exception.",
                    ),
                    validation=("Rerun with --base set to the exact pull-request base.",),
                ),
            )
        )
    return tuple(diagnostics)


def _dbmate_collisions(comparison: MigrationComparison) -> tuple[_DbmateCollision, ...]:
    base_paths = {item.path for item in comparison.base_files}
    collisions: list[_DbmateCollision] = []
    for (root, version), candidates in dbmate_version_candidates(comparison).items():
        confirmed = comparison.dbmate_paths.intersection(candidates)
        added = tuple(sorted(confirmed - base_paths))
        if len(confirmed) > 1 and added:
            existing = tuple(sorted(confirmed & base_paths))
            collisions.append(_DbmateCollision(root, version, existing, added))
    return tuple(collisions)


def _dbmate_diagnostic(
    collision: _DbmateCollision, manifest: Manifest, rule: RuleDefinition
) -> Diagnostic:
    component = nearest_component(collision.root, manifest.components)
    primary, *other_additions = collision.added
    count = len(collision.existing) + len(collision.added)
    return Diagnostic(
        rule_id=rule.rule_id,
        rule_version=rule.version,
        severity=rule.severity,
        evidence_level="verified",
        component_id=component.component_id if component else ComponentId("repository"),
        subject_kind="duplicate-dbmate-version",
        observed=collision.version,
        expected="one tracked SQL file per dbmate version in each stream",
        observed_value=count,
        expected_value=1,
        message=(
            f"{count} tracked SQL files in {collision.root} share "
            f"dbmate version {collision.version}."
        ),
        path=primary,
        manifest_anchor=f"migration_streams.{collision.root}",
        location=SourceLocation(primary, line=1),
        related_locations=tuple(
            RelatedLocation(SourceLocation(path, line=1), "Same dbmate version")
            for path in (*collision.existing, *other_additions)
        ),
        remediation=Remediation(
            summary="Assign the unapplied migration an unused version in this stream.",
            steps=(
                "Confirm which migration has been applied before renaming.",
                "Keep applied migration filenames intact.",
                "Update any references to the renamed path.",
            ),
            validation=("Rerun against the same exact Git base or staged index.",),
        ),
    )


def _new_revisions(snapshot: RepositorySnapshot) -> dict[str, tuple[TrackedFileEvidence, ...]]:
    comparison = snapshot.migration_comparison
    if comparison is None:
        return {}
    base = _revisions(comparison.base_files, comparison.roots, comparison.explicit_roots)
    head = _revisions(comparison.head_files, comparison.roots, comparison.explicit_roots)
    removed = Counter(
        tuple(sorted(item.object_id for item in files))
        for revision, files in base.items()
        if revision not in head
    )
    result: dict[str, list[TrackedFileEvidence]] = defaultdict(list)
    for coordinate in sorted(head.keys() - base.keys()):
        files = head[coordinate]
        signature = tuple(sorted(item.object_id for item in files))
        if removed[signature]:
            removed[signature] -= 1
        elif not all(item.non_consolidatable for item in files):
            result[coordinate[0]].append(files[0])
    return {root: tuple(files) for root, files in result.items()}


def _revisions(
    files: tuple[TrackedFileEvidence, ...],
    roots: tuple[str, ...],
    explicit_roots: tuple[str, ...] = (),
) -> dict[tuple[str, str], tuple[TrackedFileEvidence, ...]]:
    selected = frozenset(roots)
    explicit = frozenset(explicit_roots)
    grouped: dict[tuple[str, str], list[TrackedFileEvidence]] = defaultdict(list)
    for item in files:
        if ".sql" not in item.path:
            continue
        path = PurePosixPath(item.path)
        ancestors = (parent.as_posix() for parent in path.parents)
        root = next(
            (parent for parent in ancestors if parent in selected),
            None,
        )
        if root is None:
            continue
        if _auto_discovery_excluded(path.parts) and not any(
            parent.as_posix() in explicit for parent in path.parents
        ):
            continue
        revision = _revision(item.path, root)
        if revision is not None:
            grouped[root, revision].append(item)
    return {
        revision: tuple(sorted(items, key=lambda item: item.path))
        for revision, items in grouped.items()
    }


def _revision(path: str, root: str) -> str | None:
    relative = path.removeprefix(f"{root}/")
    parts = PurePosixPath(relative).parts
    if len(parts) == _NESTED_REVISION_PARTS and parts[1] == "migration.sql":
        return parts[0]
    if len(parts) == _NESTED_REVISION_PARTS and parts[0] in {"up", "down"}:
        relative = parts[1]
    elif len(parts) != 1:
        return None
    if not relative.endswith(".sql") or relative.startswith("R__"):
        return None
    if (flyway := _FLYWAY_VERSION.fullmatch(relative)) is not None:
        version_parts = [str(int(part)) for part in re.split(r"[._]", flyway[1])]
        while len(version_parts) > 1 and version_parts[-1] == "0":
            version_parts.pop()
        version = ".".join(version_parts)
        return f"flyway:{version}"
    stem = relative.removesuffix(".sql")
    return stem.rpartition(".")[0] if stem.endswith((".up", ".down")) else stem


def wheel_migrations(wheel: bytes) -> Mapping[str, bytes]:
    try:
        with zipfile.ZipFile(io.BytesIO(wheel)) as archive:
            return {
                path.name: archive.read(item)
                for item in archive.infolist()
                if (path := PurePosixPath(item.filename)).suffix == ".sql"
                and path.parent.name == "migrations"
                and item.file_size <= _MAX_WHEEL_MIGRATION_BYTES
            }
    except zipfile.BadZipFile:
        return {}


def is_non_consolidatable_migration(content: bytes) -> bool:
    statements: dict[str, list[str]] = {"up": [], "down": []}
    section = None
    up_outside_transaction = False
    for line in content.decode(errors="replace").splitlines():
        if marker := _DBMATE_MARKER.match(line.strip()):
            section = marker[1].lower()
            up_outside_transaction |= section == "up" and "transaction:false" in marker[2]
        elif section is not None:
            statements[section].append(line.partition("--")[0])
    parsed: dict[str, list[str]] = {}
    for name, lines in statements.items():
        parsed[name] = []
        for item in "\n".join(lines).split(";"):
            statement = item.strip()
            if statement:
                parsed[name].append(statement)
    if not (up_outside_transaction and parsed["up"]):
        return False
    if all(_CONCURRENT_INDEX.match(item) for item in (*parsed["up"], *parsed["down"])):
        return True
    up = [" ".join(item.split()) for item in parsed["up"]]
    return all(_VALIDATE_ONLY.match(item) for item in up) and any(
        item.upper().startswith("ALTER") for item in up
    )
