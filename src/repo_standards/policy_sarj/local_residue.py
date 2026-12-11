from __future__ import annotations

import re
from typing import TYPE_CHECKING

from repo_standards.core.canonical import ComponentIndex
from repo_standards.core.models import (
    ComponentId,
    Diagnostic,
    Remediation,
    RuleId,
    SourceLocation,
)


if TYPE_CHECKING:
    from repo_standards.core.models import RepositorySnapshot, RuleDefinition


LOCAL_RESIDUE_RULE_ID = RuleId("repository/artifacts/local-residue")
_RESIDUE_SUFFIXES = (".pyc", ".pyo", ".tsbuildinfo", ".bak", ".orig", ".backup", ".log", ".err")
_STATE_BASENAMES = frozenset({".ds_store", "thumbs.db", ".eslintcache", ".coverage"})
_RESIDUE_DIRECTORIES = frozenset(
    {
        "_backups",
        "_chats",
        ".astro",
        ".firecrawl",
        ".mypy_cache",
        ".next",
        ".nuxt",
        ".nyc_output",
        ".parcel-cache",
        ".pytest_cache",
        ".svelte-kit",
        ".tanstack",
        ".turbo",
        ".vite",
        "playwright-report",
        "storybook-static",
    }
)
_PARALLEL_COVERAGE_BASENAME = re.compile(
    r"\.coverage\.(?:"
    r"(?:[a-z0-9_-]+\.)+[0-9]+\.(?:[0-9]{6}|x[a-z]{6}x)"
    r"|[a-z0-9_-]+\.pid[0-9]+\.x[a-z0-9]{6}x(?:\.h[a-z0-9]{10}h)?"
    r")"
)


def local_residue_diagnostics(
    snapshot: RepositorySnapshot, *, rule: RuleDefinition
) -> tuple[Diagnostic, ...]:
    components = ComponentIndex(snapshot.manifest.components)
    diagnostics: list[Diagnostic] = []
    paths = {
        item.path for item in snapshot.inspection.tracked_files if _is_local_residue_path(item.path)
    }
    for path in sorted(paths):
        component = components.nearest(path)
        diagnostics.append(
            Diagnostic(
                rule_id=rule.rule_id,
                rule_version=rule.version,
                severity=rule.severity,
                evidence_level="verified",
                component_id=component.component_id if component else ComponentId("repository"),
                subject_kind="tracked-local-residue-convention",
                observed=path,
                expected=(
                    "no unreviewed tracked cache, backup, log, scratch directory, coverage data "
                    "or OS metadata"
                ),
                message=(
                    "Tracked path matches a cache, backup, log, scratch directory, coverage data "
                    "or OS metadata convention."
                ),
                path=path,
                manifest_anchor=f"tracked_files.{path}",
                location=SourceLocation(path, line=1),
                remediation=Remediation(
                    summary="Review the file's contract before removing tracked local residue.",
                    steps=(
                        (
                            "Determine whether this exact file is disposable local state or an "
                            "intentional fixture, vendor artifact or sourceless runtime module."
                        ),
                        (
                            "For disposable output, remove it from the Git index and add an "
                            "appropriate ignore pattern; an ignore pattern alone does not "
                            "untrack an existing file."
                        ),
                        (
                            "For required artifacts, retain the file and use the existing exact "
                            "fingerprint exception with owner, reason, issue and review dates."
                        ),
                    ),
                    validation=(
                        "Run the owning behavior or distribution checks after any removal.",
                        "Rerun repo-standards on the same selected Git tree or staged index.",
                    ),
                ),
            )
        )
    return tuple(diagnostics)


def _is_local_residue_path(path: str) -> bool:
    *directories, basename = path.lower().split("/")
    return (
        basename.endswith(_RESIDUE_SUFFIXES)
        or basename in _STATE_BASENAMES
        or not _RESIDUE_DIRECTORIES.isdisjoint(directories)
        or _PARALLEL_COVERAGE_BASENAME.fullmatch(basename) is not None
    )
