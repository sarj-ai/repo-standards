from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import date
from enum import StrEnum
from heapq import nsmallest
import json
import os
from pathlib import Path
import re
from typing import (
    Annotated,
    ClassVar,
    Literal,
    NamedTuple,
    NewType,
    NoReturn,
    NotRequired,
    assert_never,
)

from pydantic import BaseModel, ConfigDict, Field, RootModel, ValidationError
import typer

from repo_standards._machine import (
    MAX_PAGE_SIZE as _MAX_PAGE_SIZE,
    CommandEnvelope,
    capabilities_payload,
    envelope as _envelope,
    installed_version as _installed_version,
)
from repo_standards.activation_verification import VerifiedActivation, authenticate_activation
from repo_standards.core.canonical import canonical_json
from repo_standards.core.commit_message import (
    AppliedCommitRepair,
    CommitMessageResult,
    ProposedCommitRepair,
    RejectedCommitMessage,
    ValidCommitMessage,
    check_local_commit_message_file,
    commit_message_findings,
    is_commit_message_satisfied,
)
from repo_standards.core.description import analyze_description, without_bot_footer
from repo_standards.core.engine import baseline_from_report
from repo_standards.core.errors import BaselineError, ConfigurationError
from repo_standards.core.inspection import (
    GitIdentity,
    git_identity,
    inspect_repository,
    read_tracked_blob_contents,
)
from repo_standards.core.models import (
    DEFAULT_MAXIMUM_BODY_CHARACTERS,
    DEFAULT_MAXIMUM_PROSE_CHARACTERS,
    AnalysisReport,
    Baseline,
    Diagnostic,
    GitObjectId,
    IncompleteReport,
    MigrationCouplingException,
    Mode,
    Policy,
    PolicyId,
    PullRequestConfig,
    PullRequestReviewPolicyConfig,
    RatchetComparison,
    RepositoryId,
    RepositoryInspection,
    Rule,
    RuleId,
    report_outcome,
)
from repo_standards.core.outcome import (
    CompletedOutcome,
    ExecutionIssue,
    IncompleteCommand,
    JSONValue,
)
from repo_standards.core.parser import load_manifest
from repo_standards.core.pull_request_body import missing_required_body_sections
from repo_standards.core.pull_request_commits import (
    DEFAULT_MAXIMUM_COMMITS,
    PullRequestCommits,
    TransitionExemption,
    TransitionExemptionId,
    analyze_pull_request_commits,
    matching_transition_exemption,
)
from repo_standards.core.pull_request_documentation import (
    PullRequestDocumentation,
    analyze_pull_request_documentation,
)
from repo_standards.core.pull_request_size import (
    PullRequestCategorySize,
    PullRequestFileSize,
    PullRequestSize,
    analyze_pull_request_size,
)
from repo_standards.core.render import baseline_dict, baseline_schema, render_text, report_dict
from repo_standards.core.review_policy import (
    CheckConclusion,
    HumanReviewEvidence,
    RequiredCheckEvidence,
    ReviewPolicyConfig,
    ReviewPolicyEvidence,
    ReviewPolicyResult,
    ReviewState,
    description_reasons,
    evaluate_review_policy,
    migration_coupled_paths,
)
from repo_standards.core.subject import subject_advisories
from repo_standards.policy_sarj import SarjPolicy
from repo_standards.pull_request._context import NotApplicable
from repo_standards.pull_request._inputs import (
    ResolvedPullRequestInputs,
    resolve_github_pull_request_inputs,
    resolve_local_pull_request_inputs,
)
from repo_standards.pull_request._prepare import prepare_pull_request, push_pull_request
from repo_standards.pull_request._trusted_manifest import load_trusted_base_manifest
from repo_standards.repository.analysis import (
    RepositoryAnalysisRequest,
    complete_repository_analysis,
    select_analysis,
)
from repo_standards.rest import (
    DetectedInstrumentation,
    InstrumentationCapability,
    InstrumentationDetectionReport,
    TrackedFile as RestTrackedFile,
    detect_instrumentation,
    instrumentation_capabilities,
)


app = typer.Typer(
    name="repo-standards",
    help="Deterministic repository, pull-request, commit, and API contract policy.",
    no_args_is_help=True,
    pretty_exceptions_enable=False,
)
rest_app = typer.Typer(
    name="rest",
    help="Inspect committed OpenAPI contracts without executing application code.",
    no_args_is_help=True,
    pretty_exceptions_enable=False,
)
pull_request_app = typer.Typer(
    name="pull-request",
    help="Analyze pull-request changes and prepare trusted first-PR branches.",
    no_args_is_help=True,
    pretty_exceptions_enable=False,
)
worktree_app = typer.Typer(
    name="worktree",
    help="Create, guard and audit linked worktrees at their derived path.",
    no_args_is_help=True,
    pretty_exceptions_enable=False,
)
app.add_typer(rest_app, name="rest")
app.add_typer(pull_request_app, name="pull-request")
app.add_typer(worktree_app, name="worktree", hidden=True)

_INSPECTION_KINDS = frozenset(
    {"all", "project", "workflow", "cloudbuild", "dockerfile", "terraform", "openapi"}
)
_TEXT_DIAGNOSTIC_LIMIT = 50
_OPENAPI_BASENAMES = frozenset({"openapi.json", "openapi.yaml", "openapi.yml"})
_MAX_RENDERED_COMMIT_FINDINGS = 3
_MAX_REVIEW_POLICY_EVIDENCE_BYTES = 1_048_576


@dataclass(frozen=True, slots=True)
class _UnrequestedBaseline:
    kind: ClassVar[Literal["unrequested"]] = "unrequested"
    regressions: ClassVar[tuple[()]] = ()


@dataclass(frozen=True, slots=True)
class _UnavailableBaseline:
    kind: ClassVar[Literal["unavailable"]] = "unavailable"
    path: str
    reason: Literal["not-evaluated", "rejected"]


@dataclass(frozen=True, slots=True)
class _VerifiedBaseline:
    kind: ClassVar[Literal["verified"]] = "verified"
    path: str
    baseline: Baseline
    comparison: RatchetComparison
    regressions: tuple[Diagnostic, ...]


type _BaselineReceipt = _UnrequestedBaseline | _UnavailableBaseline | _VerifiedBaseline


class _BaselinePresentation(NamedTuple):
    baseline: Mapping[str, JSONValue]
    ratchet: Mapping[str, JSONValue]


class _CompletedAnalysis(NamedTuple):
    report: AnalysisReport
    receipt: _UnrequestedBaseline | _VerifiedBaseline

    @property
    def regressions(self) -> tuple[Diagnostic, ...]:
        return self.receipt.regressions


class _PolicyPayload(CommandEnvelope):
    policy: dict[str, JSONValue]
    summary: dict[str, JSONValue]


class _CommitMessagePayload(_PolicyPayload):
    findings: list[dict[str, JSONValue]]


class _PullRequestSizePayload(_PolicyPayload):
    categories: list[dict[str, JSONValue]]
    directories: list[dict[str, JSONValue]]
    files: list[dict[str, JSONValue]]
    largest_counted_files: list[dict[str, JSONValue]]


class _DocumentationPayload(_PolicyPayload):
    findings: list[str]
    content_findings: list[str]
    exemptions: list[str]


class _ReviewPolicyPayload(_PolicyPayload):
    counts: dict[str, JSONValue]
    earlier_approvals: list[dict[str, JSONValue]]
    size: dict[str, JSONValue]
    files: list[dict[str, JSONValue]]


class _CommitsPayload(_PolicyPayload):
    commit_message_findings: NotRequired[list[dict[str, JSONValue]]]


class _InspectionPayload(CommandEnvelope):
    summary: dict[str, JSONValue]
    filters: dict[str, JSONValue]
    page: dict[str, JSONValue]
    items: list[Mapping[str, JSONValue]]


@dataclass(frozen=True, slots=True)
class _TrustedReviewPolicy:
    pull_request: PullRequestConfig
    config: PullRequestReviewPolicyConfig


class _PageOptions(NamedTuple):
    limit: int
    offset: int


class RequestError(ValueError):
    @classmethod
    def fail(cls, message: str) -> NoReturn:
        raise cls(message)


class _TransitionExemptionInput(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(extra="forbid", frozen=True, strict=True)

    id: TransitionExemptionId = Field(min_length=1)
    repository_id: RepositoryId = Field(min_length=1)
    source_ref: str = Field(min_length=1)
    base_ref: str = Field(min_length=1)
    head_prefix: str = Field(min_length=1)
    sha_prefix_length: int = Field(default=12, ge=7, le=40)


class _ReviewPolicyCheckInput(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(extra="forbid", frozen=True, strict=True)

    name: str = Field(min_length=1, max_length=256)
    conclusion: CheckConclusion
    head_sha: str = Field(pattern=r"^[0-9a-f]{40}$")


class _ReviewPolicyReviewInput(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(extra="forbid", frozen=True, strict=True)

    reviewer: str = Field(min_length=1, max_length=256)
    state: ReviewState
    commit_sha: str | None = Field(default=None, pattern=r"^[0-9a-f]{40}$")
    reviewer_is_bot: bool = False


BaseRepositoryId = NewType("BaseRepositoryId", int)
HeadRepositoryId = NewType("HeadRepositoryId", int)


class _ReviewPolicyEvidenceInput(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(extra="forbid", frozen=True, strict=True)

    schema_version: Literal[1]
    pr_number: int | None = Field(default=None, gt=0)
    evaluated_head_sha: str = Field(pattern=r"^[0-9a-f]{40}$")
    current_head_sha: str = Field(pattern=r"^[0-9a-f]{40}$")
    base_ref: str = Field(min_length=1, max_length=1_024)
    head_ref: str = Field(min_length=1, max_length=1_024)
    base_repository_id: BaseRepositoryId = Field(gt=0)
    head_repository_id: HeadRepositoryId = Field(gt=0)
    is_draft: bool
    author_login: str = Field(min_length=1, max_length=256)
    author_is_bot: bool
    required_checks_complete: bool
    required_checks: tuple[_ReviewPolicyCheckInput, ...] = Field(max_length=512)
    reviews_complete: bool
    latest_human_reviews: tuple[_ReviewPolicyReviewInput, ...] = Field(max_length=10_000)
    threads_complete: bool
    threads_resolved: bool
    body: str = Field(max_length=1_048_576)


class OutputFormat(StrEnum):
    """Stable report renderers."""

    JSON = "json"
    PRETTY_JSON = "pretty-json"
    TEXT = "text"


class SchemaDocument(StrEnum):
    BASELINE = "baseline"
    REPORT = "report"
    CATALOG = "catalog"


def _version_callback(value: object) -> None:
    if value is True:
        typer.echo(_installed_version())
        raise typer.Exit


@app.callback()
def root_command(
    *,
    version: Annotated[
        bool,
        typer.Option("--version", callback=_version_callback, is_eager=True),
    ] = False,
) -> None:
    """Run deterministic repository analysis."""


def main() -> None:
    app()


@app.command("capabilities")
def capabilities_command() -> None:
    """Describe the stable machine capabilities without inspecting a repository."""
    typer.echo(canonical_json(capabilities_payload()))


@app.command("catalog")
def catalog_command() -> None:
    """Export the deterministic public product, rule, command, and schema catalog."""
    from repo_standards.catalog import build_catalog  # ruff: ignore[import-outside-top-level] -- only catalog export needs the complete reference model.

    try:
        payload = build_catalog(app, package_version=_installed_version())
    except (ConfigurationError, TypeError, ValueError) as error:
        _emit_command_error(
            "catalog",
            "catalog.invalid",
            str(error),
            remediation="Repair the installed metadata before publishing its public catalog.",
        )
    typer.echo(canonical_json(payload.model_dump(mode="json")))


@worktree_app.command("new")
def worktree_new_command(branch: Annotated[str, typer.Argument()]) -> None:
    from repo_standards.worktree import create  # ruff: ignore[import-outside-top-level] - defer worktree operations for other commands.

    try:
        path = create(Path.cwd(), branch)
    except (OSError, ValueError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(2) from error
    typer.echo(str(path))


@worktree_app.command("guard")
def worktree_guard_command(_old: str, _new: str, _flag: str) -> None:
    from repo_standards.worktree import guard  # ruff: ignore[import-outside-top-level] - defer worktree operations for other commands.

    raise typer.Exit(guard(Path.cwd()))


@worktree_app.command("audit")
def worktree_audit_command(organization: Annotated[Path, typer.Argument()]) -> None:
    from repo_standards.worktree import audit  # ruff: ignore[import-outside-top-level] - defer worktree operations for other commands.

    rows = audit(organization)
    typer.echo(
        canonical_json(
            [
                {"path": row.path, "branch": row.branch, "state": row.state, "fix": row.fix}
                for row in rows
            ]
        )
    )
    if rows:
        raise typer.Exit(1)


@app.command("commit-message")
def commit_message_command(
    message_file: Annotated[Path, typer.Argument(help="Git commit-message file to validate.")],
    fix_safe: Annotated[  # ruff: ignore[boolean-positional-parameter-default] - Typer option
        bool,
        typer.Option(
            "--fix-safe/--no-fix-safe",
            help="Apply only verified mechanical header normalization.",
        ),
    ] = False,
    output_format: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.TEXT,
    advise: Annotated[  # ruff: ignore[boolean-positional-parameter-default] - explicit opt-in advisory
        bool,
        typer.Option("--advise", help="Advise on descriptive subject length without blocking."),
    ] = False,
) -> None:
    """Enforce `[(i/n) ][TICKET] type(scope)!: description` and safely normalize spacing/case."""
    try:
        result = check_local_commit_message_file(message_file, root=Path.cwd(), fix_safe=fix_safe)
    except (ConfigurationError, OSError) as error:
        _emit_command_error(
            "commit-message",
            "analysis.incomplete",
            str(error),
            phase="analysis",
            remediation="Provide exactly one bounded UTF-8 regular commit-message file.",
        )
    payload = _commit_message_payload(result, fix_safe_enabled=fix_safe)
    advisories = (
        subject_advisories(result.header) if advise and is_commit_message_satisfied(result) else ()
    )
    if advise:
        payload = {
            **payload,
            "advisories": [
                {"code": advice.code, "message": advice.message, "remediation": advice.remediation}
                for advice in advisories
            ],
        }
    if output_format is OutputFormat.TEXT:
        rendered = _render_commit_message(result)
        if rendered:
            typer.echo(rendered, nl=False)
        for advice in advisories:
            typer.echo(f"Advisory: {advice.code}\n{advice.message}\n{advice.remediation}")
    elif output_format is OutputFormat.PRETTY_JSON:
        typer.echo(json.dumps(payload, indent=2, sort_keys=True) + "\n", nl=False)
    else:
        typer.echo(canonical_json(payload) + "\n", nl=False)
    if not is_commit_message_satisfied(result):
        raise typer.Exit(1)


def _commit_message_payload(
    result: CommitMessageResult,
    *,
    fix_safe_enabled: bool,
) -> _CommitMessagePayload:
    match result:
        case ValidCommitMessage() | RejectedCommitMessage():
            fixed, replacement = False, None
        case ProposedCommitRepair(replacement_header=proposed):
            fixed, replacement = False, proposed
        case AppliedCommitRepair(header=applied):
            fixed, replacement = True, applied
        case _:
            assert_never(result)
    return {
        **_envelope(
            "commit-message",
            provenance={"kind": "commit-message-file"},
            outcome=CompletedOutcome.PASSED
            if is_commit_message_satisfied(result)
            else CompletedOutcome.FINDINGS,
        ),
        "policy": {
            "id": "managed-conventional-header-v1",
            "enforcement": "strict",
            "safe_fix": True,
            "safe_fix_enabled": fix_safe_enabled,
        },
        "summary": {
            "satisfied": is_commit_message_satisfied(result),
            "fix_applied": fixed,
            "replacement_message": replacement,
            "replacement_header": replacement,
        },
        "findings": [
            {"code": finding.code, "message": finding.message, "remediation": finding.remediation}
            for finding in commit_message_findings(result)
        ],
    }


def _render_commit_message(result: CommitMessageResult) -> str:
    match result:
        case AppliedCommitRepair():
            return "Commit message: safely normalized; validation passed.\n"
        case ValidCommitMessage():
            return ""
        case RejectedCommitMessage(finding=finding) | ProposedCommitRepair(finding=finding):
            return (
                f"Commit message: {finding.code}\n{finding.message}\nFix: {finding.remediation}\n"
            )
        case _:
            assert_never(result)


@pull_request_app.command("text")
def pull_request_text_command(
    body_file: Annotated[Path, typer.Argument(help="UTF-8 file containing the proposed PR body.")],
    output_format: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.TEXT,
    title: Annotated[
        str | None, typer.Option("--title", help="Proposed single-line PR title.")
    ] = None,
) -> None:
    """Preview default description budgets without Git or provider evidence; warnings exit zero."""
    try:
        body = without_bot_footer(_read_pull_request_body(body_file))
        if title is not None and ("\n" in title or "\r" in title):
            ConfigurationError.fail("pull request title must be one line")
    except (ConfigurationError, OSError) as error:
        _emit_command_error(
            "pull-request text",
            "analysis.incomplete",
            str(error),
            remediation="Provide a bounded UTF-8 body file; keep any title on one line.",
        )
    description = (
        analyze_description(body) if len(body) <= DEFAULT_MAXIMUM_BODY_CHARACTERS else None
    )
    remediation = {
        "body_too_long": "Shorten the body, including hidden markup and links.",
        "body_prose_too_long": "Link detailed evidence; retain the outcome and material caveats.",
        "body_code_example_invalid": "Use nonempty, closed code fences with a language tag.",
    }
    warnings = [
        {"code": reason.value, "severity": "warning", "remediation": remediation[reason.value]}
        for reason in description_reasons(description)
    ]
    if title is not None:
        warnings.extend(
            {
                "code": advice.code,
                "severity": "warning",
                "message": advice.message,
                "remediation": advice.remediation,
            }
            for advice in subject_advisories(title, allow_plain=True)
        )
    payload = {
        **_envelope(
            "pull-request text",
            provenance={"kind": "pull-request-body-file"},
            outcome=CompletedOutcome.FINDINGS if warnings else CompletedOutcome.PASSED,
        ),
        "policy": {
            "enforcement": "advisory",
            "maximum_body_characters": DEFAULT_MAXIMUM_BODY_CHARACTERS,
            "maximum_prose_characters": DEFAULT_MAXIMUM_PROSE_CHARACTERS,
        },
        "summary": {
            "body_characters": len(body),
            "description": (
                {
                    "prose_characters": description.prose_characters,
                    "code_examples": description.code_examples,
                    "invalid_code_examples": description.invalid_code_examples,
                }
                if description is not None
                else None
            ),
        },
        "warnings": warnings,
    }
    if output_format is OutputFormat.TEXT:
        typer.echo(f"PR text: {len(warnings)} warning(s); {len(body)} total characters.")
        for finding in warnings:
            if "message" in finding:
                typer.echo(f"{finding['code']}: {finding['message']}")
                typer.echo(finding["remediation"])
                continue
            typer.echo(f"{finding['code']}: {finding['remediation']}")
    elif output_format is OutputFormat.PRETTY_JSON:
        typer.echo(json.dumps(payload, indent=2, sort_keys=True))
    else:
        typer.echo(canonical_json(payload))


def _read_pull_request_body(path: Path) -> str:
    resolved = path.resolve(strict=True)
    if not resolved.is_file():
        ConfigurationError.fail("pull request body must be a regular file")
    with resolved.open("rb") as stream:
        content = stream.read(_MAX_REVIEW_POLICY_EVIDENCE_BYTES + 1)
    if len(content) > _MAX_REVIEW_POLICY_EVIDENCE_BYTES:
        ConfigurationError.fail("pull request body exceeds 1048576 bytes")
    try:
        return content.decode("utf-8")
    except UnicodeDecodeError:
        ConfigurationError.fail("pull request body must be UTF-8")


@pull_request_app.command("size")
def pull_request_size_command(  # ruff: ignore[too-many-parameters,too-many-positional-parameters] - Typer command options stay explicit
    root: Annotated[Path, typer.Argument()] = Path(),
    base: Annotated[str, typer.Option(help="Trusted base revision used for diff and policy.")] = "",
    head: Annotated[str, typer.Option(help="Head revision to compare with the base.")] = "HEAD",
    generated_attribute: Annotated[
        str,
        typer.Option(help="Git attribute that marks repository-specific excluded artifacts."),
    ] = "pr-size-excluded",
    report_path: Annotated[
        Path | None,
        typer.Option(
            "--report-path",
            help="Write the complete canonical JSON report to this path.",
        ),
    ] = None,
    output_format: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.TEXT,
) -> None:
    """Count authored production and test churn; exclude declared generated artifacts.

    Test categories describe paths, not a review-cost exemption. Review each case:
    each case should protect a distinct contract, regression, boundary, interaction,
    or lifecycle. Consolidate equivalent cases into readable named tables and reuse
    owned fixtures; preserve independent oracles, case isolation, and safety checks.
    Coverage percentages and test counts alone do not justify another case.

    Counted review lines include production and test categories, including support
    and configuration. Churn measures additions plus deletions, not net LOC.

    Source-semantic test-quality checks belong to Code Standards. Do not infer
    quality from a test filename, file length, or the excluded-line count.
    """
    if not base:
        _emit_command_error(
            "pull-request size",
            "request.invalid",
            "--base is required",
            phase="request",
            remediation="Pass --base with the trusted revision used for the pull request.",
        )
    try:
        result = analyze_pull_request_size(
            root,
            base=base,
            head=head,
            generated_attribute=generated_attribute,
        )
    except (ConfigurationError, OSError) as error:
        _emit_command_error(
            "pull-request size",
            "analysis.incomplete",
            str(error),
            phase="analysis",
            remediation=(
                "Fetch and verify the base and head revisions, then retry from a Git worktree."
            ),
        )
    top_files = 10
    payload = _pull_request_size_payload(result, top_files=top_files)
    if report_path is not None:
        try:
            report_path.write_text(canonical_json(payload) + "\n", encoding="utf-8")
        except OSError as error:
            _emit_command_error(
                "pull-request size",
                "output.incomplete",
                str(error),
                phase="output",
                remediation="Choose a writable --report-path and retry.",
            )
    if output_format is OutputFormat.TEXT:
        typer.echo(_render_pull_request_size(result, top_files=top_files), nl=False)
    elif output_format is OutputFormat.PRETTY_JSON:
        typer.echo(json.dumps(payload, indent=2, sort_keys=True) + "\n", nl=False)
    else:
        typer.echo(canonical_json(payload) + "\n", nl=False)


def _pull_request_size_payload(
    result: PullRequestSize, *, top_files: int
) -> _PullRequestSizePayload:
    category_lines = result.category_lines()
    summary = result.summary
    largest = _largest_counted_files(result, top_files)
    return {
        **_envelope(
            "pull-request size",
            provenance={"kind": "git-revisions", "base": result.base, "head": result.head},
        ),
        "policy": {
            "test_conventions": True,
            "generated_attribute": result.generated_attribute,
            "attribute_source": result.base,
        },
        "summary": {
            "counted_lines": summary.counted_lines,
            "excluded_lines": summary.excluded_lines,
            "total_lines": summary.total_lines,
            "changed_files": summary.changed_files,
            "categories": {**category_lines},
            "additions": summary.additions,
            "deletions": summary.deletions,
            "counted_files": summary.counted_files,
            "counted_additions": summary.counted_additions,
            "counted_deletions": summary.counted_deletions,
            "excluded_files": summary.excluded_files,
            "excluded_additions": summary.excluded_additions,
            "excluded_deletions": summary.excluded_deletions,
            "binary_files": summary.binary_files,
        },
        "categories": [_category_size_payload(category) for category in result.category_sizes()],
        "directories": [
            {
                "path": directory.path,
                "changed_files": directory.changed_files,
                "additions": directory.additions,
                "deletions": directory.deletions,
                "counted_lines": directory.counted_lines,
                "excluded_lines": directory.excluded_lines,
                "total_lines": directory.total_lines,
                "categories": [
                    _category_size_payload(category) for category in directory.categories
                ],
            }
            for directory in result.directory_sizes()
        ],
        "files": [
            {
                "path": item.path,
                "additions": item.additions,
                "deletions": item.deletions,
                "category": item.category,
                "lines": item.lines,
            }
            for item in result.files
        ],
        "largest_counted_files": [
            {
                "path": item.path,
                "lines": item.lines,
                "additions": item.additions,
                "deletions": item.deletions,
            }
            for item in largest
        ],
    }


def _category_size_payload(category: PullRequestCategorySize) -> dict[str, JSONValue]:
    return {
        "category": category.category,
        "changed_files": category.changed_files,
        "additions": category.additions,
        "deletions": category.deletions,
        "lines": category.lines,
    }


def _render_pull_request_size(result: PullRequestSize, *, top_files: int) -> str:
    categories = result.category_lines()
    summary = result.summary
    lines = [
        (
            f"Counted review size: {summary.counted_lines} lines "
            f"(+{summary.counted_additions}/-{summary.counted_deletions}, "
            f"{summary.counted_files} files)"
        ),
        (
            f"Excluded churn: {summary.excluded_lines} lines "
            f"(+{summary.excluded_additions}/-{summary.excluded_deletions}, "
            f"{summary.excluded_files} files)"
        ),
        (
            f"Total churn: {summary.total_lines} lines "
            f"(+{summary.additions}/-{summary.deletions}, {summary.changed_files} files)"
        ),
        "Categories: " + ", ".join(f"{name}={value}" for name, value in categories.items()),
    ]
    largest = _largest_counted_files(result, top_files)
    if largest:
        lines.append("Largest counted files:")
        lines.extend(f"  {item.lines:>6}  {item.path}" for item in largest)
    return "\n".join(lines) + "\n"


def _largest_counted_files(result: PullRequestSize, maximum: int) -> list[PullRequestFileSize]:
    return nsmallest(
        maximum,
        (item for item in result.files if item.category == "production"),
        key=lambda item: (-item.lines, item.path),
    )


@pull_request_app.command("documentation")
def pull_request_documentation_command(
    root: Annotated[Path, typer.Argument()] = Path(),
    base: Annotated[str, typer.Option(help="Trusted base revision used for policy.")] = "",
    head: Annotated[str, typer.Option(help="Head revision to compare with the base.")] = "HEAD",
    output_format: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.TEXT,
) -> None:
    """Reject new README/docs content and enforce the trusted Markdown page budget."""
    if not base:
        _emit_command_error(
            "pull-request documentation",
            "request.invalid",
            "--base is required",
            phase="request",
            remediation="Pass --base with the trusted pull-request base revision.",
        )
    try:
        result = analyze_pull_request_documentation(root, base=base, head=head)
    except (ConfigurationError, OSError) as error:
        _emit_command_error(
            "pull-request documentation",
            "analysis.incomplete",
            str(error),
            phase="analysis",
            remediation="Fetch and verify the base and head revisions, then retry.",
        )
    payload = _pull_request_documentation_payload(result)
    if output_format is OutputFormat.TEXT:
        typer.echo(_render_pull_request_documentation(result), nl=False)
    elif output_format is OutputFormat.PRETTY_JSON:
        typer.echo(json.dumps(payload, indent=2, sort_keys=True) + "\n", nl=False)
    else:
        typer.echo(canonical_json(payload) + "\n", nl=False)
    if not result.satisfied:
        raise typer.Exit(1)


def _pull_request_documentation_payload(
    result: PullRequestDocumentation,
) -> _DocumentationPayload:
    return {
        **_envelope(
            "pull-request documentation",
            provenance={"kind": "git-revisions", "base": result.base, "head": result.head},
            outcome=CompletedOutcome.PASSED if result.satisfied else CompletedOutcome.FINDINGS,
        ),
        "policy": {
            "maximum_added_pages": result.maximum_added_pages,
            "maximum_added_content_files": 0,
            "source": result.base,
        },
        "summary": {
            "satisfied": result.satisfied,
            "added_pages": len(result.added_pages),
            "exempt_pages": len(result.exempt_pages),
            "added_content_files": len(result.added_content_paths),
        },
        "findings": list(result.added_pages),
        "content_findings": list(result.added_content_paths),
        "exemptions": list(result.exempt_pages),
    }


def _render_pull_request_documentation(result: PullRequestDocumentation) -> str:
    lines = [
        f"Added Markdown pages: {len(result.added_pages)}/{result.maximum_added_pages}",
    ]
    lines.extend(f"  {path}" for path in result.added_pages)
    lines.append(f"README/docs files with added content: {len(result.added_content_paths)}/0")
    lines.extend(f"  {path}" for path in result.added_content_paths)
    if result.exempt_pages:
        lines.append(f"Explicitly exempt pages: {len(result.exempt_pages)}")
        lines.extend(f"  {path}" for path in result.exempt_pages)
    if not result.satisfied:
        lines.append(
            "Remove the added documentation; express behavior in code, tests and CLI help."
        )
    return "\n".join(lines) + "\n"


def _trusted_review_policy(
    root: Path, manifest: Path | None, *, base: GitObjectId
) -> _TrustedReviewPolicy:
    if manifest is None:
        configured = load_trusted_base_manifest(root, base).manifest
    else:
        configured = load_manifest(manifest if manifest.is_absolute() else root / manifest)
    configured_pull_request = configured.pull_request if configured is not None else None
    if configured_pull_request is None or configured_pull_request.review_policy is None:
        ConfigurationError.fail("trusted manifest must define pull_request.review_policy")
    return _TrustedReviewPolicy(configured_pull_request, configured_pull_request.review_policy)


@pull_request_app.command("review-policy")
def pull_request_review_policy_command(  # ruff: ignore[too-many-parameters,too-many-positional-parameters] - trusted inputs stay explicit
    root: Annotated[Path, typer.Argument()] = Path(),
    base: Annotated[str, typer.Option(help="Exact trusted base commit SHA.")] = "",
    head: Annotated[str, typer.Option(help="Exact evaluated pull-request head commit SHA.")] = "",
    evidence: Annotated[
        Path | None,
        typer.Option(help="Strict, complete provider evidence JSON."),
    ] = None,
    manifest: Annotated[
        Path | None,
        typer.Option(help="Explicit trusted manifest; defaults to the manifest in --base."),
    ] = None,
    generated_attribute: Annotated[
        str,
        typer.Option(help="Git attribute that marks repository-specific excluded artifacts."),
    ] = "pr-size-excluded",
) -> None:
    """Require short prose, well-formed examples, isolated migrations and approvals.

    Defaults: 2,000 total characters and 500 prose characters. Use closed,
    language-tagged code fences when examples help explain the change.

    The total includes Markdown and comments.
    Migration-only PRs and declared domain roots need one approval; an approval of
    an earlier commit still counts. PR size does not set an approval floor.
    Coupling other files requires a tracked migration_exception with reason,
    alternatives, and every coupled path, plus two human approvals on this head.
    Trusted promotion exemptions preserve their existing scope behavior.
    """
    if not re.fullmatch(r"[0-9a-f]{40}", base) or not re.fullmatch(r"[0-9a-f]{40}", head):
        _emit_command_error(
            "pull-request review-policy",
            "request.invalid",
            "--base and --head must be exact lowercase 40-character commit SHAs",
            phase="request",
            remediation="Pass the immutable base and pull-request head commit object IDs.",
        )
    if evidence is None:
        _emit_command_error(
            "pull-request review-policy",
            "request.invalid",
            "--evidence is required",
            phase="request",
            remediation="Write the complete provider evidence JSON and pass its path.",
        )
    try:  # ruff: ignore[too-many-statements-in-try-clause] - one fail-closed evidence transaction
        resolved_root = root.resolve(strict=True)
        trusted_policy = _trusted_review_policy(resolved_root, manifest, base=GitObjectId(base))
        configured_pull_request = trusted_policy.pull_request
        configured = trusted_policy.config
        provider = _load_review_policy_evidence(evidence)
        _require_complete_review_policy_evidence(provider)
        _require_allowlisted_bot_reviews(provider, configured)
        if provider.evaluated_head_sha != head:
            ConfigurationError.fail(
                "evidence evaluated_head_sha must equal the exact --head commit SHA"
            )
        _require_exact_configured_checks(provider, configured)
        activation = _authenticated_activation(configured, provider, base=base, head=head)
        transition_exemption = _matching_review_policy_transition(
            root=resolved_root,
            base=GitObjectId(base),
            provider=provider,
            configured_pull_request=configured_pull_request,
        )
        if transition_exemption is None:
            size = analyze_pull_request_size(
                resolved_root,
                base=base,
                head=head,
                generated_attribute=generated_attribute,
            )
            changed_paths = tuple(item.path for item in size.files)
            missing_sections = missing_required_body_sections(
                without_bot_footer(provider.body),
                configured.required_body_sections,
            )
        else:
            size = None
            changed_paths = ()
            missing_sections = ()
        reviews = tuple(
            HumanReviewEvidence(
                reviewer=item.reviewer,
                state=item.state,
                commit_sha=GitObjectId(item.commit_sha) if item.commit_sha is not None else None,
                allowlisted_bot=item.reviewer_is_bot,
            )
            for item in provider.latest_human_reviews
        )
        result = evaluate_review_policy(
            ReviewPolicyEvidence(
                changed_paths=changed_paths,
                evaluated_head_sha=GitObjectId(provider.evaluated_head_sha),
                current_head_sha=GitObjectId(provider.current_head_sha),
                required_checks=tuple(
                    RequiredCheckEvidence(item.name, item.conclusion)
                    for item in provider.required_checks
                ),
                latest_human_reviews=reviews,
                threads_resolved=provider.threads_resolved,
                author_is_bot=provider.author_is_bot,
                body=provider.body,
                migration_exception=_candidate_migration_exception(
                    resolved_root, GitObjectId(head), changed_paths, configured.migration_roots
                ),
            ),
            ReviewPolicyConfig(
                migration_roots=configured.migration_roots,
                verified_activation=activation,
                author_review_floor=1
                if transition_exemption is None and _is_allowlisted_bot_author(provider, configured)
                else 0,
                accepted_check_conclusions=frozenset(
                    CheckConclusion(item) for item in configured.accepted_check_conclusions
                ),
                require_resolved_threads=configured.require_resolved_threads,
                maximum_body_characters=configured.maximum_body_characters,
                maximum_prose_characters=configured.maximum_prose_characters,
                domain_roots=configured.domain_roots,
            ),
        )
    except (ConfigurationError, OSError, ValidationError, ValueError) as error:
        _emit_command_error(
            "pull-request review-policy",
            "analysis.incomplete",
            str(error),
            phase="analysis",
            remediation=(
                "Verify the repository manifest, exact revisions, and complete provider evidence."
            ),
        )
    payload = _pull_request_review_policy_payload(
        base=base,
        size=size,
        provider=provider,
        configured=configured,
        reviews=reviews,
        result=result,
        missing_sections=missing_sections,
        transition_exemption=transition_exemption,
    )
    if activation is not None:
        payload = {**payload, "nonproduction_activation": activation.binding.payload()}
    typer.echo(canonical_json(payload) + "\n", nl=False)
    if not _review_policy_merge_ready(
        result=result,
        provider=provider,
        missing_sections=missing_sections,
        transition_exemption=transition_exemption,
        configured=configured,
    ):
        raise typer.Exit(1)


def _require_exact_configured_checks(
    provider: _ReviewPolicyEvidenceInput, configured: PullRequestReviewPolicyConfig
) -> None:
    configured_check_names = tuple(configured.required_checks)
    observed_check_names = tuple(item.name for item in provider.required_checks)
    if len(observed_check_names) != len(set(observed_check_names)):
        ConfigurationError.fail("required_checks evidence contains duplicate check names")
    if set(observed_check_names) != set(configured_check_names):
        ConfigurationError.fail(
            "required_checks evidence must contain exactly the checks in the trusted manifest"
        )


def _authenticated_activation(
    configured: PullRequestReviewPolicyConfig,
    provider: _ReviewPolicyEvidenceInput,
    *,
    base: str,
    head: str,
) -> VerifiedActivation | None:
    if configured.nonproduction_activation is None or provider.pr_number is None:
        return None
    # Imported only for the explicitly opted-in authenticated lane, not ordinary CLI use.
    from repo_standards.github_review_policy import GitHubClient  # ruff: ignore[import-outside-top-level] -- lazy import avoids the provider dependency for ordinary CLI use

    token = os.environ.get("GITHUB_TOKEN", "")  # ruff: ignore[banned-api] -- GitHub runner authentication contract
    repository = os.environ.get("GITHUB_REPOSITORY", "")  # ruff: ignore[banned-api] -- GitHub runner identity contract
    if not token or not repository:
        return None
    client = GitHubClient(
        token=token,
        repository=repository,
        api_url=os.environ.get("GITHUB_API_URL", "https://api.github.com"),  # ruff: ignore[banned-api] -- GitHub runner endpoint contract
    )
    return authenticate_activation(
        client,
        policy=configured.nonproduction_activation,
        number=provider.pr_number,
        base_sha=base,
        head_sha=head,
    )


def _candidate_migration_exception(
    root: Path, head: GitObjectId, paths: tuple[str, ...], roots: tuple[str, ...]
) -> MigrationCouplingException | None:
    if not migration_coupled_paths(paths, roots):
        return None
    candidate = load_trusted_base_manifest(root, head).manifest
    return (
        candidate.pull_request.migration_exception
        if candidate is not None and candidate.pull_request is not None
        else None
    )


def _load_review_policy_evidence(path: Path) -> _ReviewPolicyEvidenceInput:
    try:
        if path.stat().st_size > _MAX_REVIEW_POLICY_EVIDENCE_BYTES:
            RequestError.fail("review policy evidence exceeds 1048576 bytes")
        return _ReviewPolicyEvidenceInput.model_validate_json(path.read_bytes())
    except OSError:
        RequestError.fail(f"cannot read review policy evidence: {path}")
    except ValidationError:
        RequestError.fail("review policy evidence does not match schema version 1")


def _require_complete_review_policy_evidence(provider: _ReviewPolicyEvidenceInput) -> None:
    incomplete = [
        name
        for name, complete in (
            ("required checks", provider.required_checks_complete),
            ("reviews", provider.reviews_complete),
            ("conversation threads", provider.threads_complete),
        )
        if not complete
    ]
    if incomplete:
        ConfigurationError.fail(f"provider evidence is incomplete for: {', '.join(incomplete)}")


def _require_allowlisted_bot_reviews(
    provider: _ReviewPolicyEvidenceInput,
    configured: PullRequestReviewPolicyConfig,
) -> None:
    trusted = {login.casefold() for login in configured.allowlisted_bot_reviewers}
    if any(
        item.reviewer_is_bot and item.reviewer.rpartition(":")[2].casefold() not in trusted
        for item in provider.latest_human_reviews
    ):
        ConfigurationError.fail(
            "bot review evidence must come from "
            "pull_request.review_policy.allowlisted_bot_reviewers"
        )


def _matching_review_policy_transition(
    *,
    root: Path,
    base: GitObjectId,
    provider: _ReviewPolicyEvidenceInput,
    configured_pull_request: PullRequestConfig,
) -> str | None:
    review_policy = configured_pull_request.review_policy
    if (
        review_policy is None
        or provider.head_repository_id != provider.base_repository_id
        or provider.current_head_sha != provider.evaluated_head_sha
        or provider.author_login not in review_policy.transition_actors
    ):
        return None
    exemptions = set(review_policy.transition_exemptions)
    return matching_transition_exemption(
        root,
        base_object_id=base,
        head_object_id=GitObjectId(provider.evaluated_head_sha),
        repository_id=RepositoryId(str(provider.head_repository_id)),
        base_ref=provider.base_ref,
        head_ref=provider.head_ref,
        exemptions=tuple(
            TransitionExemption(
                exemption_id=TransitionExemptionId(transition.transition_id),
                repository_id=RepositoryId(str(provider.base_repository_id)),
                source_ref=f"origin/{transition.source_ref}",
                base_ref=transition.base_ref,
                head_prefix=transition.head_prefix,
                sha_prefix_length=transition.sha_prefix_length,
            )
            for transition in configured_pull_request.commit_history.transitions
            if transition.transition_id in exemptions
        ),
        reviewed_resolution=any(
            review.state is ReviewState.APPROVED
            and review.commit_sha == provider.evaluated_head_sha
            and not review.reviewer_is_bot
            for review in provider.latest_human_reviews
        ),
    )


def _is_allowlisted_bot_author(
    provider: _ReviewPolicyEvidenceInput,
    configured: PullRequestReviewPolicyConfig,
) -> bool:
    login = provider.author_login.casefold()
    return provider.author_is_bot and any(
        login == author.casefold() for author in configured.trusted_bot_authors
    )


def _review_policy_merge_ready(
    *,
    result: ReviewPolicyResult,
    provider: _ReviewPolicyEvidenceInput,
    missing_sections: tuple[str, ...],
    transition_exemption: str | None,
    configured: PullRequestReviewPolicyConfig,
) -> bool:
    return (
        result.merge_ready
        and not missing_sections
        and not provider.is_draft
        and (
            not provider.author_is_bot
            or transition_exemption is not None
            or _is_allowlisted_bot_author(provider, configured)
        )
        and provider.head_repository_id == provider.base_repository_id
        and all(check.head_sha == provider.evaluated_head_sha for check in provider.required_checks)
    )


def _pull_request_review_policy_payload(  # ruff: ignore[too-many-parameters] - receipt inputs are distinct evidence domains
    *,
    base: str,
    size: PullRequestSize | None,
    provider: _ReviewPolicyEvidenceInput,
    configured: PullRequestReviewPolicyConfig,
    reviews: tuple[HumanReviewEvidence, ...],
    result: ReviewPolicyResult,
    missing_sections: tuple[str, ...],
    transition_exemption: str | None,
) -> _ReviewPolicyPayload:
    merge_ready = _review_policy_merge_ready(
        result=result,
        provider=provider,
        missing_sections=missing_sections,
        transition_exemption=transition_exemption,
        configured=configured,
    )
    summary = size.summary if size is not None else None
    reasons = _review_policy_receipt_reasons(
        result=result,
        provider=provider,
        missing_sections=missing_sections,
        transition_exemption=transition_exemption,
        configured=configured,
    )
    return {
        **_envelope(
            "pull-request review-policy",
            provenance={
                "kind": "git-revisions-and-provider-evidence",
                "base": base,
                "evaluated_head": provider.evaluated_head_sha,
                "current_head": provider.current_head_sha,
            },
            outcome=CompletedOutcome.PASSED if merge_ready else CompletedOutcome.FINDINGS,
        ),
        "policy": {
            "migration_roots": list(configured.migration_roots),
            "required_checks": list(configured.required_checks),
            "accepted_check_conclusions": list(configured.accepted_check_conclusions),
            "require_resolved_threads": configured.require_resolved_threads,
            "required_body_sections": list(configured.required_body_sections),
            "maximum_body_characters": configured.maximum_body_characters,
            "maximum_prose_characters": configured.maximum_prose_characters,
            "domain_roots": list(configured.domain_roots),
            "require_migration_isolation": True,
            "transition_exemptions": list(configured.transition_exemptions),
            "transition_actors": list(configured.transition_actors),
            "trusted_bot_authors": list(configured.trusted_bot_authors),
            "allowlisted_bot_reviewers": list(configured.allowlisted_bot_reviewers),
        },
        "summary": {
            "merge_ready": merge_ready,
            "required_human_reviews": result.required_human_reviews,
            "current_human_approvals": result.current_human_approvals,
            "current_allowlisted_bot_approvals": len(result.allowlisted_bot_approvers),
            "allowlisted_bot_approvers": list(result.allowlisted_bot_approvers),
            "touches_migration": result.touches_migration,
            "touches_domain": result.touches_domain,
            "migration_coupled_paths": list(result.migration_coupled_paths),
            "migration_exception_accepted": result.migration_exception_accepted,
            "body_characters": len(without_bot_footer(provider.body)),
            "description": {
                "prose_characters": result.description.prose_characters,
                "code_examples": result.description.code_examples,
                "invalid_code_examples": result.description.invalid_code_examples,
            }
            if result.description is not None
            else None,
            "transition_exemption": transition_exemption,
            "missing_body_sections": list(missing_sections),
            "reasons": [*reasons],
        },
        "counts": {
            "changed_files": summary.changed_files if summary is not None else None,
            "counted_files": summary.counted_files if summary is not None else None,
            "excluded_files": summary.excluded_files if summary is not None else None,
            "binary_files": summary.binary_files if summary is not None else None,
            "required_checks": len(configured.required_checks),
            "human_reviews": sum(not review.allowlisted_bot for review in reviews),
            "allowlisted_bot_reviews": sum(review.allowlisted_bot for review in reviews),
        },
        "earlier_approvals": [
            {
                "reviewer": review.reviewer,
                "commit_sha": review.commit_sha,
                "carried_forward": review.reviewer in result.carried_forward_reviewers,
                "allowlisted_bot": review.allowlisted_bot,
            }
            for review in reviews
            if review.state is ReviewState.APPROVED
            and review.commit_sha != provider.evaluated_head_sha
        ],
        "size": (
            {
                "classification": "measured",
                "counted_lines": summary.counted_lines,
                "excluded_lines": summary.excluded_lines,
                "total_lines": summary.total_lines,
                "additions": summary.additions,
                "deletions": summary.deletions,
                "counted_additions": summary.counted_additions,
                "counted_deletions": summary.counted_deletions,
                "excluded_additions": summary.excluded_additions,
                "excluded_deletions": summary.excluded_deletions,
                "categories": {**size.category_lines()},
            }
            if size is not None and summary is not None
            else {
                "classification": "transition-exempt",
                "counted_lines": None,
                "excluded_lines": None,
                "total_lines": None,
                "additions": None,
                "deletions": None,
                "counted_additions": None,
                "counted_deletions": None,
                "excluded_additions": None,
                "excluded_deletions": None,
                "categories": {},
            }
        ),
        "files": [
            {
                "path": item.path,
                "category": item.category,
                "additions": item.additions,
                "deletions": item.deletions,
                "lines": item.lines,
            }
            for item in (() if size is None else size.files)
        ],
    }


def _review_policy_receipt_reasons(
    *,
    result: ReviewPolicyResult,
    provider: _ReviewPolicyEvidenceInput,
    missing_sections: tuple[str, ...],
    transition_exemption: str | None,
    configured: PullRequestReviewPolicyConfig,
) -> list[str]:
    reasons = [reason.value for reason in result.reasons]
    if transition_exemption is not None:
        reasons.append("transition_exemption")
    if missing_sections:
        reasons.append("body_sections_incomplete")
    if provider.is_draft:
        reasons.append("draft_pull_request")
    if (
        provider.author_is_bot
        and transition_exemption is None
        and not _is_allowlisted_bot_author(provider, configured)
    ):
        reasons.append("bot_authored_pull_request")
    if provider.head_repository_id != provider.base_repository_id:
        reasons.append("cross_repository_pull_request")
    if any(check.head_sha != provider.evaluated_head_sha for check in provider.required_checks):
        reasons.append("check_head_mismatch")
    return reasons


@pull_request_app.command("prepare")
def pull_request_prepare_command(
    root: Annotated[Path, typer.Argument()] = Path(),
    *,
    base: Annotated[str, typer.Option(help="Fetched PR target branch.")],
    message: Annotated[str, typer.Option(help="Conventional message for the single commit.")],
    trust_repository_code: Annotated[
        bool, typer.Option(help="Authorize native commit hooks, signing and local configuration.")
    ] = False,
) -> None:
    """Squash a clean feature branch before opening its first PR (POSIX only)."""
    try:
        result = prepare_pull_request(
            root, base=base, message=message, trust_repository_code=trust_repository_code
        )
    except (ConfigurationError, OSError) as error:
        _emit_command_error(
            "pull-request prepare",
            "preparation.incomplete",
            str(error),
            phase="preparation",
            remediation=(
                "Review preserved Git state, resolve the error and retry before opening the PR."
            ),
        )
    typer.echo(f"Prepared {result.branch}: {result.original_head} -> {result.head}")


@pull_request_app.command("push")
def pull_request_push_command(
    root: Annotated[Path, typer.Argument()] = Path(),
    *,
    base: Annotated[str, typer.Option(help="Current fetched origin/<target> branch.")],
    message: Annotated[str, typer.Option(help="Conventional message for the single commit.")],
    trust_repository_code: Annotated[
        bool, typer.Option(help="Authorize native commit/push hooks and local Git configuration.")
    ] = False,
) -> None:
    """Prepare one commit and lease-push a same-repository branch before its first PR."""
    try:
        result = push_pull_request(
            root, base=base, message=message, trust_repository_code=trust_repository_code
        )
    except (ConfigurationError, OSError) as error:
        _emit_command_error(
            "pull-request push",
            "publication.incomplete",
            str(error),
            phase="publication",
            remediation="Preserve local and remote refs; resolve the error before retrying.",
        )
    typer.echo(f"Published {result.branch}: {result.original_head} -> {result.head}")


@pull_request_app.command("commits")
def pull_request_commits_command(  # ruff: ignore[too-many-parameters,too-many-positional-parameters] - Typer command options stay explicit
    root: Annotated[Path, typer.Argument()] = Path(),
    base: Annotated[str, typer.Option(help="Exact pull-request base revision.")] = "",
    head: Annotated[str, typer.Option(help="Exact pull-request head revision.")] = "HEAD",
    base_ref: Annotated[str | None, typer.Option(help="Pull-request base ref name.")] = None,
    head_ref: Annotated[str | None, typer.Option(help="Pull-request head ref name.")] = None,
    repository_id: Annotated[
        RepositoryId | None,
        typer.Option(
            parser=RepositoryId,
            help="Exact PR head owner/name identity used by transition exemptions.",
        ),
    ] = None,
    maximum_commits: Annotated[
        int,
        typer.Option("--max-commits", help="Maximum unnumbered non-merge commits."),
    ] = DEFAULT_MAXIMUM_COMMITS,
    transition_exemption: Annotated[
        list[str] | None,
        typer.Option(
            "--transition-exemption",
            help="Trusted JSON transition exemption; repeat for multiple transitions.",
        ),
    ] = None,
    github_event: Annotated[
        Path | None,
        typer.Option(help="GitHub Actions event payload containing exact pull-request evidence."),
    ] = None,
    advisory: Annotated[  # ruff: ignore[boolean-positional-parameter-default] - Typer renders this as an option
        bool,
        typer.Option(help="Report policy findings without a nonzero policy exit."),
    ] = False,
    quiet: Annotated[  # ruff: ignore[boolean-positional-parameter-default] - Typer renders this as an option
        bool,
        typer.Option(help="Suppress output only when analysis completes successfully."),
    ] = False,
    output_format: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.TEXT,
) -> None:
    """Require concise PR history or one complete explicitly numbered series."""
    if github_event is None and not base and not advisory:
        _emit_command_error(
            "pull-request commits",
            "request.invalid",
            "--base is required unless --github-event is used",
            phase="request",
            remediation="Pass exact provider evidence or use advisory local discovery.",
        )
    try:
        exemptions = tuple(
            _parse_transition_exemption(value) for value in (transition_exemption or ())
        )
    except (TypeError, ValueError) as error:
        _emit_command_error(
            "pull-request commits",
            "request.invalid",
            str(error),
            phase="request",
            remediation="Correct the trusted transition exemption configuration.",
        )
    try:
        resolved = _resolve_pull_request_commits_request(
            root=root,
            base=base,
            head=head,
            base_ref=base_ref,
            head_ref=head_ref,
            repository_id=repository_id,
            maximum_commits=maximum_commits,
            exemptions=exemptions,
            github_event=github_event,
            advisory=advisory,
        )
    except (ConfigurationError, OSError) as error:
        if advisory:
            _emit_pull_request_commits_advisory_incomplete(
                error,
                output_format=output_format,
            )
            return
        _emit_command_error(
            "pull-request commits",
            "analysis.incomplete",
            str(error),
            phase="analysis",
            remediation=(
                "Fetch complete base/head history and verify every trusted transition input."
            ),
        )
    if isinstance(resolved, NotApplicable):
        if not quiet:
            _emit_pull_request_commits_not_applicable(
                resolved,
                output_format=output_format,
            )
        return
    result = resolved
    payload = _pull_request_commits_payload(result, advisory=advisory)
    if quiet and not result.has_findings:
        pass
    elif output_format is OutputFormat.TEXT:
        typer.echo(_render_pull_request_commits(result, advisory=advisory), nl=False)
    elif output_format is OutputFormat.PRETTY_JSON:
        typer.echo(json.dumps(payload, indent=2, sort_keys=True) + "\n", nl=False)
    else:
        typer.echo(canonical_json(payload) + "\n", nl=False)
    if not advisory and not result.satisfied:
        raise typer.Exit(1)


def _resolve_pull_request_commits_request(  # ruff: ignore[too-many-parameters] - CLI evidence remains explicit
    *,
    root: Path,
    base: str,
    head: str,
    base_ref: str | None,
    head_ref: str | None,
    repository_id: RepositoryId | None,
    maximum_commits: int,
    exemptions: tuple[TransitionExemption, ...],
    github_event: Path | None,
    advisory: bool,
) -> PullRequestCommits | NotApplicable:
    if github_event is not None:
        manual_input = any(
            (
                bool(base),
                head != "HEAD",
                base_ref is not None,
                head_ref is not None,
                repository_id is not None,
                maximum_commits != DEFAULT_MAXIMUM_COMMITS,
                bool(exemptions),
                advisory,
            )
        )
        if manual_input:
            ConfigurationError.fail(
                "--github-event cannot be combined with manual evidence, "
                "policy overrides, or --advisory"
            )
        event_name = os.environ.get(  # ruff: ignore[banned-api] - GitHub supplies the trusted event kind
            "GITHUB_EVENT_NAME", ""
        )
        if not event_name:
            ConfigurationError.fail("GITHUB_EVENT_NAME is required with --github-event")
        github_workspace = os.environ.get(  # ruff: ignore[banned-api] - scope runner evidence to its workspace
            "GITHUB_WORKSPACE"
        )
        inputs = resolve_github_pull_request_inputs(
            root,
            github_event,
            event_name=event_name,
            github_sha=os.environ.get(  # ruff: ignore[banned-api] - GitHub supplies the tested merge identity
                "GITHUB_SHA", ""
            ),
            github_workspace=Path(github_workspace) if github_workspace else None,
        )
        if isinstance(inputs, NotApplicable):
            return inputs
        return _analyze_resolved_pull_request_inputs(root, inputs)
    if base:
        return analyze_pull_request_commits(
            root,
            base=base,
            head=head,
            maximum_commits=maximum_commits,
            repository_id=repository_id,
            base_ref=base_ref,
            head_ref=head_ref,
            transition_exemptions=exemptions,
        )
    if not advisory:
        ConfigurationError.fail(
            "--base is required unless --github-event or --advisory local discovery is used"
        )
    manifest = load_manifest(root / ".repo-standards" / "repository.toml")
    policy = manifest.pull_request
    if policy is None:
        ConfigurationError.fail(
            "local discovery requires pull_request.commit_history configuration"
        )
    history = policy.commit_history
    inputs = resolve_local_pull_request_inputs(
        root,
        default_base_ref=history.advisory_base_ref,
        transition_bases=tuple(
            (
                transition.head_prefix,
                transition.base_ref,
                transition.sha_prefix_length,
            )
            for transition in history.transitions
        ),
    )
    for transition in history.transitions:
        expected_head_ref = (
            f"{transition.head_prefix}{inputs.context.head_sha[: transition.sha_prefix_length]}"
        )
        if (
            inputs.context.base_ref == transition.base_ref
            and inputs.context.head_ref == expected_head_ref
        ):
            return NotApplicable(
                event_name="local",
                reason=(
                    f"candidate transition {transition.transition_id}; "
                    "authoritative CI will verify repository identity and source ancestry"
                ),
            )
    return analyze_pull_request_commits(
        root,
        base=inputs.context.base_sha,
        head=inputs.context.head_sha,
        maximum_commits=history.maximum_commits,
        commit_message_enforcement=(manifest.commit_message.enforcement),
    )


def _analyze_resolved_pull_request_inputs(
    root: Path,
    inputs: ResolvedPullRequestInputs,
) -> PullRequestCommits:
    context = inputs.context
    configured = inputs.manifest.pull_request if inputs.manifest is not None else None
    history = configured.commit_history if configured is not None else None
    maximum_commits = history.maximum_commits if history is not None else DEFAULT_MAXIMUM_COMMITS
    repository_id = (
        RepositoryId(str(context.head_repository_id))
        if context.head_repository_id is not None
        else None
    )
    transition_exemptions = ()
    if history is not None and context.base_repository_id is not None:
        transition_exemptions = tuple(
            TransitionExemption(
                exemption_id=TransitionExemptionId(transition.transition_id),
                repository_id=RepositoryId(str(context.base_repository_id)),
                source_ref=f"origin/{transition.source_ref}",
                base_ref=transition.base_ref,
                head_prefix=transition.head_prefix,
                sha_prefix_length=transition.sha_prefix_length,
            )
            for transition in history.transitions
        )
    return analyze_pull_request_commits(
        root,
        base=context.base_sha,
        head=context.head_sha,
        maximum_commits=maximum_commits,
        repository_id=repository_id,
        base_ref=context.base_ref,
        head_ref=context.head_ref,
        transition_exemptions=transition_exemptions,
        commit_message_enforcement=(
            inputs.manifest.commit_message.enforcement if inputs.manifest is not None else None
        ),
    )


def _emit_pull_request_commits_not_applicable(
    result: NotApplicable,
    *,
    output_format: OutputFormat,
) -> None:
    is_local_advisory = result.event_name == "local"
    payload = {
        **_envelope(
            "pull-request commits",
            provenance={"kind": "local-advisory"}
            if is_local_advisory
            else {"kind": "github-event", "event_name": result.event_name},
            outcome=CompletedOutcome.ADVISORY if is_local_advisory else CompletedOutcome.PASSED,
        ),
        "summary": {"disposition": "not-applicable", "reason": result.reason},
    }
    if output_format is OutputFormat.TEXT:
        typer.echo(f"PR commits: not applicable — {result.reason}.\n", nl=False)
    elif output_format is OutputFormat.PRETTY_JSON:
        typer.echo(json.dumps(payload, indent=2, sort_keys=True) + "\n", nl=False)
    else:
        typer.echo(canonical_json(payload) + "\n", nl=False)


def _parse_transition_exemption(value: str) -> TransitionExemption:
    try:
        document = _TransitionExemptionInput.model_validate_json(value)
    except ValidationError as error:
        message = "transition exemption does not match the required JSON schema"
        raise RequestError(message) from error
    return TransitionExemption(
        exemption_id=document.id,
        repository_id=document.repository_id,
        source_ref=document.source_ref,
        base_ref=document.base_ref,
        head_prefix=document.head_prefix,
        sha_prefix_length=document.sha_prefix_length,
    )


def _emit_pull_request_commits_advisory_incomplete(
    error: Exception,
    *,
    output_format: OutputFormat,
) -> None:
    payload = _envelope(
        "pull-request commits",
        outcome=IncompleteCommand(
            (
                _execution_issue(
                    "analysis.incomplete",
                    "analysis",
                    str(error),
                    ("Authoritative pull-request CI will retry with complete exact revisions."),
                ),
            )
        ),
    )
    if output_format is OutputFormat.TEXT:
        typer.echo(
            "PR commit policy: advisory analysis incomplete; continuing.\n"
            f"Reason: {error}\n"
            "Authoritative pull-request CI will evaluate exact revisions."
        )
        return
    rendered = (
        json.dumps(payload, indent=2, sort_keys=True)
        if output_format is OutputFormat.PRETTY_JSON
        else canonical_json(payload)
    )
    typer.echo(rendered)


def _pull_request_commits_payload(
    result: PullRequestCommits,
    *,
    advisory: bool,
) -> _CommitsPayload:
    summary: dict[str, JSONValue] = {
        "commit_count": result.commit_count,
        "satisfied": result.satisfied,
        "disposition": result.disposition,
        "numbering_issue": result.numbering_issue,
        "exemption_id": result.exemption_id,
    }
    payload: _CommitsPayload = {
        **_envelope(
            "pull-request commits",
            provenance={
                "kind": "git-revisions",
                "base": result.base_object_id,
                "head": result.head_object_id,
            },
            outcome=CompletedOutcome.FINDINGS if result.has_findings else CompletedOutcome.PASSED,
        ),
        "policy": {
            "enabled": True,
            "maximum_commits": result.maximum_commits,
            "counting": "base-exclusive-non-merge-commits",
            "numbered_series": "complete-(i/n)-subject-prefixes",
            "enforcement": "advisory" if advisory else "strict",
        },
        "summary": summary,
    }
    if result.commit_message_enforcement is not None:
        summary.update(
            {
                "commit_message_enforcement": result.commit_message_enforcement,
                "commit_message_findings": len(result.commit_message_findings),
            }
        )
        payload["summary"] = summary
        payload["commit_message_findings"] = [
            {
                "object_id": finding.object_id,
                "subject": finding.subject,
                "code": finding.finding.code,
                "message": finding.finding.message,
                "remediation": finding.finding.remediation,
            }
            for finding in result.commit_message_findings
        ]
    return payload


def _render_pull_request_commits(result: PullRequestCommits, *, advisory: bool) -> str:
    lines = [
        f"PR commits: {result.commit_count} non-merge commit(s); limit {result.maximum_commits}",
        f"Disposition: {result.disposition}",
        f"Base: {result.base_object_id}",
        f"Head: {result.head_object_id}",
    ]
    if result.numbering_issue is not None:
        lines.append(f"Numbered series: {result.numbering_issue}")
    if result.exemption_id is not None:
        label = "Local transition candidate" if advisory else "Verified transition"
        lines.append(f"{label}: {result.exemption_id}")
    if result.commit_message_findings:
        mode = result.commit_message_enforcement or "disabled"
        lines.append(f"Commit messages: {len(result.commit_message_findings)} finding(s) ({mode})")
        lines.extend(
            f"  {finding.object_id}: {finding.finding.code}"
            for finding in result.commit_message_findings[:_MAX_RENDERED_COMMIT_FINDINGS]
        )
        if len(result.commit_message_findings) > _MAX_RENDERED_COMMIT_FINDINGS:
            remaining = len(result.commit_message_findings) - _MAX_RENDERED_COMMIT_FINDINGS
            lines.append(f"  ... and {remaining} more")
        lines.append(
            "Commit-message fix: rewrite each header as "
            "`[(i/n) ][TICKET] type(scope)!: description` and retry."
        )
    if not result.satisfied:
        lines.append(
            "Remediation: reduce the PR to at most "
            f"{result.maximum_commits} commits (prefer one), or prefix every subject with the "
            "complete canonical `(i/n) ` series."
        )
        if advisory:
            lines.append(
                "Advisory only: authoritative PR CI will evaluate the exact base and head."
            )
    return "\n".join(lines) + "\n"


@app.command("inspect")
def inspect_command(
    root: Annotated[Path, typer.Argument()] = Path(),
    kind: Annotated[
        str,
        typer.Option(
            help="Filter: all, project, workflow, cloudbuild, dockerfile, terraform, openapi."
        ),
    ] = "all",
    path_prefix: Annotated[
        str | None, typer.Option(help="Filter by repository path prefix.")
    ] = None,
    limit: Annotated[str, typer.Option(help="Page size from 1 through 500.")] = "100",
    cursor: Annotated[
        str | None, typer.Option(help="Opaque cursor returned by the prior page.")
    ] = None,
) -> None:
    """Inventory tracked inert repository metadata without requiring a manifest."""
    identity = None
    try:
        resolved = root.resolve(strict=True)
        identity = git_identity(resolved)
        inspection = inspect_repository(resolved, identity=identity)
    except (ConfigurationError, OSError) as error:
        payload = _envelope(
            "inspect",
            provenance=_git_provenance(identity),
            outcome=IncompleteCommand(
                (
                    _execution_issue(
                        "inspection.incomplete",
                        "inspection",
                        str(error),
                        ("Inspect the reported Git object and correct or classify it explicitly."),
                    ),
                )
            ),
        )
        typer.echo(canonical_json(payload))
        raise typer.Exit(2) from None
    try:
        page_limit, page_offset = _page_options(limit, cursor)
        payload = _inspection_payload(
            inspection,
            kind=kind,
            path_prefix=path_prefix,
            limit=page_limit,
            offset=page_offset,
        )
    except RequestError as error:
        _emit_command_error("inspect", "request.invalid", str(error), phase="request")
    rendered = canonical_json(payload) + "\n"
    typer.echo(rendered, nl=False)
    if inspection.completion != "complete":
        raise typer.Exit(2)


def _inspection_payload(
    inspection: RepositoryInspection,
    *,
    kind: str,
    path_prefix: str | None,
    limit: int,
    offset: int,
) -> _InspectionPayload:
    if kind not in _INSPECTION_KINDS:
        message = f"--kind must be one of: {', '.join(sorted(_INSPECTION_KINDS))}"
        raise RequestError(message)
    items = _inspection_items(inspection)
    selected = [
        item
        for item in items
        if (kind == "all" or item["kind"] == kind)
        and (path_prefix is None or str(item["path"]).startswith(path_prefix))
    ]
    page = selected[offset : offset + limit]
    next_cursor = str(offset + limit) if offset + limit < len(selected) else None
    return {
        **_envelope(
            "inspect",
            provenance={
                "kind": "git-tree",
                "source_revision": inspection.source_revision,
                "tree_digest": inspection.tree_digest,
            },
            outcome=CompletedOutcome.PASSED
            if inspection.completion == "complete"
            else IncompleteCommand(
                tuple(
                    [
                        _execution_issue(
                            "metadata.invalid",
                            "inspection",
                            message,
                            "Correct or explicitly exclude the malformed inert metadata file.",
                        )
                        for message in inspection.issues
                    ]
                )
            ),
        ),
        "summary": {
            "tracked_files": inspection.tracked_file_count,
            "packages": len(inspection.packages),
            "workflows": len(inspection.workflow_paths),
            "cloudbuild_files": len(inspection.cloudbuild_paths),
            "dockerfiles": len(inspection.dockerfile_paths),
            "terraform_modules": len(inspection.terraform_modules),
            "openapi_candidates": len(_openapi_candidates(inspection)),
        },
        "filters": {"kind": kind, "path_prefix": path_prefix},
        "page": {
            "limit": limit,
            "returned": len(page),
            "total": len(selected),
            "next_cursor": next_cursor,
        },
        "items": page,
    }


def _inspection_items(inspection: RepositoryInspection) -> list[Mapping[str, JSONValue]]:
    items: list[Mapping[str, JSONValue]] = [
        {
            "kind": "project",
            "ecosystem": item.ecosystem,
            "path": item.path,
            "name": item.name,
            "private": item.private,
            "workspace_root": item.workspace_root,
        }
        for item in inspection.packages
    ]
    for kind, paths in (
        ("workflow", inspection.workflow_paths),
        ("cloudbuild", inspection.cloudbuild_paths),
        ("dockerfile", inspection.dockerfile_paths),
        ("terraform", inspection.terraform_modules),
        ("openapi", _openapi_candidates(inspection)),
    ):
        items.extend({"kind": kind, "path": path} for path in paths)
    return sorted(items, key=lambda item: (str(item["path"]), str(item["kind"])))


def _openapi_candidates(inspection: RepositoryInspection) -> tuple[str, ...]:
    return tuple(
        item.path
        for item in inspection.tracked_files
        if Path(item.path).name.casefold() in _OPENAPI_BASENAMES
    )


def _detect_rest_snapshot(
    root: Path,
    identity: GitIdentity,
    inspection: RepositoryInspection,
) -> InstrumentationDetectionReport:
    paths = tuple(
        item.path for item in inspection.tracked_files if _is_rest_detection_path(item.path)
    )
    selected = read_tracked_blob_contents(root, paths, identity=identity)
    return detect_instrumentation(
        tuple(RestTrackedFile(item.path, item.content) for item in selected)
    )


def _is_rest_detection_path(path: str) -> bool:
    basename = Path(path).name.casefold()
    return (
        basename
        in {
            "api-operation-map.json",
            "cargo.toml",
            "go.mod",
            "package.json",
            "pom.xml",
            "pyproject.toml",
        }
        or basename.startswith(("requirements", "build.gradle"))
        or basename in _OPENAPI_BASENAMES
        or basename in {"swagger.json", "swagger.yaml", "swagger.yml"}
    )


def _git_provenance(identity: GitIdentity | None) -> Mapping[str, JSONValue]:
    return {
        "kind": "git-tree",
        "source_revision": identity.source_revision if identity is not None else None,
        "tree_digest": identity.tree_digest if identity is not None else None,
    }


@rest_app.command("discover")
def rest_discover_command(
    root: Annotated[Path, typer.Argument()] = Path(),
) -> None:
    """Discover committed OpenAPI entry candidates without importing application code."""
    identity = None
    try:
        resolved = root.resolve(strict=True)
        identity = git_identity(resolved)
        inspection = inspect_repository(resolved, identity=identity)
        detection = _detect_rest_snapshot(resolved, identity, inspection)
    except (ConfigurationError, OSError) as error:
        _emit_rest_error("rest.discover", "rest.discovery-incomplete", str(error), identity)
    candidates = _openapi_candidates(inspection)
    completion = (
        "incomplete"
        if inspection.completion != "complete" or detection.completion != "complete"
        else "complete"
    )
    payload = {
        **_envelope(
            "rest.discover",
            provenance=_git_provenance(identity),
            outcome=CompletedOutcome.PASSED
            if completion == "complete"
            else IncompleteCommand(
                tuple(
                    [
                        _execution_issue(
                            "metadata.invalid",
                            "inspection",
                            issue,
                            "Correct or explicitly exclude the malformed tracked metadata.",
                        )
                        for issue in inspection.issues
                    ]
                    + [
                        _execution_issue(
                            issue.code,
                            "rest-detection",
                            issue.message,
                            "Correct or explicitly classify the tracked framework metadata.",
                        )
                        for issue in detection.issues
                    ]
                )
            ),
        ),
        "application_code_executed": False,
        "coverage": {
            "status": "partial",
            "reason_codes": ["committed-conventional-specs-only"],
        },
        "candidates": [
            {
                "id": path,
                "kind": "openapi-entry-candidate",
                "path": path,
                "analysis_support": "supported" if path.endswith(".json") else "discovery-only",
            }
            for path in candidates
        ],
        "instrumentation_candidates": [
            _instrumentation_payload(item) for item in detection.candidates
        ],
        "summary": {
            "contract_candidates": len(candidates),
            "instrumentation_candidates": len(detection.candidates),
            "files_scanned": detection.files_scanned,
            "bytes_scanned": detection.bytes_scanned,
        },
        "next_actions": (
            []
            if len(candidates) == 1
            else ["Select one exact tracked contract for an OpenAPI linter."]
        ),
    }
    typer.echo(canonical_json(payload))
    if completion != "complete":
        raise typer.Exit(2)


def _capability_payload(item: InstrumentationCapability) -> dict[str, JSONValue]:
    return {
        "capability_id": item.capability_id,
        "language": item.language,
        "framework": item.framework,
        "support": item.support,
        "runtime_integration": item.runtime_integration,
        "static_coverage": item.static_coverage,
        "trust": item.trust,
        "setup_guidance": list(item.setup_guidance),
        "limitations": list(item.limitations),
    }


def _instrumentation_payload(item: DetectedInstrumentation) -> dict[str, JSONValue]:
    return {
        "capability": _capability_payload(item.capability),
        "evidence": [
            {"path": evidence.path, "kind": evidence.kind, "value": evidence.value}
            for evidence in item.evidence
        ],
    }


@rest_app.command("doctor")
def rest_doctor_command(root: Annotated[Path, typer.Argument()] = Path()) -> None:
    """Return the installed capability handshake and inert repository detection."""
    identity = None
    try:
        resolved = root.resolve(strict=True)
        identity = git_identity(resolved)
        inspection = inspect_repository(resolved, identity=identity)
        detection = _detect_rest_snapshot(resolved, identity, inspection)
    except (ConfigurationError, OSError) as error:
        _emit_rest_error("rest.doctor", "rest.discovery-incomplete", str(error), identity)
    completion = (
        "complete"
        if inspection.completion == "complete" and detection.completion == "complete"
        else "incomplete"
    )
    payload = {
        **_envelope(
            "rest.doctor",
            provenance=_git_provenance(identity),
            outcome=CompletedOutcome.PASSED
            if completion == "complete"
            else IncompleteCommand(
                tuple(
                    [
                        _execution_issue(
                            "metadata.invalid",
                            "inspection",
                            issue,
                            "Correct or explicitly exclude the malformed tracked metadata.",
                        )
                        for issue in inspection.issues
                    ]
                    + [
                        _execution_issue(
                            issue.code,
                            "rest-detection",
                            issue.message,
                            "Correct or explicitly classify the tracked framework metadata.",
                        )
                        for issue in detection.issues
                    ]
                )
            ),
        ),
        "application_code_executed": False,
        "capabilities": [_capability_payload(item) for item in instrumentation_capabilities()],
        "detected": [_instrumentation_payload(item) for item in detection.candidates],
        "coverage": {
            "status": "partial",
            "reason_codes": ["manifest-and-committed-artifact-evidence-only"],
        },
    }
    typer.echo(canonical_json(payload))
    if completion != "complete":
        raise typer.Exit(2)


def _emit_rest_error(
    command: str,
    code: str,
    message: str,
    identity: GitIdentity | None,
) -> NoReturn:
    payload = _envelope(
        command,
        provenance=_git_provenance(identity),
        outcome=IncompleteCommand(
            (
                _execution_issue(
                    code,
                    "rest",
                    message,
                    (
                        "Review the tracked contract selection and rerun without executing"
                        " application code."
                    ),
                ),
            )
        ),
    )
    payload["schema_version"] = 3
    typer.echo(canonical_json(payload))
    raise typer.Exit(2)


def _execution_issue(
    code: str,
    phase: str,
    message: str,
    remediation: str,
) -> ExecutionIssue:
    return ExecutionIssue(
        code=code,
        phase=phase,
        message=message,
        retryable=False,
        remediation=(remediation,),
    )


@app.command()
def check(  # ruff: ignore[too-many-parameters,too-many-positional-parameters] - Typer CLI boundary
    root: Annotated[Path, typer.Argument()] = Path(),
    manifest: Annotated[str, typer.Option()] = ".repo-standards/repository.toml",
    baseline: Annotated[str, typer.Option()] = ".repo-standards/baseline.json",
    mode: Annotated[Mode, typer.Option()] = Mode.STRICT,
    output_format: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.TEXT,
    as_of: Annotated[str | None, typer.Option(help="Deterministic YYYY-MM-DD")] = None,
    base: Annotated[
        str | None,
        typer.Option("--base", help="Base for Makefiles and new SQL migrations; staged uses HEAD."),
    ] = None,
    staged: Annotated[  # ruff: ignore[boolean-positional-parameter-default] - Typer option
        bool,
        typer.Option(
            help="Analyze the exact staged Git index; ignore unstaged and untracked bytes."
        ),
    ] = False,
    enable_rule: Annotated[
        list[str] | None,
        typer.Option(
            "--enable-rule",
            help="Activate a current rule ID for this run.",
        ),
    ] = None,
    ratchet_warnings: Annotated[  # ruff: ignore[boolean-positional-parameter-default] - explicit CLI opt-in, separate from severity.
        bool,
        typer.Option(
            "--ratchet-warnings", help="Include active warnings in --mode ratchet comparisons."
        ),
    ] = False,
) -> None:
    r"""Analyze one repository manifest.

    Without a nonempty rule selection, reject undeclared JavaScript and bespoke
    verifier scripts. Use .mts for ESM tooling and .cts for CommonJS. The
    untyped-javascript rule reviews .js, .jsx, .mjs and .cjs case-insensitively;
    typed variants and source maps remain outside this rule. A nonempty
    enabled_rules list or --enable-rule selects the requested rules instead.
    Migrations must update loaders, callers, type checks and runtime tests.
    Typed tool presets such as eslint.strict.ts need no JavaScript artifact
    declaration. Prefer a tool's supported TypeScript preset over declaring
    its generated JavaScript output solely to satisfy this policy.

    Required JavaScript uses exact \[\[javascript.artifacts]] records in the
    manifest: path, kind and a nonblank reason. Allowed kinds are tool-config,
    generated, vendor, fixture and runtime. Only generated requires and accepts
    source: a distinct tracked non-JavaScript file, including Python or schemas.
    Paths are literal Git paths; wildcard characters never expand patterns.
    Paths must be canonical repository-relative regular files in the selected
    Git tree or index. Globs, duplicates, stale paths and over 1,000 records fail.
    Names and folders grant no exemptions. Declarations record intent; they
    prove neither generation nor runtime necessity. No application code runs.
    Independent verifier and operational-test rules still apply.

    Warnings remain advisory in strict/report mode. To block new warnings,
    first resolve violations and review required artifact declarations. Print
    native JSON with `repo-standards baseline . --ratchet-warnings`, review it,
    then commit it at .repo-standards/baseline.json. Run this command with
    --mode ratchet --ratchet-warnings; use --staged on both for exact index input.
    Baseline creation explicitly accepts eligible current findings. Its optional
    include_warnings setting defaults to false for existing schema-2 baselines.
    Comparison settings must match; stale scope, policy and entries fail closed.
    Warning opt-in covers all enabled rules without changing their severity.
    Uncappable rules remain uncappable. Use `repo-standards schema baseline`
    for the wire format. Python callers create baselines with
    baseline_from_report(report, include_warnings=True), serialize with
    baseline_dict, and analyze with RepositoryAnalysisRequest using both
    selection=RatchetAnalysis(baseline_path, include_warnings=True).
    """
    raise typer.Exit(
        _run_check(
            root=root,
            manifest_path=manifest,
            baseline_path=baseline,
            mode=mode,
            output_format=output_format,
            as_of=as_of,
            staged=staged,
            enabled_rule_ids=tuple(enable_rule or ()),
            base_revision=base,
            include_warnings=ratchet_warnings,
        )
    )


@app.command("baseline")
def create_baseline(  # ruff: ignore[too-many-parameters,too-many-positional-parameters] - explicit inert CLI boundary
    root: Annotated[Path, typer.Argument()] = Path(),
    manifest: Annotated[str, typer.Option()] = ".repo-standards/repository.toml",
    as_of: Annotated[str | None, typer.Option(help="Deterministic YYYY-MM-DD")] = None,
    staged: Annotated[  # ruff: ignore[boolean-positional-parameter-default] - select exact index bytes.
        bool,
        typer.Option(help="Read the staged Git index instead of the committed HEAD tree."),
    ] = False,
    enable_rule: Annotated[list[str] | None, typer.Option("--enable-rule")] = None,
    ratchet_warnings: Annotated[  # ruff: ignore[boolean-positional-parameter-default] - explicit comparison contract.
        bool,
        typer.Option(
            "--ratchet-warnings", help="Include active warnings in the reviewed baseline."
        ),
    ] = False,
) -> None:
    """Print baseline JSON from exact Git evidence without writing files."""
    try:
        completed = _complete_analysis(
            root=root,
            manifest_path=manifest,
            baseline_path=".repo-standards/baseline.json",
            policy=_policy(),
            mode=Mode.REPORT,
            as_of=as_of,
            staged=staged,
            enabled_rule_ids=tuple(enable_rule or ()),
            base_revision=None,
        )
        baseline = baseline_from_report(completed.report, include_warnings=ratchet_warnings)
    except ConfigurationError as error:
        _emit_command_error(
            "baseline",
            "baseline.incomplete",
            str(error),
            phase="analysis",
            remediation="Complete repository analysis before creating a reviewed baseline.",
        )
    typer.echo(canonical_json(baseline_dict(baseline)))


@app.command("report")
def report_command(  # ruff: ignore[too-many-parameters,too-many-positional-parameters] - Typer CLI boundary
    root: Annotated[Path, typer.Argument()] = Path(),
    manifest: Annotated[str, typer.Option()] = ".repo-standards/repository.toml",
    output_format: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.TEXT,
    as_of: Annotated[str | None, typer.Option(help="Deterministic YYYY-MM-DD")] = None,
    base: Annotated[
        str | None,
        typer.Option("--base", help="Compare Makefiles and new SQL migrations to this commit."),
    ] = None,
    enable_rule: Annotated[
        list[str] | None,
        typer.Option(
            "--enable-rule",
            help="Activate a current rule ID for this run.",
        ),
    ] = None,
) -> None:
    """Analyze one manifest without blocking on completed policy findings."""
    raise typer.Exit(
        _run_check(
            root=root,
            manifest_path=manifest,
            baseline_path=".repo-standards/baseline.json",
            mode=Mode.REPORT,
            output_format=output_format,
            as_of=as_of,
            staged=False,
            enabled_rule_ids=tuple(enable_rule or ()),
            base_revision=base,
        )
    )


def _run_check(  # ruff: ignore[too-many-parameters] - normalized CLI options
    *,
    root: Path,
    manifest_path: str,
    baseline_path: str,
    mode: Mode,
    output_format: OutputFormat,
    as_of: str | None,
    staged: bool,
    enabled_rule_ids: tuple[str, ...],
    base_revision: str | None,
    include_warnings: bool = False,
) -> int:
    command = "report" if mode is Mode.REPORT else "check"
    try:
        if include_warnings and mode is not Mode.RATCHET:
            ConfigurationError.fail("--ratchet-warnings requires --mode ratchet")
        policy = _policy()
        completed = _complete_analysis(
            root=root,
            manifest_path=manifest_path,
            baseline_path=baseline_path,
            policy=policy,
            mode=mode,
            as_of=as_of,
            staged=staged,
            enabled_rule_ids=enabled_rule_ids,
            base_revision=base_revision,
            include_warnings=include_warnings,
        )
    except ConfigurationError as error:
        report = _incomplete(SarjPolicy.policy_id, mode, str(error))
        receipt: _BaselineReceipt = (
            _UnavailableBaseline(
                baseline_path,
                "rejected" if isinstance(error, BaselineError) else "not-evaluated",
            )
            if mode is Mode.RATCHET
            else _UnrequestedBaseline()
        )
        presentation = _baseline_presentation(receipt)
        typer.echo(
            _render(
                report,
                output_format,
                command=command,
                manifest_path=manifest_path,
                baseline=presentation.baseline,
                ratchet=presentation.ratchet,
            ),
            nl=False,
        )
        return 2
    report = completed.report
    presentation = _baseline_presentation(completed.receipt)
    typer.echo(
        _render(
            report,
            output_format,
            command=command,
            manifest_path=manifest_path,
            baseline=presentation.baseline,
            ratchet=presentation.ratchet,
        ),
        nl=False,
    )
    if report.completion != "complete":
        return 2
    if mode is Mode.REPORT:
        return 0
    if mode is Mode.STRICT:
        return int(
            any(
                item.severity == "error" and item.disposition == "active"
                for item in report.diagnostics
            )
        )
    return int(bool(completed.regressions))


def _complete_analysis(  # ruff: ignore[too-many-parameters] - explicit analysis inputs
    *,
    root: Path,
    manifest_path: str,
    baseline_path: str,
    policy: SarjPolicy,
    mode: Mode,
    as_of: str | None,
    staged: bool,
    enabled_rule_ids: tuple[str, ...],
    base_revision: str | None,
    include_warnings: bool = False,
) -> _CompletedAnalysis:
    completed = complete_repository_analysis(
        RepositoryAnalysisRequest(
            root=root,
            manifest_path=manifest_path,
            selection=select_analysis(mode, baseline_path, include_warnings=include_warnings),
            as_of=_parse_date(as_of),
            staged=staged,
            enabled_rule_ids=enabled_rule_ids,
            base_revision=base_revision,
        ),
        policy=policy,
    )
    report = completed.report
    if mode is not Mode.RATCHET:
        return _CompletedAnalysis(report, _UnrequestedBaseline())
    if completed.baseline is None:
        message = "baseline is absent from the selected Git tree"
        raise BaselineError(message)
    return _complete_ratchet_analysis(
        report,
        completed.baseline,
        baseline_path,
        regressions=completed.regressions,
    )


def _complete_ratchet_analysis(
    report: AnalysisReport,
    baseline: Baseline,
    baseline_path: str,
    *,
    regressions: tuple[Diagnostic, ...],
) -> _CompletedAnalysis:
    comparison = report.ratchet
    if comparison is None:
        BaselineError.fail("selected ratchet comparison was not completed")
    new_count = len(regressions)
    active_count = len(comparison.entries)
    ratchet_summary = {
        **report.summary,
        "ratchet_regressions": len(regressions),
        "ratchet_new": new_count,
        "ratchet_stale": 0,
        "ratchet_known": max(active_count - new_count, 0),
    }
    report = replace(report, summary=ratchet_summary, ratchet=None)
    return _CompletedAnalysis(
        report, _VerifiedBaseline(baseline_path, baseline, comparison, regressions)
    )


def _baseline_presentation(receipt: _BaselineReceipt) -> _BaselinePresentation:
    match receipt:
        case _UnrequestedBaseline():
            return _BaselinePresentation(
                {"status": "not-requested", "path": None}, {"status": "not-requested"}
            )
        case _UnavailableBaseline():
            return _BaselinePresentation(
                {"status": receipt.reason, "path": receipt.path},
                {"status": "not-evaluated", "reason": "analysis-incomplete"},
            )
        case _VerifiedBaseline():
            new_count = len(receipt.regressions)
            known_count = max(len(receipt.comparison.entries) - new_count, 0)
            return _BaselinePresentation(
                {
                    "status": "verified",
                    "path": receipt.path,
                    "fingerprints": len(receipt.baseline.fingerprints),
                    "scope_digest": receipt.baseline.scope_digest,
                    "include_warnings": receipt.baseline.include_warnings,
                },
                {
                    "status": "regressions" if receipt.regressions else "clean",
                    "known": known_count,
                    "new": new_count,
                    "stale": 0,
                    "regressions": new_count,
                    "include_warnings": receipt.comparison.include_warnings,
                },
            )
        case _:
            assert_never(receipt)


def _parse_date(value: str | None) -> date | None:
    if value is None:
        return None
    try:
        parsed = date.fromisoformat(value)
    except ValueError:
        ConfigurationError.fail("--as-of must use YYYY-MM-DD")
    if parsed.isoformat() != value:
        ConfigurationError.fail("--as-of must use YYYY-MM-DD")
    return parsed


def _policy() -> SarjPolicy:
    return SarjPolicy()


def _incomplete(policy_id: PolicyId, mode: Mode, issue: str) -> AnalysisReport:
    return IncompleteReport(
        mode=mode,
        repository_id=RepositoryId("unknown"),
        policy_id=policy_id,
        policy_version=0,
        scope_digest="0" * 64,
        execution_issues=(
            ExecutionIssue(
                code="analysis.configuration",
                phase="configuration",
                message=issue,
                retryable=False,
                remediation=(
                    "Correct the declared input or select an installed compatible policy.",
                    "Run the same command again and require completion=complete.",
                ),
            ),
        ),
        summary={"diagnostics": 0, "errors": 0, "warnings": 0},
    )


def _render(  # ruff: ignore[too-many-parameters] - stable report envelope inputs
    report: AnalysisReport,
    output_format: OutputFormat,
    *,
    command: str,
    manifest_path: str,
    baseline: Mapping[str, JSONValue],
    ratchet: Mapping[str, JSONValue],
) -> str:
    if output_format is OutputFormat.TEXT:
        return render_text(report, max_diagnostics=_TEXT_DIAGNOSTIC_LIMIT)
    payload = _report_payload(
        report,
        command=command,
        manifest_path=manifest_path,
        baseline=baseline,
        ratchet=ratchet,
    )
    if output_format is OutputFormat.PRETTY_JSON:
        return json.dumps(payload, ensure_ascii=True, indent=2, sort_keys=True) + "\n"
    return canonical_json(payload) + "\n"


def _report_payload(
    report: AnalysisReport,
    *,
    command: str,
    manifest_path: str,
    baseline: Mapping[str, JSONValue],
    ratchet: Mapping[str, JSONValue],
) -> Mapping[str, JSONValue]:
    payload = dict(report_dict(report))
    payload.pop("execution_issues")
    provenance: dict[str, JSONValue] = {
        "kind": "repository-manifest",
        "manifest_path": manifest_path,
        "source_revision": None,
        "tree_digest": None,
    }
    if report.input_provenance is not None:
        provenance["kind"] = report.input_provenance.mode
        provenance["source_revision"] = report.input_provenance.source_revision
        provenance["tree_digest"] = report.input_provenance.tree_digest
    return (
        RootModel[dict[str, JSONValue]]
        .model_validate(
            {
                **_envelope(command, provenance=provenance, outcome=report_outcome(report)),
                **payload,
                "baseline": dict(baseline),
                "ratchet": dict(ratchet),
            }
        )
        .root
    )


@app.command("explain")
def explain_rule(
    rule_id: Annotated[RuleId, typer.Argument(parser=RuleId)],
) -> None:
    """Explain one immutable rule."""
    try:
        selected_policy = _policy()
        rules = {str(item.rule_id): item for item in _all_rules(selected_policy)}
    except ConfigurationError as error:
        _emit_command_error("explain", "policy.unavailable", str(error))
    rule = rules.get(rule_id)
    if rule is None:
        _emit_command_error(
            "explain",
            "rule.unknown",
            f"rule is not installed: {rule_id}",
            remediation="Use `repo-standards rules` to discover installed rule IDs.",
        )
    payload = {
        **_envelope(
            "explain",
            provenance={
                "kind": "installed-policy",
                "policy": {
                    "id": str(selected_policy.policy_id),
                    "version": selected_policy.policy_version,
                },
            },
        ),
        "rule": _rule_payload(rule),
    }
    typer.echo(json.dumps(payload, ensure_ascii=True, indent=2, sort_keys=True))


def _rule_payload(rule: Rule) -> dict[str, JSONValue]:
    return {
        "rule_id": rule.rule_id,
        "version": rule.version,
        "default_severity": rule.default_severity,
        "title": rule.title,
        "description": rule.description,
        "why": rule.why,
        "fix": rule.fix,
        "taxonomy": {"category_id": rule.taxonomy.category_id, "topic": rule.taxonomy.topic},
        "examples": [
            {
                "example_id": example.example_id,
                "title": example.title,
                "language": example.language,
                "before": example.before,
                "after": example.after,
                "expected_severity": example.expected_severity,
            }
            for example in rule.examples
        ],
        "references": list(rule.references),
    }


@app.command("rules")
def list_rules(
    rule_prefix: Annotated[str | None, typer.Option(help="Filter rule IDs by prefix.")] = None,
    severity: Annotated[str | None, typer.Option(help="Filter by warning or error.")] = None,
    limit: Annotated[str, typer.Option(help="Page size from 1 through 500.")] = "100",
    cursor: Annotated[
        str | None, typer.Option(help="Opaque cursor returned by the prior page.")
    ] = None,
) -> None:
    """List installed policy rules as bounded deterministic JSON."""
    try:
        page_limit, offset = _page_options(limit, cursor)
        _validate_severity(severity)
        selected_policy = _policy()
        rules = [
            item
            for item in sorted(_all_rules(selected_policy), key=lambda item: item.rule_id)
            if (rule_prefix is None or str(item.rule_id).startswith(rule_prefix))
            and (severity is None or item.severity == severity)
        ]
    except ConfigurationError as error:
        _emit_command_error("rules", "policy.unavailable", str(error))
    except RequestError as error:
        _emit_command_error("rules", "request.invalid", str(error), phase="request")
    page = rules[offset : offset + page_limit]
    next_cursor = str(offset + page_limit) if offset + page_limit < len(rules) else None
    payload = {
        **_envelope(
            "rules",
            provenance={
                "kind": "installed-policy",
                "policy": {
                    "id": str(selected_policy.policy_id),
                    "version": selected_policy.policy_version,
                },
            },
        ),
        "filters": {"rule_prefix": rule_prefix, "severity": severity},
        "page": {
            "limit": page_limit,
            "returned": len(page),
            "total": len(rules),
            "next_cursor": next_cursor,
        },
        "rules": [_rule_payload(item) for item in page],
    }
    typer.echo(canonical_json(payload))


def _emit_command_error(
    command: str,
    code: str,
    message: str,
    *,
    phase: str = "configuration",
    remediation: str = "Select an installed compatible policy and retry the same command.",
) -> NoReturn:
    payload = _envelope(
        command,
        outcome=IncompleteCommand((_execution_issue(code, phase, message, remediation),)),
    )
    typer.echo(canonical_json(payload))
    raise typer.Exit(2)


@app.command("schema")
def print_schema(
    document: Annotated[str, typer.Argument()] = SchemaDocument.REPORT,
) -> None:
    """Print repository report, baseline or catalog JSON Schema."""
    try:
        selected = SchemaDocument(document)
    except ValueError:
        _emit_command_error(
            "schema",
            "schema.unknown",
            f"unknown schema document: {document}",
            phase="request",
            remediation="Request `report`, `baseline` or `catalog`.",
        )
    match selected:
        case SchemaDocument.BASELINE:
            payload = baseline_schema()
        case SchemaDocument.CATALOG:
            from repo_standards.catalog import catalog_schema  # ruff: ignore[import-outside-top-level] -- defer the catalog reference model for other commands.

            payload = catalog_schema()
        case SchemaDocument.REPORT:
            payload = _report_schema()
    typer.echo(json.dumps(payload, indent=2, sort_keys=True))


def _report_schema() -> Mapping[str, JSONValue]:
    from repo_standards.catalog import report_schema  # ruff: ignore[import-outside-top-level] -- schema generation is a dedicated command.

    return report_schema()


def _page_options(limit: str, cursor: str | None) -> _PageOptions:
    try:
        parsed_limit = int(limit)
        offset = 0 if cursor is None else int(cursor)
    except ValueError as error:
        message = "--limit and --cursor must be base-10 integers"
        raise RequestError(message) from error
    if not 1 <= parsed_limit <= _MAX_PAGE_SIZE:
        message = f"--limit must be between 1 and {_MAX_PAGE_SIZE}"
        raise RequestError(message)
    if offset < 0 or (cursor is not None and str(offset) != cursor):
        message = "--cursor must be a canonical non-negative integer"
        raise RequestError(message)
    return _PageOptions(parsed_limit, offset)


def _validate_severity(severity: str | None) -> None:
    if severity not in {None, "warning", "error"}:
        message = "--severity must be warning or error"
        raise RequestError(message)


def _all_rules(policy: Policy) -> tuple[Rule, ...]:
    return policy.rules()
