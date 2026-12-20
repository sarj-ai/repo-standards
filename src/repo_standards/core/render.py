from __future__ import annotations

from heapq import nsmallest
from typing import TYPE_CHECKING, Literal, NotRequired, TypedDict

from pydantic import ConfigDict, TypeAdapter  # ruff: ignore[banned-api] -- validates the generic serialized JSON tree, without a domain envelope.

from .models import PolicyId, RepositoryId
from .outcome import JSONValue, issue_document


_JSON_OBJECT = TypeAdapter(
    dict[str, JSONValue], config=ConfigDict(allow_inf_nan=False, strict=True)
)

if TYPE_CHECKING:
    from .models import (
        AnalysisReport,
        Baseline,
        Diagnostic,
        InputProvenance,
        RatchetComparison,
        RelatedLocation,
        SourceLocation,
    )


class _OutcomeSchema(TypedDict):
    properties: dict[str, dict[str, JSONValue]]
    required: NotRequired[list[str]]


class BaselineDocument(TypedDict):
    schema_version: Literal[2]
    repository_id: RepositoryId
    policy: PolicyId
    policy_version: int
    scope_digest: str
    fingerprints: list[str]
    include_warnings: bool


type JsonSchema = dict[str, JSONValue]


OUTPUT_SCHEMA_VERSION = 3
_OUTCOME_MEMBERS = ("completion", "conclusion", "diagnostics", "execution_issues")


def analysis_outcome_schema(*, repeat_required_members: bool) -> list[_OutcomeSchema]:
    outcomes: list[_OutcomeSchema] = [
        {
            "properties": {
                "completion": {"const": "complete"},
                "conclusion": {"const": "passed"},
                "diagnostics": {"maxItems": 0},
                "execution_issues": {"maxItems": 0},
            }
        },
        {
            "properties": {
                "completion": {"const": "complete"},
                "conclusion": {"const": "findings"},
                "diagnostics": {"minItems": 1},
                "execution_issues": {"maxItems": 0},
            }
        },
        {
            "properties": {
                "completion": {"const": "incomplete"},
                "conclusion": {"const": "inconclusive"},
                "diagnostics": {"maxItems": 0},
                "execution_issues": {"minItems": 1},
            }
        },
    ]
    if repeat_required_members:
        for outcome in outcomes:
            outcome["required"] = list(_OUTCOME_MEMBERS)
    return outcomes


def diagnostic_dict(diagnostic: Diagnostic) -> dict[str, JSONValue]:
    exception = (
        {
            "owner": diagnostic.exception.owner,
            "issue": diagnostic.exception.issue,
            "reason": diagnostic.exception.reason,
            "created_on": diagnostic.exception.created_on,
            "expires_on": diagnostic.exception.expires_on,
        }
        if diagnostic.exception is not None
        else None
    )
    remediation = {
        "summary": diagnostic.remediation.summary,
        "steps": list(diagnostic.remediation.steps),
        "validation": list(diagnostic.remediation.validation),
    }
    location = _source_location_dict(diagnostic.location)
    if location is None:
        location = {
            "path": diagnostic.path,
            "manifest_anchor": diagnostic.manifest_anchor,
        }
    else:
        location["manifest_anchor"] = diagnostic.manifest_anchor
    payload: dict[str, JSONValue] = _JSON_OBJECT.validate_python(
        {
            "rule_id": diagnostic.rule_id,
            "rule_version": diagnostic.rule_version,
            "severity": diagnostic.severity,
            "evidence_level": diagnostic.evidence_level,
            "component_id": diagnostic.component_id,
            "subject_kind": diagnostic.subject_kind,
            "observed": (
                diagnostic.observed
                if diagnostic.observed_value is None
                else diagnostic.observed_value
            ),
            "expected": (
                diagnostic.expected
                if diagnostic.expected_value is None
                else diagnostic.expected_value
            ),
            "message": diagnostic.message,
            "path": diagnostic.path,
            "manifest_anchor": diagnostic.manifest_anchor,
            "location": location,
            "remediation": remediation,
            "prerequisites": list(diagnostic.prerequisites),
            "disposition": diagnostic.disposition,
            "exception": exception,
            "fingerprint": diagnostic.fingerprint,
        }
    )
    if diagnostic.finding_key:
        payload["finding_key"] = diagnostic.finding_key
    if diagnostic.related_locations:
        payload["related_locations"] = [
            _related_location_dict(item) for item in diagnostic.related_locations
        ]
    return payload


def _source_location_dict(location: SourceLocation | None) -> dict[str, JSONValue] | None:
    if location is None:
        return None
    payload: dict[str, JSONValue] = {"path": location.path}
    if location.line is not None:
        payload["line"] = location.line
    if location.column is not None:
        payload["column"] = location.column
    if location.end_line is not None:
        payload["end_line"] = location.end_line
    if location.end_column is not None:
        payload["end_column"] = location.end_column
    if location.pointer is not None:
        payload["pointer"] = location.pointer
    return payload


def _related_location_dict(location: RelatedLocation) -> dict[str, JSONValue]:
    return {
        "location": _source_location_dict(location.location),
        "message": location.message,
        "relationship": location.relationship,
    }


def input_provenance_dict(provenance: InputProvenance) -> dict[str, JSONValue]:
    payload: dict[str, JSONValue] = {
        "mode": provenance.mode,
        "source_revision": provenance.source_revision,
        "tree_digest": provenance.tree_digest,
        "manifest_path": provenance.manifest_path,
        "manifest_object_id": provenance.manifest_object_id,
        "manifest_digest": provenance.manifest_digest,
        "baseline_path": provenance.baseline_path,
        "baseline_object_id": provenance.baseline_object_id,
        "baseline_digest": provenance.baseline_digest,
        "comparison_base_revision": provenance.comparison_base_revision,
        "comparison_base_tree_digest": provenance.comparison_base_tree_digest,
        "comparison_basis": provenance.comparison_basis,
    }
    return {
        key: value
        for key, value in payload.items()
        if not key.startswith("comparison_") or value is not None
    }


def ratchet_dict(comparison: RatchetComparison) -> dict[str, JSONValue]:
    return _JSON_OBJECT.validate_python(
        {
            "include_warnings": comparison.include_warnings,
            "entries": [
                {
                    "fingerprint": item.fingerprint,
                    "classification": item.classification,
                    "diagnostic": (
                        diagnostic_dict(item.diagnostic) if item.diagnostic is not None else None
                    ),
                }
                for item in comparison.entries
            ],
        }
    )


def baseline_dict(baseline: Baseline) -> BaselineDocument:
    return {
        "schema_version": 2,
        "repository_id": baseline.repository_id,
        "policy": baseline.policy_id,
        "policy_version": baseline.policy_version,
        "scope_digest": baseline.scope_digest,
        "fingerprints": list(baseline.fingerprints),
        "include_warnings": baseline.include_warnings,
    }


def baseline_schema() -> JsonSchema:
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "urn:repo-standards:schema:baseline:v2",
        "type": "object",
        "additionalProperties": False,
        "required": [
            "schema_version",
            "repository_id",
            "policy",
            "policy_version",
            "scope_digest",
            "fingerprints",
        ],
        "properties": {
            "schema_version": {"const": 2},
            "repository_id": {"type": "string", "minLength": 1},
            "policy": {"type": "string", "minLength": 1},
            "policy_version": {"type": "integer", "minimum": 1},
            "scope_digest": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
            "fingerprints": {
                "type": "array",
                "uniqueItems": True,
                "items": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
            },
            "include_warnings": {"type": "boolean", "default": False},
        },
    }


def report_dict(report: AnalysisReport) -> dict[str, JSONValue]:
    payload: dict[str, JSONValue] = _JSON_OBJECT.validate_python(
        {
            "schema_version": OUTPUT_SCHEMA_VERSION,
            "completion": report.completion,
            "conclusion": report.conclusion,
            "mode": report.mode,
            "repository_id": report.repository_id,
            "policy": {"id": report.policy_id, "version": report.policy_version},
            "scope_digest": report.scope_digest,
            "summary": dict(sorted(report.summary.items())),
            "execution_issues": [issue_document(item) for item in report.execution_issues],
            "diagnostics": [diagnostic_dict(item) for item in report.diagnostics],
        }
    )
    if report.input_provenance is not None:
        payload["input_provenance"] = input_provenance_dict(report.input_provenance)
    if report.ratchet is not None:
        payload["ratchet_comparison"] = ratchet_dict(report.ratchet)
    return payload


def render_text(report: AnalysisReport, *, max_diagnostics: int | None = None) -> str:
    diagnostics = report.diagnostics
    if max_diagnostics is not None:
        if max_diagnostics < 0:
            msg = "max_diagnostics must be non-negative"
            raise ValueError(msg)
        if len(diagnostics) > max_diagnostics:
            diagnostics = tuple(
                nsmallest(
                    max_diagnostics,
                    diagnostics,
                    key=lambda item: (
                        item.disposition != "active",
                        item.severity != "error",
                        item.path,
                        item.rule_id,
                        item.manifest_anchor,
                    ),
                )
            )
    lines = [
        f"repo-standards: analysis incomplete: {issue.code}: {issue.message}"
        for issue in report.execution_issues
    ]
    lines.extend(
        f"{item.path}: {item.rule_id} {item.message} "
        f"[observed={item.observed!r}; expected={item.expected!r}]"
        f" [anchor={item.manifest_anchor}; disposition={item.disposition}]"
        for item in diagnostics
    )
    omitted = len(report.diagnostics) - len(diagnostics)
    if omitted:
        lines.append(
            f"repo-standards: {omitted} diagnostic(s) omitted; "
            "rerun with --format json or --format pretty-json for the complete report"
        )
    lines.append(
        f"repo-standards: {report.conclusion}; {report.summary.get('errors', 0)} errors, "
        f"{report.summary.get('warnings', 0)} warnings"
    )
    return "\n".join(lines) + "\n"


def output_schema() -> dict[str, JSONValue]:
    remediation = {
        "type": "object",
        "additionalProperties": False,
        "required": [
            "summary",
            "steps",
            "validation",
        ],
        "properties": {
            "summary": {"type": "string"},
            "steps": {"type": "array", "items": {"type": "string"}},
            "validation": {"type": "array", "items": {"type": "string"}},
        },
    }
    exception = {
        "type": ["object", "null"],
        "additionalProperties": False,
        "required": ["owner", "issue", "reason", "created_on", "expires_on"],
        "properties": {
            "owner": {"type": "string"},
            "issue": {"type": "string"},
            "reason": {"type": "string"},
            "created_on": {"type": "string", "format": "date"},
            "expires_on": {"type": "string", "format": "date"},
        },
    }
    diagnostic = {
        "type": "object",
        "additionalProperties": False,
        "required": [
            "rule_id",
            "rule_version",
            "severity",
            "evidence_level",
            "component_id",
            "subject_kind",
            "observed",
            "expected",
            "message",
            "path",
            "manifest_anchor",
            "location",
            "remediation",
            "prerequisites",
            "disposition",
            "exception",
            "fingerprint",
        ],
        "properties": {
            "rule_id": {"type": "string"},
            "rule_version": {"type": "integer", "minimum": 1},
            "severity": {"enum": ["warning", "error"]},
            "evidence_level": {"enum": ["verified", "declared", "external", "unknown"]},
            "component_id": {"type": "string"},
            "subject_kind": {"type": "string"},
            "observed": {},
            "expected": {},
            "message": {"type": "string"},
            "path": {"type": "string"},
            "manifest_anchor": {"type": "string"},
            "location": {
                "type": "object",
                "additionalProperties": False,
                "required": ["path", "manifest_anchor"],
                "properties": {
                    "path": {"type": "string"},
                    "manifest_anchor": {"type": "string"},
                    "line": {"type": "integer", "minimum": 1},
                    "column": {"type": "integer", "minimum": 1},
                    "end_line": {"type": "integer", "minimum": 1},
                    "end_column": {"type": "integer", "minimum": 1},
                    "pointer": {"type": "string"},
                },
            },
            "remediation": remediation,
            "prerequisites": {"type": "array", "items": {"type": "string"}},
            "disposition": {"enum": ["active", "excepted"]},
            "exception": exception,
            "fingerprint": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
            "finding_key": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
            "related_locations": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["location", "message", "relationship"],
                    "properties": {
                        "location": {
                            "type": "object",
                            "additionalProperties": False,
                            "required": ["path"],
                            "properties": {
                                "path": {"type": "string"},
                                "line": {"type": "integer", "minimum": 1},
                                "column": {"type": "integer", "minimum": 1},
                                "end_line": {"type": "integer", "minimum": 1},
                                "end_column": {"type": "integer", "minimum": 1},
                                "pointer": {"type": "string"},
                            },
                        },
                        "message": {"type": "string"},
                        "relationship": {"type": "string"},
                    },
                },
            },
        },
    }
    return _JSON_OBJECT.validate_python(
        {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "urn:repo-standards:schema:report:v3",
            "type": "object",
            "additionalProperties": False,
            "required": [
                "schema_version",
                "completion",
                "conclusion",
                "mode",
                "repository_id",
                "policy",
                "scope_digest",
                "summary",
                "execution_issues",
                "diagnostics",
            ],
            "properties": {
                "schema_version": {"const": 3},
                "completion": {"enum": ["complete", "incomplete"]},
                "conclusion": {"enum": ["passed", "findings", "inconclusive"]},
                "mode": {"enum": ["report", "ratchet", "strict"]},
                "repository_id": {"type": "string"},
                "policy": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["id", "version"],
                    "properties": {"id": {"type": "string"}, "version": {"type": "integer"}},
                },
                "scope_digest": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                "summary": {"type": "object", "additionalProperties": {"type": "integer"}},
                "execution_issues": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["code", "phase", "message", "retryable", "remediation"],
                        "properties": {
                            "code": {"type": "string", "pattern": "^[a-z][a-z0-9.-]+$"},
                            "phase": {"type": "string"},
                            "message": {"type": "string"},
                            "retryable": {"type": "boolean"},
                            "remediation": {"type": "array", "items": {"type": "string"}},
                        },
                    },
                },
                "diagnostics": {"type": "array", "items": diagnostic},
                "input_provenance": {"type": "object"},
                "ratchet_comparison": {"type": "object"},
            },
            "oneOf": analysis_outcome_schema(repeat_required_members=False),
        }
    )
