from __future__ import annotations

from dataclasses import replace
from fnmatch import fnmatchcase
import hashlib
import json
from pathlib import PurePosixPath
import posixpath
import re
from typing import TYPE_CHECKING
import unicodedata

from .errors import ConfigurationError


if TYPE_CHECKING:
    from .models import Component, Diagnostic, Manifest


_ASCII_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def canonical_path(value: str) -> str:
    if not value or "\\" in value:
        ConfigurationError.fail(f"invalid repository-relative path: {value!r}")
    if value.isascii():
        if _ASCII_CONTROL.search(value) is not None:
            ConfigurationError.fail(f"invalid repository-relative path: {value!r}")
        if _is_canonical_ascii(value):
            return value
    else:
        if any(unicodedata.category(char).startswith("C") for char in value):
            ConfigurationError.fail(f"invalid repository-relative path: {value!r}")
        if unicodedata.normalize("NFC", value) != value:
            ConfigurationError.fail(f"path must be NFC-normalized: {value!r}")
    normalized = posixpath.normpath(value)
    if value.startswith("/") or normalized in {".", ".."} or normalized.startswith("../"):
        ConfigurationError.fail(f"path escapes repository root: {value!r}")
    return normalized


def _is_canonical_ascii(value: str) -> bool:
    if (
        value in {".", ".."}
        or value.startswith(("/", "./", "../"))
        or value.endswith(("/", "/.", "/.."))
    ):
        return False
    return "//" not in value and "/./" not in value and "/../" not in value


def nearest_component(path: str, components: tuple[Component, ...]) -> Component | None:
    return max(
        (
            component
            for component in components
            if path == component.path or path.startswith(f"{component.path}/")
        ),
        key=lambda item: len(item.path),
        default=None,
    )


class ComponentIndex:
    __slots__ = ("_by_path",)

    def __init__(self, components: tuple[Component, ...]) -> None:
        self._by_path: dict[str, Component] = {}
        for component in components:
            self._by_path.setdefault(component.path, component)

    def nearest(self, path: str) -> Component | None:
        while True:
            if (component := self._by_path.get(path)) is not None:
                return component
            path, separator, _name = path.rpartition("/")
            if not separator:
                return None


def workspace_pattern_matches(relative: PurePosixPath, pattern: str) -> bool:
    if pattern == ".":
        return not relative.parts
    pending = [(0, 0)]
    visited: set[tuple[int, int]] = set()
    pattern_parts = PurePosixPath(pattern).parts
    while pending:
        path_index, pattern_index = pending.pop()
        state = (path_index, pattern_index)
        if state in visited:
            continue
        visited.add(state)
        if pattern_index == len(pattern_parts):
            if path_index == len(relative.parts):
                return True
            continue
        if pattern_parts[pattern_index] == "**":
            pending.append((path_index, pattern_index + 1))
            if path_index < len(relative.parts):
                pending.append((path_index + 1, pattern_index))
        elif path_index < len(relative.parts) and fnmatchcase(
            relative.parts[path_index], pattern_parts[pattern_index]
        ):
            pending.append((path_index + 1, pattern_index + 1))
    return False


def canonical_json(value: object) -> str:
    try:
        return json.dumps(
            value,
            allow_nan=False,
            ensure_ascii=True,
            separators=(",", ":"),
            sort_keys=True,
        )
    except TypeError, ValueError:
        ConfigurationError.fail("value cannot be encoded as canonical JSON")


def semantic_fingerprint(diagnostic: Diagnostic) -> str:
    parts = (
        "finding-v3",
        diagnostic.rule_id,
        str(diagnostic.rule_version),
        diagnostic.component_id,
        diagnostic.subject_kind,
        diagnostic.manifest_anchor,
        _semantic_value(
            diagnostic.observed if diagnostic.observed_value is None else diagnostic.observed_value
        ),
        _semantic_value(
            diagnostic.expected if diagnostic.expected_value is None else diagnostic.expected_value
        ),
    )
    return _hash_parts(parts)


def semantic_finding_key(diagnostic: Diagnostic) -> str:
    parts = (
        "finding-key-v2",
        diagnostic.rule_id,
        diagnostic.component_id,
        diagnostic.subject_kind,
        diagnostic.manifest_anchor,
    )
    return _hash_parts(parts)


def _hash_parts(parts: tuple[str, ...]) -> str:
    encoded = (part.encode() for part in parts)
    payload = b"".join(len(part).to_bytes(4, "big") + part for part in encoded)
    return hashlib.sha256(payload).hexdigest()


def _semantic_value(value: object) -> str:
    return value if isinstance(value, str) else canonical_json(value)


def with_fingerprint(diagnostic: Diagnostic) -> Diagnostic:
    return replace(
        diagnostic,
        fingerprint=semantic_fingerprint(diagnostic),
        finding_key=semantic_finding_key(diagnostic),
    )


def scope_digest(manifest: Manifest) -> str:
    payload: dict[str, object] = {
        "repository_id": manifest.repository_id,
    }
    if manifest.documentation is not None:
        payload["documentation"] = {
            "entrypoints": list(manifest.documentation.entrypoints),
            "maximum_added_pages": manifest.documentation.maximum_added_pages,
            "addition_exemptions": list(manifest.documentation.addition_exemptions),
        }
    if manifest.javascript_artifacts:
        payload["javascript"] = [
            {
                "path": artifact.path,
                "kind": artifact.kind.value,
                "reason": artifact.reason,
                "source": artifact.source,
            }
            for artifact in sorted(manifest.javascript_artifacts, key=lambda item: item.path)
        ]
    if manifest.image_artifacts:
        payload["images"] = [
            {"path": artifact.path, "kind": artifact.kind.value, "reason": artifact.reason}
            for artifact in sorted(manifest.image_artifacts, key=lambda item: item.path)
        ]
    if manifest.terraform_test_roots:
        payload["terraform_tests"] = [
            {"path": root.path, "reason": root.reason}
            for root in sorted(manifest.terraform_test_roots, key=lambda item: item.path)
        ]
    return hashlib.sha256(canonical_json(payload).encode()).hexdigest()
