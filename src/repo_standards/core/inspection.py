from __future__ import annotations

from collections import deque
from dataclasses import dataclass, replace
from functools import lru_cache, partial
import hashlib
from io import BytesIO
import json
from operator import attrgetter
import os
from pathlib import Path
import re
import shutil
import subprocess  # ruff: ignore[suspicious-subprocess-import] - fixed Git metadata query only
import tempfile
from threading import Event, Thread
import tomllib
from typing import TYPE_CHECKING, ClassVar, Literal, NamedTuple

from pydantic import BaseModel, ConfigDict, Field, NonNegativeInt
import yaml
from yaml.nodes import MappingNode, Node, ScalarNode, SequenceNode

from repo_standards._git_environment import GIT_ENVIRONMENT

from ._git_session import (
    CachedIndex,
    IdentityKey,
    InspectionSession,
    active_inspection_session,
    inspection_session,
)
from ._json import parse_json_object
from ._toml import parse_toml_object
from .canonical import canonical_path
from .errors import BaselineError, ConfigurationError, ManifestAbsentError
from .images import validate_image_artifacts
from .javascript import validate_javascript_artifacts
from .models import (
    Baseline,
    BaselineProvenance,
    GitObjectId,
    InputProvenance,
    InventoryKind,
    InventoryUnit,
    Manifest,
    PackageEvidence,
    PullRequestTemplate,
    RepositoryInspection,
    RepositorySnapshot,
    TrackedFileEvidence,
    WorkspaceEvidence,
)
from .outcome import ConfigValue, JSONValue, ParsedValue
from .parser import parse_baseline_bytes, parse_manifest_bytes
from .terraform_tests import validate_terraform_test_roots


if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from typing import IO


_MAX_FILES = 100_000
_MAX_TREE_OUTPUT_BYTES = 33_554_432
_MAX_PATH_BYTES = 4_096
_MAX_TOTAL_PATH_BYTES = 16_777_216
_MAX_METADATA_BYTES = 1_048_576
_MAX_METADATA_FILES = 1_000
_MAX_TOTAL_METADATA_BYTES = 67_108_864
_MAX_SELECTED_BLOB_BYTES = 5_242_880
_MAX_TOTAL_SELECTED_BLOB_BYTES = 20_971_520
_MAX_SELECTED_BLOBS = 100
_UNBORN_REVISION = "0" * 40
_PULL_REQUEST_TEMPLATE = re.compile(
    r"(?:\.github/|docs/)?(?i:pull_request_template)(?:\.(?i:md|txt))?\Z"
)
_GIT_TREE_FIELD_COUNT = 3
_GIT_INDEX_FIELD_COUNT = 3
_GIT_OBJECT_ID = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
_ASCII_CONTROL_LIMIT = 32
_OWNERSHIP_LOCK_NAMES = frozenset(
    {
        "Pipfile.lock",
        "bun.lock",
        "bun.lockb",
        "npm-shrinkwrap.json",
        "package-lock.json",
        "pdm.lock",
        "pnpm-lock.yaml",
        "poetry.lock",
        "uv.lock",
        "yarn.lock",
    }
)
_NPM_ENTRYPOINTS = frozenset(
    {
        "index.cjs",
        "index.js",
        "index.mjs",
        "index.ts",
        "src/index.cjs",
        "src/index.js",
        "src/index.mjs",
        "src/index.ts",
    }
)
_PYTHON_ENTRYPOINTS = frozenset({"__main__.py", "app.py", "cli.py", "main.py", "server.py"})


ProjectCoordinate = PackageEvidence


@dataclass(frozen=True, slots=True)
class GitIdentity:
    source_revision: str
    tree_digest: str
    mode: Literal["git-tree", "git-index"] = "git-tree"


@dataclass(frozen=True, slots=True)
class TrackedBlob:
    path: str
    object_id: str


@dataclass(frozen=True, slots=True)
class TrackedBlobContent:
    path: str
    object_id: str
    content: bytes


@dataclass(frozen=True, slots=True)
class _MetadataEvidence:
    packages: tuple[PackageEvidence, ...]
    workspaces: tuple[WorkspaceEvidence, ...]
    issues: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class _MetadataProjection:
    project: ProjectCoordinate | None = None
    workspace: WorkspaceEvidence | None = None


@dataclass(frozen=True, slots=True)
class _PythonMetadata:
    name: str | None
    workspace: ConfigValue

    @property
    def workspace_root(self) -> bool:
        return self.workspace is not None


@dataclass(frozen=True, slots=True)
class _ClassifiedBlobs:
    workflows: tuple[TrackedBlob, ...]
    cloudbuild: tuple[TrackedBlob, ...]
    dockerfiles: tuple[TrackedBlob, ...]


@dataclass(frozen=True, slots=True)
class _IndexRecord:
    mode: str
    blob: TrackedBlob
    encoded_path_size: int


class _TreeRecord(NamedTuple):
    blob: TrackedBlob
    encoded_path_size: int


class _IndexedFiles(NamedTuple):
    blobs: tuple[TrackedBlob, ...]
    digest: str


class _MetadataBatch(NamedTuple):
    contents: dict[str, bytes]
    issues: list[str]


class _NpmWorkspaces(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(extra="allow", strict=True)

    packages: list[JSONValue] | None = None


class _NpmPackage(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(extra="allow", strict=True)

    name: str | None = None
    private: bool | None = None
    workspaces: list[JSONValue] | _NpmWorkspaces | None = None


class _PnpmWorkspace(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(extra="allow", strict=True)

    packages: list[str] = Field(default_factory=list)


def read_tracked_blob_contents(
    root: Path,
    paths: tuple[str, ...],
    *,
    identity: GitIdentity | None = None,
) -> tuple[TrackedBlobContent, ...]:
    resolved = root.resolve(strict=True)
    if not resolved.is_dir():
        ConfigurationError.fail("repository root must be a directory")
    if identity is None:
        identity = git_identity(resolved)
    if len(paths) > _MAX_SELECTED_BLOBS:
        ConfigurationError.fail("selected blob count exceeds the 100-file safety limit")
    canonical = tuple(canonical_path(path) for path in paths)
    if canonical != paths or len(canonical) != len(set(canonical)):
        ConfigurationError.fail("selected blob paths must be unique and canonical")
    by_path = _blobs_by_path_for_identity(resolved, identity)
    try:
        selected = tuple(by_path[path] for path in canonical)
    except KeyError:
        ConfigurationError.fail("a selected path is absent from the exact Git tree")
    contents = _read_bounded_blob_batch(
        resolved,
        selected,
        max_file_bytes=_MAX_SELECTED_BLOB_BYTES,
        max_total_bytes=_MAX_TOTAL_SELECTED_BLOB_BYTES,
    )
    return tuple(
        TrackedBlobContent(blob.path, blob.object_id, _required_content(contents, blob))
        for blob in selected
    )


def inspect_repository(root: Path, *, identity: GitIdentity | None = None) -> RepositoryInspection:
    resolved = root.resolve(strict=True)
    if not resolved.is_dir():
        ConfigurationError.fail("repository root must be a directory")
    if identity is None:
        identity = git_identity(resolved)
    blobs = _blobs_for_identity(resolved, identity)
    return _inspection_from_blobs(resolved, identity, blobs)


def load_repository_snapshot(
    root: Path,
    *,
    manifest_path: str = ".repo-standards/repository.toml",
    baseline_path: str | None = None,
    identity: GitIdentity | None = None,
) -> RepositorySnapshot:
    resolved = root.resolve(strict=True)
    if not resolved.is_dir():
        ConfigurationError.fail("repository root must be a directory")
    with inspection_session(resolved):
        if identity is None:
            identity = git_identity(resolved)
        blobs = _blobs_for_identity(resolved, identity)
        by_path = _blobs_by_path_for_identity(resolved, identity, blobs=blobs)
        canonical_manifest = canonical_path(manifest_path)
        manifest_blob = by_path.get(canonical_manifest)
        if manifest_blob is None:
            ManifestAbsentError.fail("manifest is absent from the selected Git tree")
        selected = [manifest_blob]
        baseline_blob: TrackedBlob | None = None
        if baseline_path is not None:
            baseline_blob = by_path.get(canonical_path(baseline_path))
            if baseline_blob is not None:
                selected.append(baseline_blob)
        contents, issues = _read_metadata_batch(resolved, tuple(selected))
        if issues:
            ConfigurationError.fail("selected policy input exceeds the per-file safety limit")
        manifest_content = _required_content(contents, manifest_blob)
        manifest = parse_manifest_bytes(manifest_content)
        if baseline_path is not None and baseline_blob is None:
            BaselineError.fail("baseline is absent from the selected Git tree")
        baseline = None
        baseline_provenance = None
        if baseline_blob is not None:
            baseline = _snapshot_baseline(_required_content(contents, baseline_blob))
            baseline_provenance = BaselineProvenance(
                path=baseline_blob.path,
                object_id=GitObjectId(baseline_blob.object_id),
                digest=_content_digest(_required_content(contents, baseline_blob)),
            )
        _validate_documentation_entrypoints(manifest, by_path)
        validate_javascript_artifacts(manifest.javascript_artifacts, frozenset(by_path))
        validate_image_artifacts(manifest.image_artifacts, frozenset(by_path))
        validate_terraform_test_roots(manifest.terraform_test_roots, frozenset(by_path))
        inspection = _inspection_from_blobs(resolved, identity, blobs)
        if inspection.completion != "complete":
            ConfigurationError.fail("repository inspection is incomplete")
        return RepositorySnapshot(
            manifest=manifest,
            baseline=baseline,
            inspection=inspection,
            pull_request_templates=_pull_request_templates(resolved, manifest, blobs),
            provenance=InputProvenance(
                mode=identity.mode,
                source_revision=identity.source_revision,
                tree_digest=identity.tree_digest,
                manifest_path=canonical_manifest,
                manifest_object_id=GitObjectId(manifest_blob.object_id),
                manifest_digest=_content_digest(manifest_content),
                baseline=baseline_provenance,
            ),
        )


def _snapshot_baseline(content: bytes) -> Baseline:
    try:
        return parse_baseline_bytes(content)
    except ConfigurationError as error:
        raise BaselineError(str(error)) from error


def load_calibration_snapshot(
    root: Path,
    manifest_content: bytes,
    *,
    identity: GitIdentity | None = None,
) -> RepositorySnapshot:
    resolved = root.resolve(strict=True)
    if not resolved.is_dir():
        ConfigurationError.fail("repository root must be a directory")
    if identity is None:
        identity = git_identity(resolved)
    blobs = _blobs_for_identity(resolved, identity)
    manifest = parse_manifest_bytes(manifest_content)
    _validate_documentation_entrypoints(manifest, {blob.path: blob for blob in blobs})
    validate_javascript_artifacts(
        manifest.javascript_artifacts, frozenset(blob.path for blob in blobs)
    )
    validate_image_artifacts(manifest.image_artifacts, frozenset(blob.path for blob in blobs))
    validate_terraform_test_roots(
        manifest.terraform_test_roots, frozenset(blob.path for blob in blobs)
    )
    inspection = _inspection_from_blobs(resolved, identity, blobs)
    if inspection.completion != "complete":
        ConfigurationError.fail("repository inspection is incomplete")
    return RepositorySnapshot(
        manifest=manifest,
        baseline=None,
        inspection=inspection,
        pull_request_templates=_pull_request_templates(resolved, manifest, blobs),
        provenance=InputProvenance(
            mode=identity.mode,
            source_revision=identity.source_revision,
            tree_digest=identity.tree_digest,
            manifest_path="<calibration-manifest>",
            manifest_object_id=None,
            manifest_digest=_content_digest(manifest_content),
        ),
    )


def _pull_request_templates(
    root: Path, manifest: Manifest, blobs: tuple[TrackedBlob, ...]
) -> tuple[PullRequestTemplate, ...]:
    if (
        manifest.pull_request is None
        or manifest.pull_request.review_policy is None
        or not manifest.pull_request.review_policy.required_body_sections
    ):
        return ()
    selected = tuple(blob for blob in blobs if _PULL_REQUEST_TEMPLATE.match(blob.path))
    contents, issues = _read_metadata_batch(root, selected)
    if issues:
        ConfigurationError.fail("pull-request template exceeds the per-file safety limit")
    return tuple(
        PullRequestTemplate(
            blob.path, _required_content(contents, blob).decode("utf-8", errors="replace")
        )
        for blob in selected
    )


def _validate_documentation_entrypoints(
    manifest: Manifest, by_path: Mapping[str, TrackedBlob]
) -> None:
    if manifest.documentation is not None and not set(manifest.documentation.entrypoints).issubset(
        by_path
    ):
        ConfigurationError.fail("a documentation entrypoint is absent from the exact Git tree")


def _inspection_from_blobs(
    root: Path, identity: GitIdentity, blobs: tuple[TrackedBlob, ...]
) -> RepositoryInspection:
    metadata = _metadata_evidence(root, blobs)
    terraform_modules = _terraform_module_units(blobs)
    classified = _classify_blobs(blobs)
    workflow_blobs, cloudbuild_blobs, dockerfile_blobs = (
        classified.workflows,
        classified.cloudbuild,
        classified.dockerfiles,
    )
    inventory_units = [
        InventoryUnit(
            kind=InventoryKind.PACKAGE,
            path=project.path,
            object_id=project.object_id,
            content_digest=project.content_digest,
        )
        for project in metadata.packages
    ]
    inventory_units.extend(
        InventoryUnit(
            kind=InventoryKind.WORKSPACE,
            path=workspace.path,
            object_id=workspace.object_id,
            content_digest=workspace.content_digest,
        )
        for workspace in metadata.workspaces
    )
    inventory_units.extend(
        _blob_inventory_unit(kind, blob)
        for kind, selected in (
            (InventoryKind.GITHUB_WORKFLOW, workflow_blobs),
            (InventoryKind.CLOUD_BUILD, cloudbuild_blobs),
            (InventoryKind.DOCKERFILE, dockerfile_blobs),
        )
        for blob in selected
    )
    inventory_units.extend(terraform_modules)
    tracked_files = _tracked_file_evidence(root, blobs, metadata.packages)
    return RepositoryInspection(
        source_revision=identity.source_revision,
        tree_digest=identity.tree_digest,
        tracked_file_count=len(blobs),
        packages=tuple(sorted(metadata.packages, key=lambda item: (item.path, item.ecosystem))),
        workflow_paths=tuple(blob.path for blob in workflow_blobs),
        cloudbuild_paths=tuple(blob.path for blob in cloudbuild_blobs),
        dockerfile_paths=tuple(blob.path for blob in dockerfile_blobs),
        terraform_modules=tuple(item.path for item in terraform_modules),
        issues=tuple(sorted(metadata.issues)),
        tracked_files=tracked_files,
        workspaces=tuple(sorted(metadata.workspaces, key=lambda item: (item.path, item.ecosystem))),
        inventory_units=tuple(sorted(inventory_units, key=lambda item: (item.path, item.kind))),
    )


def _classify_blobs(blobs: tuple[TrackedBlob, ...]) -> _ClassifiedBlobs:
    workflows: list[TrackedBlob] = []
    cloudbuild: list[TrackedBlob] = []
    dockerfiles: list[TrackedBlob] = []
    for blob in blobs:
        name = blob.path.rpartition("/")[2].casefold()
        if blob.path.endswith((".yaml", ".yml")):
            if blob.path.startswith(".github/workflows/"):
                workflows.append(blob)
            if name.startswith("cloudbuild"):
                cloudbuild.append(blob)
        if name.startswith("dockerfile"):
            dockerfiles.append(blob)
    return _ClassifiedBlobs(tuple(workflows), tuple(cloudbuild), tuple(dockerfiles))


def _metadata_evidence(root: Path, blobs: tuple[TrackedBlob, ...]) -> _MetadataEvidence:
    metadata_blobs = tuple(
        blob
        for blob in blobs
        if blob.path.rpartition("/")[2] in {"package.json", "pnpm-workspace.yaml", "pyproject.toml"}
    )
    if len(metadata_blobs) > _MAX_METADATA_FILES:
        ConfigurationError.fail(
            f"repository exceeds the {_MAX_METADATA_FILES} metadata-file safety limit"
        )
    contents, read_issues = _read_metadata_batch(root, metadata_blobs)
    issues = list(read_issues)
    packages: list[PackageEvidence] = []
    workspaces: list[WorkspaceEvidence] = []
    for blob in metadata_blobs:
        content = contents.get(blob.object_id)
        projection = _inspect_metadata(blob, content, issues)
        if projection.project is not None:
            packages.append(projection.project)
        if projection.workspace is not None:
            workspaces.append(projection.workspace)
    return _MetadataEvidence(tuple(packages), tuple(workspaces), tuple(issues))


def _tracked_file_evidence(
    root: Path,
    blobs: tuple[TrackedBlob, ...],
    packages: tuple[PackageEvidence, ...],
) -> tuple[TrackedFileEvidence, ...]:
    evidence_paths = _ownership_evidence_paths(packages)
    evidence_blobs = tuple(blob for blob in blobs if blob.path in evidence_paths)
    evidence_contents, _ = _read_metadata_batch(root, evidence_blobs)
    return tuple(
        TrackedFileEvidence(
            blob.path,
            blob.object_id,
            substantive=(
                _ownership_evidence_is_substantive(evidence_contents.get(blob.object_id))
                if blob.path in evidence_paths
                else True
            ),
        )
        for blob in blobs
    )


def _ownership_evidence_paths(packages: tuple[PackageEvidence, ...]) -> frozenset[str]:
    paths: set[str] = set()
    for project in packages:
        root = project.path.rpartition("/")[0]
        prefix = f"{root}/" if root else ""
        paths.update(f"{prefix}{name}" for name in _OWNERSHIP_LOCK_NAMES)
        entrypoints = _NPM_ENTRYPOINTS if project.ecosystem == "npm" else _PYTHON_ENTRYPOINTS
        paths.update(f"{prefix}{name}" for name in entrypoints)
    return frozenset(paths)


def _ownership_evidence_is_substantive(content: bytes | None) -> bool:
    if content is None:
        return False
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError:
        return bool(content)
    without_blocks = re.sub(r"/\*.*?\*/", "", text.removeprefix("\ufeff"), flags=re.DOTALL)
    return any(
        stripped and not stripped.startswith(("#", "//"))
        for line in without_blocks.splitlines()
        if (stripped := line.strip())
    )


def git_identity(root: Path) -> GitIdentity:
    # Resolve HEAD once, then read that immutable commit without traversing its history.
    return git_revision_identity(root, "HEAD")


def git_index_identity(root: Path) -> GitIdentity:
    _blobs, digest = _session_indexed_files(root)
    try:
        source_revision = git_identity(root).source_revision
    except ConfigurationError:
        if not git_head_is_unborn(root):
            raise
        source_revision = _UNBORN_REVISION
    return GitIdentity(
        source_revision=source_revision,
        tree_digest=digest,
        mode="git-index",
    )


def git_head_is_unborn(root: Path) -> bool:
    symbolic = _git_process(root, ["symbolic-ref", "--quiet", "HEAD"])
    if symbolic.returncode != 0:
        return False
    ref = symbolic.stdout.strip()
    if not ref.startswith("refs/heads/") or "\n" in ref:
        return False
    return _git_process(root, ["show-ref", "--verify", "--quiet", "--", ref]).returncode == 1


def git_revision_identity(root: Path, revision: str) -> GitIdentity:
    if (
        not revision
        or len(revision.encode("utf-8")) > _MAX_PATH_BYTES
        or any(ord(character) < _ASCII_CONTROL_LIMIT for character in revision)
    ):
        ConfigurationError.fail("comparison base must be a bounded Git revision")
    session = active_inspection_session(root)
    if session is not None:
        if (cached := session.revisions.get(revision)) is not None:
            return cached
        if not any(character.isspace() for character in revision):
            commit_data = session.reader.read_commit(revision)
            if commit_data is None:
                ConfigurationError.fail(
                    "cannot resolve the comparison base commit; provide its Git object"
                )
            commit = commit_data.object_id
            headers = commit_data.headers
            if _GIT_OBJECT_ID.match(commit) is None:
                ConfigurationError.fail(
                    "cannot resolve the comparison base commit; provide its Git object"
                )
            identity = _commit_identity_from_headers(commit, headers)
            session.revisions[revision] = identity
            session.revisions[commit] = identity
            session.commit_headers[commit] = headers
            return identity
    resolved = _git_process(
        root, ["rev-parse", "--verify", "--end-of-options", f"{revision}^{{commit}}"]
    )
    commit = resolved.stdout.strip()
    if resolved.returncode != 0 or _GIT_OBJECT_ID.match(commit) is None:
        ConfigurationError.fail("cannot resolve the comparison base commit; provide its Git object")
    headers = _commit_headers(root, commit)
    identity = _commit_identity_from_headers(commit, headers)
    if session is not None:
        session.revisions[revision] = identity
        session.revisions[commit] = identity
    return identity


def _commit_identity_from_headers(commit: str, headers: tuple[bytes, ...]) -> GitIdentity:
    tree_header = next(
        (line.removeprefix(b"tree ") for line in headers if line.startswith(b"tree ")), b""
    )
    try:
        tree = tree_header.decode("ascii")
    except UnicodeError:
        ConfigurationError.fail("cannot read the comparison base tree identity")
    if _GIT_OBJECT_ID.match(tree) is None:
        ConfigurationError.fail("cannot read the comparison base tree identity")
    return GitIdentity(commit, tree)


def git_parent_identity(root: Path, identity: GitIdentity) -> GitIdentity | None:
    # Read object headers: a shallow boundary with a missing parent is not a root commit.
    headers = _commit_headers(root, identity.source_revision)
    parent = next(
        (line.removeprefix(b"parent ") for line in headers if line.startswith(b"parent ")), None
    )
    if parent is None:
        return None
    try:
        revision = parent.decode("ascii")
    except UnicodeError:
        ConfigurationError.fail("inspected commit has an invalid parent identity")
    return git_revision_identity(root, revision)


def _commit_headers(root: Path, revision: str) -> tuple[bytes, ...]:
    session = active_inspection_session(root)
    if session is not None:
        if (cached := session.commit_headers.get(revision)) is not None:
            return cached
        if not any(character.isspace() for character in revision):
            commit_data = session.reader.read_commit(revision)
            if commit_data is None:
                ConfigurationError.fail("cannot enumerate inspected commit parents")
            session.commit_headers[revision] = commit_data.headers
            session.commit_headers[commit_data.object_id] = commit_data.headers
            return commit_data.headers
    executable = shutil.which("git")
    if executable is None:
        ConfigurationError.fail("Git executable is unavailable")
    payload = _bounded_git_payload(
        [
            executable,
            "--no-replace-objects",
            "--no-lazy-fetch",
            "--no-optional-locks",
            "-C",
            str(root),
            "cat-file",
            "commit",
            revision,
        ],
        noun="inspected commit parents",
    )
    headers = payload.partition(b"\n\n")[0]
    if len(headers) > _MAX_METADATA_BYTES:
        ConfigurationError.fail("commit headers exceed the 1 MiB safety limit")
    result = tuple(headers.splitlines())
    if session is not None:
        session.commit_headers[revision] = result
    return result


def tracked_files_for_identity(root: Path, identity: GitIdentity) -> tuple[TrackedBlob, ...]:
    return _blobs_for_identity(root, identity)


def _git_process(root: Path, arguments: list[str]) -> subprocess.CompletedProcess[str]:
    executable = shutil.which("git")
    if executable is None:
        ConfigurationError.fail("Git executable is unavailable")
    try:
        return subprocess.run(  # ruff: ignore[subprocess-without-shell-equals-true] - bounded inert Git object queries, without a shell
            [
                executable,
                "--no-replace-objects",
                "--no-lazy-fetch",
                "--no-optional-locks",
                "-C",
                str(root),
                *arguments,
            ],
            check=False,
            capture_output=True,
            timeout=30,
            text=True,
            env=GIT_ENVIRONMENT,
        )
    except OSError, UnicodeError, subprocess.SubprocessError:
        ConfigurationError.fail("cannot inspect the comparison Git object")


def _blobs_for_identity(root: Path, identity: GitIdentity) -> tuple[TrackedBlob, ...]:
    if identity.mode == "git-tree":
        session = active_inspection_session(root)
        if session is not None:
            if (cached_tree := session.tree_blobs.get(identity.tree_digest)) is not None:
                return cached_tree
            if session.walk_trees:
                blobs = _walk_tree_blobs(session, identity.tree_digest)
                session.tree_blobs[identity.tree_digest] = blobs
                return blobs
            blobs = _tracked_files(root, identity.tree_digest)
            session.tree_blobs[identity.tree_digest] = blobs
            return blobs
        return _tracked_files(root, identity.tree_digest)
    blobs, digest = _session_indexed_files(root)
    if digest != identity.tree_digest:
        ConfigurationError.fail("Git index changed during repository inspection")
    return blobs


def _blobs_by_path_for_identity(
    root: Path,
    identity: GitIdentity,
    *,
    blobs: tuple[TrackedBlob, ...] | None = None,
) -> dict[str, TrackedBlob]:
    session = active_inspection_session(root)
    if session is not None:
        key = IdentityKey(identity.mode, identity.tree_digest)
        if (cached := session.by_path.get(key)) is not None:
            return cached
        resolved_blobs = _blobs_for_identity(root, identity) if blobs is None else blobs
        mapping = {blob.path: blob for blob in resolved_blobs}
        session.by_path[key] = mapping
        return mapping
    resolved_blobs = _blobs_for_identity(root, identity) if blobs is None else blobs
    return {blob.path: blob for blob in resolved_blobs}


def _session_indexed_files(root: Path) -> _IndexedFiles:
    if (session := active_inspection_session(root)) is None:
        return _indexed_files(root)
    index_file = os.environ.get("GIT_INDEX_FILE")  # ruff: ignore[banned-api] -- Native pre-commit hooks select the prospective commit with this Git-owned environment variable.
    if (cached := session.indexed_by_env.get(index_file)) is not None:
        return _IndexedFiles(cached.blobs, cached.digest)
    blobs, digest = _indexed_files(root)
    by_path = {blob.path: blob for blob in blobs}
    session.indexed_by_env[index_file] = CachedIndex(blobs, digest, by_path)
    session.by_path[IdentityKey("git-index", digest)] = by_path
    return _IndexedFiles(blobs, digest)


@dataclass(frozen=True, slots=True)
class _PendingTree:
    prefix: str
    prefix_bytes: NonNegativeInt
    tree_oid: str


@dataclass(frozen=True, slots=True)
class _BinaryTreeEntry:
    mode: bytes
    name_bytes: bytes
    oid_hex: str
    next_pos: NonNegativeInt


def _walk_tree_blobs(session: InspectionSession, tree_digest: str) -> tuple[TrackedBlob, ...]:
    oid_byte_len = len(tree_digest) // 2
    pending: list[_PendingTree] = [_PendingTree("", 0, tree_digest)]
    blobs: list[TrackedBlob] = []
    path_bytes = 0
    remaining_tree_bytes = _MAX_TREE_OUTPUT_BYTES
    while pending:
        batch = pending
        pending = []
        tree_batch = session.reader.read_tree_objects(
            tuple(item.tree_oid for item in batch),
            remaining_bytes=remaining_tree_bytes,
        )
        remaining_tree_bytes -= tree_batch.used_bytes
        for item, raw in zip(batch, tree_batch.trees, strict=True):
            path_bytes = _parse_binary_tree_entries(
                raw,
                item=item,
                oid_byte_len=oid_byte_len,
                pending=pending,
                blobs=blobs,
                path_bytes=path_bytes,
            )
    if any(canonical_path(blob.path) != blob.path for blob in blobs):
        ConfigurationError.fail("tracked paths must already be canonical")
    if len(blobs) != len({blob.path.casefold() for blob in blobs}):
        ConfigurationError.fail("tracked paths collide after normalization")
    return tuple(sorted(blobs, key=attrgetter("path")))


def _parse_binary_tree_entries(  # ruff: ignore[too-many-parameters] - linear Git tree entry parser
    raw: bytes,
    *,
    item: _PendingTree,
    oid_byte_len: int,
    pending: list[_PendingTree],
    blobs: list[TrackedBlob],
    path_bytes: int,
) -> int:
    pos = 0
    length = len(raw)
    while pos < length:
        entry = _next_binary_tree_entry(raw, pos, oid_byte_len)
        pos = entry.next_pos
        try:
            name = entry.name_bytes.decode("utf-8")
        except UnicodeDecodeError:
            ConfigurationError.fail("tracked paths must be UTF-8")
        full_path = f"{item.prefix}{name}"
        if entry.mode in {b"40000", b"040000"}:
            pending.append(
                _PendingTree(
                    f"{full_path}/",
                    item.prefix_bytes + len(entry.name_bytes) + 1,
                    entry.oid_hex,
                )
            )
            continue
        _validate_binary_tree_leaf_mode(entry.mode, full_path)
        path_bytes = _append_tree_blob(
            blobs,
            full_path=full_path,
            oid_hex=entry.oid_hex,
            encoded_path_size=item.prefix_bytes + len(entry.name_bytes),
            path_bytes=path_bytes,
        )
    return path_bytes


def _next_binary_tree_entry(raw: bytes, pos: int, oid_byte_len: int) -> _BinaryTreeEntry:
    space = raw.find(b" ", pos)
    nul = -1 if space == -1 else raw.find(b"\0", space + 1)
    oid_end = nul + 1 + oid_byte_len
    if space == -1 or nul == -1 or oid_end > len(raw):
        ConfigurationError.fail("Git tree output is malformed")
    return _BinaryTreeEntry(
        mode=raw[pos:space],
        name_bytes=raw[space + 1 : nul],
        oid_hex=raw[nul + 1 : oid_end].hex(),
        next_pos=oid_end,
    )


def _validate_binary_tree_leaf_mode(mode: bytes, full_path: str) -> None:
    if mode == b"120000":
        ConfigurationError.fail(f"tracked path is a symlink: {full_path}")
    if mode not in {b"100644", b"100755"}:
        ConfigurationError.fail(f"tracked path is not a regular file: {full_path}")


def _append_tree_blob(
    blobs: list[TrackedBlob],
    *,
    full_path: str,
    oid_hex: str,
    encoded_path_size: int,
    path_bytes: int,
) -> int:
    if encoded_path_size > _MAX_PATH_BYTES:
        ConfigurationError.fail("tracked path exceeds the 4096-byte safety limit")
    updated_bytes = path_bytes + encoded_path_size
    if updated_bytes > _MAX_TOTAL_PATH_BYTES:
        ConfigurationError.fail("tracked paths exceed the 16 MiB aggregate safety limit")
    blobs.append(TrackedBlob(path=full_path, object_id=oid_hex))
    if len(blobs) > _MAX_FILES:
        ConfigurationError.fail("repository exceeds the 100000 tracked-file safety limit")
    return updated_bytes


def _indexed_files(root: Path) -> _IndexedFiles:
    git_executable = shutil.which("git")
    if git_executable is None:
        ConfigurationError.fail("Git executable is unavailable")
    environment = dict(GIT_ENVIRONMENT)
    index_file = os.environ.get("GIT_INDEX_FILE")  # ruff: ignore[banned-api] -- Native pre-commit hooks select the prospective commit with this Git-owned environment variable.
    if index_file is not None:
        environment["GIT_INDEX_FILE"] = index_file
    payload = _bounded_git_payload(
        [
            git_executable,
            "--no-replace-objects",
            "--no-lazy-fetch",
            "--no-optional-locks",
            "-C",
            str(root),
            "ls-files",
            "--cached",
            "--stage",
            "-z",
            "--full-name",
        ],
        noun="Git index",
        environment=environment,
    )
    try:
        records = [record for record in payload.decode("utf-8").split("\0") if record]
    except UnicodeDecodeError:
        ConfigurationError.fail("tracked paths must be UTF-8")
    if len(records) > _MAX_FILES:
        ConfigurationError.fail("repository exceeds the 100000 tracked-file safety limit")
    parsed: list[tuple[str, TrackedBlob]] = []
    path_bytes = 0
    for record in records:
        parsed_record = _parse_index_record(record)
        path_bytes += parsed_record.encoded_path_size
        if path_bytes > _MAX_TOTAL_PATH_BYTES:
            ConfigurationError.fail("tracked paths exceed the 16 MiB aggregate safety limit")
        parsed.append((parsed_record.mode, parsed_record.blob))
    if any(canonical_path(blob.path) != blob.path for _mode, blob in parsed):
        ConfigurationError.fail("tracked paths must already be canonical")
    paths = [blob.path for _mode, blob in parsed]
    if len(paths) != len(set(paths)) or len(paths) != len({path.casefold() for path in paths}):
        ConfigurationError.fail("tracked paths collide after normalization")
    ordered = tuple(sorted(parsed, key=lambda item: item[1].path))
    digest = hashlib.sha256(b"repo-standards-git-index-v1\0")
    for mode, blob in ordered:
        digest.update(mode.encode("ascii"))
        digest.update(b"\0")
        digest.update(blob.object_id.encode("ascii"))
        digest.update(b"\0")
        digest.update(blob.path.encode("utf-8"))
        digest.update(b"\0")
    return _IndexedFiles(tuple(blob for _mode, blob in ordered), digest.hexdigest())


def _parse_index_record(record: str) -> _IndexRecord:
    metadata, separator, path = record.partition("\t")
    fields = metadata.split()
    if separator != "\t" or len(fields) != _GIT_INDEX_FIELD_COUNT:
        ConfigurationError.fail("Git index output is malformed")
    mode, object_id, stage = fields
    if stage != "0":
        ConfigurationError.fail("Git index contains unresolved merge entries")
    if mode == "120000":
        ConfigurationError.fail(f"tracked path is a symlink: {path}")
    if mode == "160000":
        ConfigurationError.fail(f"tracked path is a Git submodule: {path}")
    if mode not in {"100644", "100755"}:
        ConfigurationError.fail(f"tracked path has an unsupported Git mode: {path}")
    if _GIT_OBJECT_ID.match(object_id) is None:
        ConfigurationError.fail("Git index object ID is malformed")
    encoded_path_size = len(path.encode("utf-8"))
    if encoded_path_size > _MAX_PATH_BYTES:
        ConfigurationError.fail("tracked path exceeds the 4096-byte safety limit")
    return _IndexRecord(mode, TrackedBlob(path=path, object_id=object_id), encoded_path_size)


@lru_cache(maxsize=1)
def _tracked_files(root: Path, tree_digest: str) -> tuple[TrackedBlob, ...]:
    # The validated tree is immutable. Keep only the most recent inventory;
    # index snapshots still pass through their live identity validation.
    git_executable = shutil.which("git")
    if git_executable is None:
        ConfigurationError.fail("Git executable is unavailable")
    payload = _git_tree_payload(root, git_executable, tree_digest)
    try:
        records = deque(filter(None, payload.decode("utf-8").split("\0")))
    except UnicodeDecodeError:
        ConfigurationError.fail("tracked paths must be UTF-8")
    if len(records) > _MAX_FILES:
        ConfigurationError.fail("repository exceeds the 100000 tracked-file safety limit")
    blobs: list[TrackedBlob] = []
    path_bytes = 0
    while records:
        record = records.popleft()
        blob, encoded_path_size = _parse_tree_record(record)
        path_bytes += encoded_path_size
        if path_bytes > _MAX_TOTAL_PATH_BYTES:
            ConfigurationError.fail("tracked paths exceed the 16 MiB aggregate safety limit")
        blobs.append(blob)
    canonical = tuple(canonical_path(blob.path) for blob in blobs)
    if canonical != tuple(blob.path for blob in blobs):
        ConfigurationError.fail("tracked paths must already be canonical")
    if len(canonical) != len({path.casefold() for path in canonical}):
        ConfigurationError.fail("tracked paths collide after normalization")
    return tuple(sorted(blobs, key=attrgetter("path")))


def _parse_tree_record(record: str) -> _TreeRecord:
    metadata, separator, path = record.partition("\t")
    fields = metadata.split()
    if separator != "\t" or len(fields) != _GIT_TREE_FIELD_COUNT:
        ConfigurationError.fail("Git tree output is malformed")
    mode, object_type, object_id = fields
    if mode == "120000":
        ConfigurationError.fail(f"tracked path is a symlink: {path}")
    if object_type != "blob":
        ConfigurationError.fail(f"tracked path is not a regular file: {path}")
    encoded_path_size = len(path.encode("utf-8"))
    if encoded_path_size > _MAX_PATH_BYTES:
        ConfigurationError.fail("tracked path exceeds the 4096-byte safety limit")
    return _TreeRecord(TrackedBlob(path=path, object_id=object_id), encoded_path_size)


def _git_tree_payload(root: Path, git_executable: str, tree_digest: str) -> bytes:
    command = [
        git_executable,
        "--no-replace-objects",
        "--no-lazy-fetch",
        "--no-optional-locks",
        "-C",
        str(root),
        "ls-tree",
        "-rz",
        "--full-tree",
        tree_digest,
    ]
    return _bounded_git_payload(command, noun="Git tree")


def _bounded_git_payload(
    command: list[str], *, noun: str, environment: Mapping[str, str] = GIT_ENVIRONMENT
) -> bytes:
    try:
        process: subprocess.Popen[bytes] = subprocess.Popen(  # ruff: ignore[subprocess-without-shell-equals-true] - fixed trusted Git executable and arguments
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=environment,
        )
    except OSError:
        ConfigurationError.fail(f"cannot enumerate {noun}")
    stream = process.stdout
    stopped = Event()
    reader: Thread | None = None
    try:
        if stream is None:
            ConfigurationError.fail(f"cannot read {noun} enumeration output")
        output = bytearray()
        read_failed = Event()

        reader = Thread(
            target=partial(_read_git_stream, stream, output, stopped, read_failed), daemon=True
        )
        reader.start()
        reader.join(timeout=30)
        if reader.is_alive():
            ConfigurationError.fail(f"{noun} enumeration timed out")
        if len(output) > _MAX_TREE_OUTPUT_BYTES:
            ConfigurationError.fail(f"{noun} output exceeds the 32 MiB safety limit")
        if read_failed.is_set():
            ConfigurationError.fail(f"cannot enumerate {noun}")
        try:
            return_code = process.wait(timeout=1)
        except subprocess.TimeoutExpired:
            ConfigurationError.fail(f"{noun} enumeration timed out")
        if return_code != 0:
            ConfigurationError.fail(f"cannot enumerate {noun}")
        return bytes(output)
    finally:
        stopped.set()
        try:
            _reap_git_process(process, noun)
        finally:
            if reader is not None and reader.ident is not None:
                reader.join(timeout=1)
            # The reader owns its stream after start. Closing it from another
            # thread could let a delayed os.read consume a reused descriptor.
            if stream is not None and (reader is None or reader.ident is None):
                stream.close()


def _reap_git_process(process: subprocess.Popen[bytes], noun: str) -> None:
    if process.poll() is None:
        process.kill()
    try:
        process.wait(timeout=1)
    except subprocess.TimeoutExpired:
        ConfigurationError.fail(f"cannot reap {noun} enumeration process")


def _read_git_stream(
    stream: IO[bytes], output: bytearray, stopped: Event, read_failed: Event
) -> None:
    read_failed.set()
    try:
        if not stopped.is_set():
            _copy_git_stream(stream, output, stopped)
    except MemoryError, OSError, ValueError:
        return
    finally:
        stream.close()
    read_failed.clear()


def _copy_git_stream(stream: IO[bytes], output: bytearray, stopped: Event) -> None:
    descriptor = stream.fileno()
    while not stopped.is_set() and (chunk := os.read(descriptor, 65_536)):
        remaining = _MAX_TREE_OUTPUT_BYTES + 1 - len(output)
        output.extend(chunk[:remaining])
        if len(output) > _MAX_TREE_OUTPUT_BYTES:
            return


def _inspect_metadata(
    blob: TrackedBlob, content: bytes | None, issues: list[str]
) -> _MetadataProjection:
    relative = blob.path
    if content is None:
        return _MetadataProjection()
    if relative.endswith("pnpm-workspace.yaml"):
        return _MetadataProjection(workspace=_inspect_workspace(blob, content, issues))
    try:
        document = _project_document(relative, content)
    except ConfigurationError:
        issues.append(f"metadata is malformed: {relative}")
        return _MetadataProjection()
    digest = _content_digest(content)
    project = replace(
        _project_evidence(relative, document), object_id=blob.object_id, content_digest=digest
    )
    try:
        workspace = _workspace_evidence(relative, document)
    except ConfigurationError:
        issues.append(f"metadata is malformed: {relative}")
        return _MetadataProjection(project=project)
    return _MetadataProjection(
        project=project,
        workspace=(
            replace(workspace, object_id=blob.object_id, content_digest=digest)
            if workspace is not None
            else None
        ),
    )


def _inspect_workspace(
    blob: TrackedBlob, content: bytes | None, issues: list[str]
) -> WorkspaceEvidence | None:
    if content is None:
        return None
    try:
        workspace = parse_workspace_metadata(blob.path, content)
    except ConfigurationError:
        if f"metadata is malformed: {blob.path}" not in issues:
            issues.append(f"metadata is malformed: {blob.path}")
        return None
    if workspace is None:
        return None
    return replace(
        workspace,
        object_id=blob.object_id,
        content_digest=_content_digest(content),
    )


def parse_project_metadata(relative: str, content: bytes) -> ProjectCoordinate:
    return _project_evidence(relative, _project_document(relative, content))


def _project_document(relative: str, content: bytes) -> _NpmPackage | _PythonMetadata:
    try:
        if relative.endswith("package.json"):
            return _NpmPackage.model_validate(parse_json_object(content))
        if relative.endswith("pyproject.toml"):
            return _python_metadata(content)
    except (
        ConfigurationError,
        RecursionError,
        UnicodeError,
        ValueError,
        tomllib.TOMLDecodeError,
    ):
        ConfigurationError.fail(f"metadata is malformed: {relative}")
    return ConfigurationError.fail(f"unsupported project metadata: {relative}")


def _project_evidence(relative: str, document: _NpmPackage | _PythonMetadata) -> ProjectCoordinate:
    match document:
        case _NpmPackage():
            return _npm_project(relative, document)
        case _PythonMetadata():
            return _python_project(relative, document)


def _workspace_evidence(
    relative: str, document: _NpmPackage | _PythonMetadata
) -> WorkspaceEvidence | None:
    match document:
        case _NpmPackage():
            return _npm_workspace(relative, document)
        case _PythonMetadata():
            return _python_workspace(relative, document)


def parse_workspace_metadata(relative: str, content: bytes) -> WorkspaceEvidence | None:
    try:
        if relative.endswith(("package.json", "pyproject.toml")):
            return _workspace_evidence(relative, _project_document(relative, content))
        if relative.endswith("pnpm-workspace.yaml"):
            return _pnpm_workspace(relative, content)
    except (
        ConfigurationError,
        RecursionError,
        UnicodeError,
        ValueError,
        tomllib.TOMLDecodeError,
        yaml.YAMLError,
    ):
        ConfigurationError.fail(f"metadata is malformed: {relative}")
    return ConfigurationError.fail(f"unsupported project metadata: {relative}")


def _pnpm_workspace(relative: str, content: bytes) -> WorkspaceEvidence | None:
    packages = _pnpm_document(content).packages
    members = [item for item in packages if not item.startswith("!") or item.startswith("!(")]
    excludes = [
        item.removeprefix("!")
        for item in packages
        if item.startswith("!") and not item.startswith("!(")
    ]
    member_patterns = _workspace_patterns(members, f"pnpm packages: {relative}")
    exclude_patterns = _workspace_patterns(excludes, f"pnpm exclusions: {relative}")
    if not member_patterns:
        return None
    return WorkspaceEvidence(
        ecosystem="npm",
        path=relative,
        member_patterns=member_patterns,
        exclude_patterns=exclude_patterns,
    )


def _pnpm_document(content: bytes) -> _PnpmWorkspace:
    loader = yaml.SafeLoader(content.decode("utf-8"))
    try:
        if (node := loader.get_single_node()) is None:
            return _PnpmWorkspace.model_validate(None)
        _unique_pnpm_selectors(node)
        return _PnpmWorkspace.model_validate(loader.construct_document(node))  # pyright: ignore[reportUnknownMemberType] -- validate PyYAML's untyped result after duplicate-selector checks.
    finally:
        loader.dispose()  # pyright: ignore[reportUnknownMemberType] -- PyYAML parser lifetime boundary.


def _unique_pnpm_selectors(root: Node) -> None:
    pending = [root]
    seen: set[int] = set()
    while pending:
        node = pending.pop()
        if id(node) in seen:
            continue
        seen.add(id(node))
        if isinstance(node, MappingNode):
            pairs: list[tuple[Node, Node]] = node.value  # pyright: ignore[reportAny] -- PyYAML mapping-node boundary.
            if sum(_pnpm_packages_key(key) for key, _value in pairs) > 1:
                ConfigurationError.fail("pnpm workspace repeats the packages field")
            pending.extend(child for pair in pairs for child in pair)
        elif isinstance(node, SequenceNode):
            items: list[Node] = node.value  # pyright: ignore[reportAny] -- PyYAML sequence-node boundary.
            pending.extend(items)


def _pnpm_packages_key(node: Node) -> bool:
    if not isinstance(node, ScalarNode) or node.tag != "tag:yaml.org,2002:str":
        return False
    value: object = node.value  # pyright: ignore[reportAny] -- PyYAML scalar-node boundary.
    return value == "packages"


def _required_content(contents: Mapping[str, bytes], blob: TrackedBlob) -> bytes:
    content = contents.get(blob.object_id)
    if content is None:
        ConfigurationError.fail("selected Git blob could not be read")
    return content


def _content_digest(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def _blob_inventory_unit(kind: InventoryKind, blob: TrackedBlob) -> InventoryUnit:
    return InventoryUnit(
        kind=kind,
        path=blob.path,
        object_id=blob.object_id,
        content_digest=None,
    )


def _terraform_module_units(blobs: tuple[TrackedBlob, ...]) -> tuple[InventoryUnit, ...]:
    by_directory: dict[str, list[tuple[str, str]]] = {}
    for blob in blobs:
        if not blob.path.endswith((".tf", ".tf.json")):
            continue
        directory, _, filename = blob.path.rpartition("/")
        by_directory.setdefault(directory or ".", []).append((filename, blob.object_id))
    return tuple(
        InventoryUnit(
            kind=InventoryKind.TERRAFORM_MODULE,
            path=directory,
            object_id=None,
            content_digest=_content_digest(
                json.dumps(sorted(entries), separators=(",", ":")).encode("ascii")
            ),
        )
        for directory, entries in sorted(by_directory.items())
    )


def _read_metadata_batch(root: Path, blobs: tuple[TrackedBlob, ...]) -> _MetadataBatch:
    if not blobs:
        return _MetadataBatch({}, [])
    ordered = _ordered_unique_blobs(blobs)
    sizes = _query_blob_sizes(
        root,
        ordered,
        failure="cannot query tracked metadata sizes",
    )
    eligible: list[TrackedBlob] = []
    issues: list[str] = []
    total = 0
    for blob in ordered:
        size = sizes[blob.object_id]
        if size > _MAX_METADATA_BYTES:
            affected = sorted(item.path for item in blobs if item.object_id == blob.object_id)
            issues.extend(f"metadata exceeds 1 MiB: {path}" for path in affected)
            continue
        total += size
        eligible.append(blob)
    if total > _MAX_TOTAL_METADATA_BYTES:
        ConfigurationError.fail("repository metadata exceeds the 64 MiB aggregate safety limit")
    if not eligible:
        return _MetadataBatch({}, issues)
    contents = _read_blob_contents(
        root,
        tuple(eligible),
        sizes,
        failure="cannot read tracked metadata batch",
    )
    return _MetadataBatch(contents, issues)


def _read_bounded_blob_batch(
    root: Path,
    blobs: tuple[TrackedBlob, ...],
    *,
    max_file_bytes: int,
    max_total_bytes: int,
) -> dict[str, bytes]:
    if not blobs:
        return {}
    ordered = _ordered_unique_blobs(blobs)
    sizes = _query_blob_sizes(
        root,
        ordered,
        failure="cannot query selected Git blob sizes",
    )
    if any(size > max_file_bytes for size in sizes.values()):
        ConfigurationError.fail("a selected Git blob exceeds the per-file safety limit")
    if sum(sizes.values()) > max_total_bytes:
        ConfigurationError.fail("selected Git blobs exceed the aggregate safety limit")
    return _read_blob_contents(
        root,
        ordered,
        sizes,
        failure="cannot read selected Git blobs",
    )


def _ordered_unique_blobs(blobs: tuple[TrackedBlob, ...]) -> tuple[TrackedBlob, ...]:
    unique = {blob.object_id: blob for blob in blobs}
    return tuple(unique[object_id] for object_id in sorted(unique))


def _query_blob_sizes(
    root: Path,
    blobs: tuple[TrackedBlob, ...],
    *,
    failure: str,
) -> dict[str, int]:
    session = active_inspection_session(root)
    if session is not None:
        sizes: dict[str, int] = {}
        missing: list[str] = []
        for blob in blobs:
            cached = session.blob_sizes.get(blob.object_id)
            if cached is not None:
                sizes[blob.object_id] = cached
            else:
                missing.append(blob.object_id)
        if missing:
            fetched = session.reader.query_blob_sizes(tuple(missing), failure=failure)
            session.blob_sizes.update(fetched)
            sizes.update(fetched)
        return sizes
    git_executable = _required_git_executable()
    try:
        result = _run_git_batch(
            root,
            git_executable,
            "--batch-check=%(objectname) %(objecttype) %(objectsize)",
            _blob_batch_input(blobs),
        )
    except OSError, subprocess.SubprocessError:
        ConfigurationError.fail(failure)
    return _parse_batch_sizes(result.stdout, blobs)


def _read_blob_contents(
    root: Path,
    blobs: tuple[TrackedBlob, ...],
    sizes: dict[str, int],
    *,
    failure: str,
) -> dict[str, bytes]:
    session = active_inspection_session(root)
    if session is not None:
        contents: dict[str, bytes] = {}
        missing: list[str] = []
        for blob in blobs:
            cached = session.blob_contents.get(blob.object_id)
            if cached is not None:
                contents[blob.object_id] = cached
            else:
                missing.append(blob.object_id)
        if missing:
            fetched = session.reader.read_blob_contents(tuple(missing), sizes, failure=failure)
            session.blob_contents.update(fetched)
            contents.update(fetched)
        return contents
    try:
        result = _run_git_batch(
            root,
            _required_git_executable(),
            "--batch",
            _blob_batch_input(blobs),
        )
    except OSError, subprocess.SubprocessError:
        ConfigurationError.fail(failure)
    return _parse_batch_contents(result.stdout, list(blobs), sizes)


def _required_git_executable() -> str:
    executable = shutil.which("git")
    if executable is None:
        ConfigurationError.fail("Git executable is unavailable")
    return executable


def _blob_batch_input(blobs: tuple[TrackedBlob, ...]) -> bytes:
    return b"".join(f"{blob.object_id}\n".encode() for blob in blobs)


def _run_git_batch(
    root: Path, git_executable: str, mode: str, object_input: bytes
) -> subprocess.CompletedProcess[bytes]:
    with tempfile.TemporaryFile() as batch_input:
        batch_input.write(object_input)
        batch_input.seek(0)
        return subprocess.run(  # ruff: ignore[subprocess-without-shell-equals-true] - fixed trusted Git executable and bounded immutable input
            [
                git_executable,
                "--no-replace-objects",
                "--no-lazy-fetch",
                "--no-optional-locks",
                "-C",
                str(root),
                "cat-file",
                mode,
            ],
            check=True,
            capture_output=True,
            stdin=batch_input,
            timeout=30,
            env=GIT_ENVIRONMENT,
        )


def _parse_batch_sizes(payload: bytes, blobs: tuple[TrackedBlob, ...]) -> dict[str, int]:
    try:
        lines = payload.decode("ascii").splitlines()
    except UnicodeDecodeError:
        ConfigurationError.fail("Git metadata-size output is malformed")
    if len(lines) != len(blobs):
        ConfigurationError.fail("Git metadata-size output is incomplete")
    sizes: dict[str, int] = {}
    for line, blob in zip(lines, blobs, strict=True):
        fields = line.split()
        if (
            len(fields) != _GIT_TREE_FIELD_COUNT
            or fields[0] != blob.object_id
            or fields[1] != "blob"
        ):
            ConfigurationError.fail("Git metadata-size output is malformed")
        try:
            sizes[blob.object_id] = int(fields[2])
        except ValueError:
            ConfigurationError.fail("Git metadata size is malformed")
    return sizes


def _parse_batch_contents(
    payload: bytes, blobs: Sequence[TrackedBlob], sizes: Mapping[str, int]
) -> dict[str, bytes]:
    stream = BytesIO(payload)
    contents: dict[str, bytes] = {}
    for blob in blobs:
        header = stream.readline(256)
        try:
            fields = header.decode("ascii").split()
        except UnicodeDecodeError:
            ConfigurationError.fail("Git metadata header is malformed")
        expected_size = sizes[blob.object_id]
        if (
            len(fields) != _GIT_TREE_FIELD_COUNT
            or fields[0] != blob.object_id
            or fields[1] != "blob"
            or fields[2] != str(expected_size)
        ):
            ConfigurationError.fail("Git metadata header is malformed")
        content = stream.read(expected_size)
        if len(content) != expected_size or stream.read(1) != b"\n":
            ConfigurationError.fail("Git metadata batch is truncated")
        contents[blob.object_id] = content
    if stream.read(1):
        ConfigurationError.fail("Git metadata batch has unexpected trailing bytes")
    return contents


def _npm_project(relative: str, package: _NpmPackage) -> ProjectCoordinate:
    return ProjectCoordinate(
        ecosystem="npm",
        path=relative,
        name=package.name,
        private=package.private,
        workspace_root=package.workspaces is not None,
    )


def _npm_workspace(relative: str, package: _NpmPackage) -> WorkspaceEvidence | None:
    workspaces = package.workspaces
    if workspaces is None:
        return None
    match workspaces:
        case list():
            patterns = _workspace_patterns(
                workspaces,
                f"package workspaces: {relative}",
            )
        case _NpmWorkspaces():
            patterns = _workspace_patterns(
                workspaces.packages, f"package workspaces.packages: {relative}"
            )
    return WorkspaceEvidence(
        ecosystem="npm",
        path=relative,
        member_patterns=patterns,
        exclude_patterns=(),
    )


def _python_metadata(content: bytes) -> _PythonMetadata:
    raw = parse_toml_object(content)
    project = raw.get("project")
    tool = raw.get("tool")
    name: str | None = None
    if isinstance(project, dict):
        observed = project.get("name")
        name = observed if isinstance(observed, str) else None
    workspace: ConfigValue = None
    if isinstance(tool, dict):
        uv = tool.get("uv")
        if isinstance(uv, dict):
            workspace = uv.get("workspace")
    return _PythonMetadata(name, workspace)


def _python_project(relative: str, metadata: _PythonMetadata) -> ProjectCoordinate:
    return ProjectCoordinate(
        ecosystem="python",
        path=relative,
        name=metadata.name,
        private=None,
        workspace_root=metadata.workspace_root,
    )


def _python_workspace(relative: str, metadata: _PythonMetadata) -> WorkspaceEvidence | None:
    workspace = metadata.workspace
    if workspace is None:
        return None
    if not isinstance(workspace, dict):
        ConfigurationError.fail(f"tool.uv.workspace must be a table: {relative}")
    members = workspace.get("members")
    excludes = workspace.get("exclude", [])
    return WorkspaceEvidence(
        ecosystem="python",
        path=relative,
        member_patterns=_workspace_patterns(members, f"tool.uv.workspace.members: {relative}"),
        exclude_patterns=_workspace_patterns(excludes, f"tool.uv.workspace.exclude: {relative}"),
    )


def _workspace_patterns(value: ParsedValue | list[str], context: str) -> tuple[str, ...]:
    if not isinstance(value, list):
        ConfigurationError.fail(f"{context} must be an array")
    patterns: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item:
            ConfigurationError.fail(f"{context} entries must be non-empty strings")
        if (
            "\\" in item
            or item.startswith("/")
            or re.search(r"[\x00-\x1f\x7f]", item) is not None
            or ".." in Path(item).parts
        ):
            ConfigurationError.fail(f"{context} contains an unsafe pattern")
        if any(token in item for token in ("{", "}", "@(", "+(", "?(", "*(", "!(")):
            ConfigurationError.fail(f"{context} contains unsupported glob syntax")
        patterns.append(item)
    return tuple(patterns)
