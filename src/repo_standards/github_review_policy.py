from __future__ import annotations

import argparse
import base64
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tempfile
import time
import tomllib
from typing import (
    BinaryIO,
    ClassVar,
    Final,
    Literal,
    NamedTuple,
    NewType,
    Protocol,
    TypeGuard,
    final,
)
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener, urlopen

from repo_standards.activation_verification import (
    MAX_ARCHIVE_BYTES,
    VerifiedActivation,
    authenticate_activation,
    policy_at_base,
)
from repo_standards.core._json import parse_json_value
from repo_standards.core.outcome import JSONValue


_COMMENT_MARKER: Final = "<!-- repo-standards-review-policy -->"
_STATUS_CONTEXT: Final = "Review Policy"
_MAX_PAGES: Final = 100
_MAX_ITEMS: Final = 10_000
_PER_PAGE: Final = 100
# The posted "Review Policy" status is the verdict; the run fails only when no
# final status could be posted, so a deliberate block is not also a red run.
_INCOMPLETE_EXIT: Final = 2
_ISSUE_RENDER_LIMIT: Final = 5
_ISSUE_TEXT_LIMIT: Final = 300
# A reconcile run posts its final status a few seconds before the run completes,
# and the merge queue starts a merge group as soon as that status turns green.
_RUN_COMPLETION_TIMEOUT_SECONDS: Final = 300
_RUN_COMPLETION_POLL_SECONDS: Final = 5
_MAX_STACK_DEPTH: Final = 10
_COMMAND_TIMEOUT_SECONDS: Final = 120
_API_TIMEOUT_SECONDS: Final = 30
_TRANSIENT_READ_STATUSES: Final = frozenset({500, 502, 503, 504})
_OBJECT_ID = re.compile(r"[0-9a-f]{40}\Z")
_MERGE_GROUP_REF = re.compile(
    r"refs/heads/gh-readonly-queue/(?P<base_ref>.+)/"
    r"pr-(?P<number>[1-9][0-9]*)-(?P<parent_sha>[0-9a-f]{40})\Z"
)
GitHubUserId = NewType("GitHubUserId", int)
GitHubRepositoryId = NewType("GitHubRepositoryId", int)
PullRequestNumber = NewType("PullRequestNumber", int)
GitHubAppId = NewType("GitHubAppId", int)
type ReviewEvidence = dict[str, str | bool | None]


class MergeGroupPullRequest(NamedTuple):
    base_ref: str
    number: int
    parent_sha: str


@dataclass(frozen=True, slots=True)
class PolicyAccepted:
    kind: ClassVar[Literal["accepted"]] = "accepted"
    passed: ClassVar[Literal[True]] = True
    reason: ClassVar[None] = None


@dataclass(frozen=True, slots=True)
class PolicyRejected:
    # The policy receipt already contains the substantive refusal evidence.
    kind: ClassVar[Literal["policy-rejected"]] = "policy-rejected"
    passed: ClassVar[Literal[False]] = False
    reason: ClassVar[None] = None


type OperationalPolicyReason = Literal[
    "review_optional_lane_disabled",
    "review_optional_fork_blocked",
    "review_optional_bot_author_blocked",
    "review_optional_draft_blocked",
]


@dataclass(frozen=True, slots=True)
class OperationalPolicyRejected:
    kind: ClassVar[Literal["operational-rejected"]] = "operational-rejected"
    passed: ClassVar[Literal[False]] = False
    reason: OperationalPolicyReason


type FinalPolicyDecision = PolicyAccepted | PolicyRejected | OperationalPolicyRejected


@dataclass(frozen=True, slots=True)
class PullRequestCommand:
    kind: ClassVar[Literal["pull-request"]] = "pull-request"
    root: str
    manifest_path: str
    pr_number: PullRequestNumber
    required_check_app_id: GitHubAppId
    review_optional_enabled: bool


@dataclass(frozen=True, slots=True)
class MergeGroupCommand:
    kind: ClassVar[Literal["merge-group"]] = "merge-group"
    root: str
    head_sha: str
    head_ref: str
    policy_workflow_path: str


type ReconciliationCommand = PullRequestCommand | MergeGroupCommand


@final
class Arguments(argparse.Namespace):
    def __init__(self) -> None:
        super().__init__()
        self.root = "."
        self.manifest_path = ".repo-standards/repository.toml"
        self.pr_number: int | None = None
        self.merge_group_head_sha: str | None = None
        self.merge_group_head_ref: str | None = None
        self.required_check_app_id = 15368
        self.policy_workflow_path = ".github/workflows/review-policy.yml"
        self.review_optional_enabled = False


def reconciliation_command(args: Arguments) -> ReconciliationCommand:
    if args.merge_group_head_sha:
        if args.pr_number is not None:
            raise ReconciliationError("pr-number and merge-group-head-sha are mutually exclusive")
        if args.merge_group_head_ref is None:
            raise ReconciliationError("merge-group-head-ref is required in merge-group mode")
        return MergeGroupCommand(
            args.root,
            args.merge_group_head_sha,
            args.merge_group_head_ref,
            args.policy_workflow_path,
        )
    if args.merge_group_head_ref is not None:
        raise ReconciliationError("merge-group-head-ref requires merge-group-head-sha")
    if args.pr_number is None:
        raise ReconciliationError("pr-number is required outside merge-group mode")
    if (
        type(args.pr_number) is not int
        or type(args.required_check_app_id) is not int
        or args.pr_number <= 0
        or args.required_check_app_id <= 0
    ):
        raise ReconciliationError("pull request number and required check app must be positive")
    return PullRequestCommand(
        args.root,
        args.manifest_path,
        PullRequestNumber(args.pr_number),
        GitHubAppId(args.required_check_app_id),
        args.review_optional_enabled,
    )


class ReconciliationError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class PullRequestSnapshot:
    number: PullRequestNumber
    base_sha: str
    head_sha: str
    base_ref: str
    head_ref: str
    body: str
    author: str
    author_id: GitHubUserId
    author_type: str
    head_repository: str
    base_repository_id: GitHubRepositoryId
    head_repository_id: GitHubRepositoryId
    draft: bool
    state: str


@dataclass(frozen=True, slots=True)
class CommandResult:
    returncode: int
    receipt: Mapping[str, JSONValue]
    stdout: str


@dataclass(frozen=True, slots=True)
class CollectedEvidence:
    snapshot: PullRequestSnapshot
    checks: tuple[dict[str, str], ...]
    raw_reviews: tuple[JSONValue, ...]
    reviews: tuple[ReviewEvidence, ...]
    threads_resolved: bool

    def fingerprint(self) -> str:
        snapshot = self.snapshot
        payload = {
            "pull_request": {
                "number": snapshot.number,
                "base_sha": snapshot.base_sha,
                "head_sha": snapshot.head_sha,
                "base_ref": snapshot.base_ref,
                "head_ref": snapshot.head_ref,
                "body": snapshot.body,
                "author": snapshot.author,
                "author_id": snapshot.author_id,
                "author_type": snapshot.author_type,
                "head_repository": snapshot.head_repository,
                "base_repository_id": snapshot.base_repository_id,
                "head_repository_id": snapshot.head_repository_id,
                "draft": snapshot.draft,
                "state": snapshot.state,
            },
            "checks": self.checks,
            "reviews": self.reviews,
            "threads_resolved": self.threads_resolved,
        }
        return json.dumps(payload, sort_keys=True, separators=(",", ":"))


class _NoArtifactRedirect(HTTPRedirectHandler):
    def redirect_request(  # ruff: ignore[no-self-use,too-many-positional-arguments] -- urllib override signature
        self,
        req: Request,
        fp: object,  # sarj-noqa: SARJ528 -- unused urllib callback argument.
        code: int,
        msg: str,
        headers: object,  # sarj-noqa: SARJ528 -- unused urllib callback argument.
        newurl: str,
    ) -> None:
        _rejected_redirect = req, fp, code, msg, headers, newurl


class ArtifactOpener(Protocol):
    def open(self, request: Request, /, *, timeout: float) -> BinaryIO: ...


class GitHubClient:
    def __init__(self, *, token: str, repository: str, api_url: str) -> None:
        if not token:
            raise ReconciliationError("github-token is required")
        if not re.fullmatch(r"[^/]+/[^/]+", repository):
            raise ReconciliationError("GITHUB_REPOSITORY must be owner/name")
        self._token = token
        self.repository = repository
        self.api_url = api_url.rstrip("/")

    def request(
        self,
        method: str,
        path: str,
        *,
        payload: Mapping[str, JSONValue] | None = None,
    ) -> JSONValue:
        url = path if path.startswith("https://") else f"{self.api_url}{path}"
        data = None if payload is None else json.dumps(payload).encode()
        request = Request(
            url,
            data=data,
            method=method,
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {self._token}",
                "User-Agent": "repo-standards-review-policy",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )
        deadline = time.monotonic() + _API_TIMEOUT_SECONDS
        delays = iter((1, 2) if method == "GET" and payload is None else ())
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ReconciliationError(f"GitHub API {method} {path} exceeded its request budget")
            try:
                with urlopen(request, timeout=remaining) as response:  # pyright: ignore[reportAny] -- urllib types the opened response as Any
                    raw: bytes = response.read()  # pyright: ignore[reportAny] -- the HTTP response body is bytes
                break
            except HTTPError as error:
                with error:
                    detail = error.read(1000).decode(errors="replace")
                delay = next(delays, None) if error.code in _TRANSIENT_READ_STATUSES else None
                if delay is not None and time.monotonic() + delay < deadline:
                    time.sleep(delay)
                    continue
                raise ReconciliationError(
                    f"GitHub API {method} {path} returned {error.code}: {detail}"
                ) from error
            except (TimeoutError, URLError) as error:
                raise ReconciliationError(f"GitHub API {method} {path} failed: {error}") from error
        if not raw:
            return None
        try:
            parsed = parse_json_value(raw)
        except ValueError as error:
            raise ReconciliationError(
                f"GitHub API {method} {path} returned invalid JSON"
            ) from error
        return parsed

    def artifact_bytes(self, artifact_id: int) -> bytes:
        if type(artifact_id) is not int or artifact_id <= 0:
            raise ReconciliationError("invalid artifact ID")
        opener = self._artifact_opener()
        request = Request(
            f"{self.api_url}/repos/{self.repository}/actions/artifacts/{artifact_id}/zip",
            headers={
                "Authorization": f"Bearer {self._token}",
                "Accept": "application/vnd.github+json",
            },
        )
        try:  # ruff: ignore[too-many-statements-in-try-clause] -- a single bounded download transaction
            try:
                response = opener.open(request, timeout=_API_TIMEOUT_SECONDS)
            except HTTPError as redirect:
                with redirect:
                    expected_redirect = 302
                    if redirect.code != expected_redirect:
                        raise ReconciliationError("artifact API download failed") from None
                    location = redirect.headers.get("Location", "")
                parsed = urlsplit(location)
                if (
                    parsed.scheme != "https"
                    or not parsed.hostname
                    or parsed.username
                    or parsed.password
                ):
                    raise ReconciliationError("unsafe artifact storage redirect") from None
                # A fresh request intentionally has no Authorization or other API headers.
                response = opener.open(Request(location), timeout=_API_TIMEOUT_SECONDS)
            with response:
                raw: bytes = response.read(MAX_ARCHIVE_BYTES + 1)
            if len(raw) > MAX_ARCHIVE_BYTES:
                raise ReconciliationError("activation artifact exceeds archive budget")
        except HTTPError, URLError, TimeoutError:
            # Never include a signed storage URL or response body in diagnostics.
            raise ReconciliationError("artifact download failed") from None
        else:
            return raw

    @staticmethod
    def _artifact_opener() -> ArtifactOpener:
        return build_opener(_NoArtifactRedirect())

    def rest_pages(self, path: str, *, collection_key: str | None = None) -> list[JSONValue]:
        items: list[JSONValue] = []
        separator = "&" if "?" in path else "?"
        for page in range(1, _MAX_PAGES + 1):
            payload = self.request("GET", f"{path}{separator}per_page=100&page={page}")
            if collection_key is not None:
                batch = _array(
                    _mapping(payload, "GitHub API pagination response").get(collection_key),
                    f"GitHub API pagination response {collection_key!r}",
                )
            else:
                batch = _array(payload, "GitHub API pagination response")
            items.extend(batch)
            if len(items) > _MAX_ITEMS:
                raise ReconciliationError("GitHub API evidence exceeds 10000 items")
            if len(batch) < _PER_PAGE:
                return items
        raise ReconciliationError("GitHub API pagination exceeded 100 pages")

    def graphql(self, query: str, variables: Mapping[str, JSONValue]) -> Mapping[str, JSONValue]:
        payload = _mapping(
            self.request(
                "POST", "/graphql", payload={"query": query, "variables": dict(variables)}
            ),
            "GitHub GraphQL response",
        )
        errors = payload.get("errors")
        if errors:
            raise ReconciliationError(f"GitHub GraphQL returned errors: {errors!r}")
        return _mapping(payload.get("data"), "GitHub GraphQL response data")


def _is_json_object(value: JSONValue) -> TypeGuard[Mapping[str, JSONValue]]:
    return isinstance(value, dict)


def _is_json_array(value: JSONValue) -> TypeGuard[Sequence[JSONValue]]:
    return isinstance(value, list)


def _mapping(value: JSONValue, context: str) -> Mapping[str, JSONValue]:
    if not _is_json_object(value):
        raise ReconciliationError(f"{context} must be an object")
    return value


def _array(value: JSONValue, context: str) -> Sequence[JSONValue]:
    if not _is_json_array(value):
        raise ReconciliationError(f"{context} must be an array")
    return value


def _optional_mapping(value: JSONValue) -> Mapping[str, JSONValue] | None:
    return value if _is_json_object(value) else None


def _optional_array(value: JSONValue) -> Sequence[JSONValue] | None:
    return value if _is_json_array(value) else None


def _string(value: object, context: str) -> str:
    if not isinstance(value, str) or not value:
        raise ReconciliationError(f"{context} must be a non-empty string")
    return value


def _integer(value: object, context: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise ReconciliationError(f"{context} must be a positive integer")
    return value


def pull_request_snapshot(client: GitHubClient, number: int) -> PullRequestSnapshot:
    checked_number = PullRequestNumber(_integer(number, "pull request number"))
    value = _mapping(
        client.request("GET", f"/repos/{client.repository}/pulls/{checked_number}"),
        "pull request",
    )
    base = _mapping(value.get("base"), "pull request base")
    head = _mapping(value.get("head"), "pull request head")
    user = _mapping(value.get("user"), "pull request user")
    head_repo = _mapping(head.get("repo"), "pull request head repository")
    base_repo = _mapping(base.get("repo"), "pull request base repository")
    base_sha = _string(base.get("sha"), "base SHA")
    head_sha = _string(head.get("sha"), "head SHA")
    if _OBJECT_ID.fullmatch(base_sha) is None or _OBJECT_ID.fullmatch(head_sha) is None:
        raise ReconciliationError("pull request revisions must be lowercase 40-character SHAs")
    return PullRequestSnapshot(
        number=checked_number,
        base_sha=base_sha,
        head_sha=head_sha,
        base_ref=_string(base.get("ref"), "base ref"),
        head_ref=_string(head.get("ref"), "head ref"),
        body=_body_text(value.get("body")),
        author=_string(user.get("login"), "pull request author"),
        author_id=GitHubUserId(_integer(user.get("id"), "pull request author id")),
        author_type=_string(user.get("type"), "pull request author type"),
        head_repository=_string(head_repo.get("full_name"), "pull request head repository"),
        base_repository_id=GitHubRepositoryId(_integer(base_repo.get("id"), "base repository id")),
        head_repository_id=GitHubRepositoryId(_integer(head_repo.get("id"), "head repository id")),
        draft=_boolean(value.get("draft"), "pull request draft"),
        state=_string(value.get("state"), "pull request state"),
    )


def _body_text(value: object) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ReconciliationError("pull request body must be a string or null")
    return value


def _boolean(value: object, context: str) -> bool:
    if not isinstance(value, bool):
        raise ReconciliationError(f"{context} must be a boolean")
    return value


def _run_git(root: Path, *arguments: str) -> bytes:
    process = subprocess.run(  # ruff: ignore[subprocess-without-shell-equals-true] - fixed executable and controlled arguments
        ("git", "-C", str(root), *arguments),
        check=False,
        capture_output=True,
        timeout=_COMMAND_TIMEOUT_SECONDS,
    )
    if process.returncode != 0:
        stderr = process.stderr.decode(errors="replace")
        raise ReconciliationError(f"git {' '.join(arguments[:2])} failed: {stderr.strip()}")
    return process.stdout


def ensure_git_objects(root: Path, snapshot: PullRequestSnapshot) -> None:
    missing: list[str] = []
    for revision in (snapshot.base_sha, snapshot.head_sha):
        process = subprocess.run(  # ruff: ignore[subprocess-without-shell-equals-true] - fixed executable and exact provider SHA
            ("git", "-C", str(root), "cat-file", "-e", f"{revision}^{{commit}}"),
            check=False,
            capture_output=True,
            timeout=_COMMAND_TIMEOUT_SECONDS,
        )
        if process.returncode != 0:
            missing.append(revision)
    if missing:
        process = subprocess.run(  # ruff: ignore[subprocess-without-shell-equals-true] - fixed executable and exact provider SHAs
            (
                "git",
                "-C",
                str(root),
                "fetch",
                "--no-tags",
                "--filter=blob:none",
                "origin",
                *missing,
            ),
            check=False,
            capture_output=True,
            text=True,
            timeout=_COMMAND_TIMEOUT_SECONDS,
        )
        if process.returncode != 0:
            raise ReconciliationError(
                f"cannot fetch exact pull request revisions: {process.stderr.strip()}"
            )
    for revision in (snapshot.base_sha, snapshot.head_sha):
        _run_git(root, "cat-file", "-e", f"{revision}^{{commit}}")


type GitCommandRunner = Callable[
    [Sequence[str], Mapping[str, str]], subprocess.CompletedProcess[str]
]


def _run_reviewed_git(
    arguments: Sequence[str], environment: Mapping[str, str]
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # ruff: ignore[subprocess-without-shell-equals-true] - fixed executable and exact provider SHA
        arguments,
        check=False,
        capture_output=True,
        text=True,
        env=environment,
        timeout=_COMMAND_TIMEOUT_SECONDS,
    )


def fetch_reviewed_commits(
    root: Path,
    reviews: Sequence[Mapping[str, str | bool | None]],
    *,
    head_sha: str,
    token: str,
    server_url: str,
    run_git: GitCommandRunner = _run_reviewed_git,
) -> dict[str, str]:
    reviewed = sorted(
        {
            commit_sha
            for review in reviews
            if review.get("state") == "approved"
            and isinstance(commit_sha := review.get("commit_sha"), str)
            and commit_sha != head_sha
        }
    )
    environment = _fetch_environment(token=token, server_url=server_url)
    unavailable: dict[str, str] = {}
    for revision in reviewed:
        reason = _reviewed_commit_failure(root, revision, environment, run_git)
        if reason is not None:
            unavailable[revision] = reason
    return unavailable


def _reviewed_commit_failure(
    root: Path, revision: str, environment: Mapping[str, str], run_git: GitCommandRunner
) -> str | None:
    try:
        present = run_git(
            ("git", "-C", str(root), "cat-file", "-e", f"{revision}^{{commit}}"), environment
        )
        if present.returncode == 0:
            return None
        fetched = run_git(
            ("git", "-C", str(root), "fetch", "--no-tags", "origin", revision), environment
        )
    except subprocess.TimeoutExpired:
        return "git command timed out"
    except OSError:
        return "git command could not start"
    if fetched.returncode == 0:
        return None
    lines = [line for line in fetched.stderr.splitlines() if line.strip()]
    return lines[-1].strip() if lines else "git fetch failed"


def _fetch_environment(*, token: str, server_url: str) -> dict[str, str]:
    environment = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    if not token:
        return environment
    # The checkout persists no credentials, so the token reaches this fetch through the
    # environment and never .git/config. An empty value first clears a header actions/checkout
    # persisted for the same URL, because GitHub rejects two Authorization headers.
    key = f"http.{server_url.rstrip('/')}/.extraheader"
    credential = base64.b64encode(f"x-access-token:{token}".encode()).decode()
    count = int(environment.get("GIT_CONFIG_COUNT", "0"))
    environment |= {
        "GIT_CONFIG_COUNT": str(count + 2),
        f"GIT_CONFIG_KEY_{count}": key,
        f"GIT_CONFIG_VALUE_{count}": "",
        f"GIT_CONFIG_KEY_{count + 1}": key,
        f"GIT_CONFIG_VALUE_{count + 1}": f"AUTHORIZATION: basic {credential}",
    }
    return environment


def trusted_manifest(
    root: Path,
    base_sha: str,
    destination: Path,
    *,
    manifest_path: str = ".repo-standards/repository.toml",
) -> Mapping[str, JSONValue]:
    pure_path = PurePosixPath(manifest_path)
    if (
        not manifest_path
        or pure_path.is_absolute()
        or ".." in pure_path.parts
        or pure_path.as_posix() != manifest_path
    ):
        raise ReconciliationError("manifest-path must be a normalized repository-relative path")
    content = _run_git(root, "show", f"{base_sha}:{manifest_path}")
    try:
        parsed = tomllib.loads(content.decode())
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise ReconciliationError("trusted base manifest is not valid UTF-8 TOML") from error
    destination.write_bytes(content)
    return parsed


def allowlisted_bot_reviewer_logins(manifest: Mapping[str, JSONValue]) -> frozenset[str]:
    pull_request = _mapping(manifest.get("pull_request"), "manifest pull_request")
    policy = _mapping(pull_request.get("review_policy"), "manifest pull_request.review_policy")
    raw = _optional_array(policy.get("allowlisted_bot_reviewers", []))
    logins = tuple(
        item.casefold()
        for item in raw or ()
        if isinstance(item, str) and item.casefold().endswith("[bot]")
    )
    if raw is None or len(logins) != len(raw):
        raise ReconciliationError(
            "trusted review policy allowlisted_bot_reviewers must be an array of bot logins"
        )
    return frozenset(logins)


def _is_bot(user_type: str, login: str) -> bool:
    return user_type.casefold() == "bot" or login.casefold().endswith("[bot]")


def _is_allowlisted_bot_reviewer(user_type: str, login: str, trusted: frozenset[str]) -> bool:
    return user_type == "Bot" and login.casefold() in trusted


def required_check_names(manifest: Mapping[str, JSONValue]) -> tuple[str, ...]:
    pull_request = _mapping(manifest.get("pull_request"), "manifest pull_request")
    policy = _mapping(pull_request.get("review_policy"), "manifest pull_request.review_policy")
    raw = _optional_array(policy.get("required_checks")) or ()
    names = tuple(item for item in raw if isinstance(item, str) and item)
    if not names or len(names) != len(raw):
        raise ReconciliationError("trusted review policy required_checks must be a non-empty array")
    if len(names) != len(set(names)):
        raise ReconciliationError("trusted review policy required_checks must be unique")
    return names


def check_conclusion(check: Mapping[str, JSONValue]) -> str:
    if check.get("status") != "completed":
        return "pending"
    conclusion = check.get("conclusion")
    known = {
        "success",
        "neutral",
        "skipped",
        "failure",
        "cancelled",
        "timed_out",
        "action_required",
    }
    return conclusion if isinstance(conclusion, str) and conclusion in known else "failure"


def collect_required_checks(
    client: GitHubClient,
    *,
    head_sha: str,
    names: Sequence[str],
    required_app_id: int,
) -> tuple[dict[str, str], ...]:
    encoded_sha = urlencode({"ref": head_sha})[4:]
    query = {"filter": "all"}
    if len(names) == 1:
        query["check_name"] = names[0]
    runs = client.rest_pages(
        f"/repos/{client.repository}/commits/{encoded_sha}/check-runs?{urlencode(query)}",
        collection_key="check_runs",
    )
    result: list[dict[str, str]] = []
    for name in names:
        candidates: list[Mapping[str, JSONValue]] = []
        for raw in runs:
            check = _mapping(raw, "check run")
            if check.get("name") != name:
                continue
            app = _mapping(check.get("app"), "configured check run app")
            if app.get("id") == required_app_id:
                candidates.append(check)
        if not candidates:
            result.append({"name": name, "conclusion": "missing", "head_sha": head_sha})
            continue
        latest = max(
            candidates, key=lambda item: _integer(item.get("id"), "configured check run id")
        )
        actual_head_sha = _string(latest.get("head_sha"), "configured check run head SHA")
        if actual_head_sha != head_sha:
            raise ReconciliationError(f"configured check {name!r} reported a different head SHA")
        _actions_run_id(
            _string(latest.get("details_url"), "configured check run details URL"),
            repository=client.repository,
        )
        result.append(
            {
                "name": name,
                "conclusion": check_conclusion(latest),
                "head_sha": actual_head_sha,
            }
        )
    return tuple(result)


def _actions_run_id(target_url: str, *, repository: str) -> int:
    server_url = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
    expected = urlsplit(server_url)
    observed = urlsplit(target_url)
    prefix = f"/{repository}/actions/runs/"
    if (
        observed.scheme != expected.scheme
        or observed.netloc != expected.netloc
        or not observed.path.startswith(prefix)
    ):
        raise ReconciliationError("workflow evidence does not point to this repository's Actions")
    run_id = observed.path.removeprefix(prefix).split("/", 1)[0]
    if not run_id.isdigit() or int(run_id) <= 0:
        raise ReconciliationError("workflow evidence has an invalid Actions run ID")
    return int(run_id)


def eligible_reviewer_ids(
    client: GitHubClient,
    reviews: Sequence[JSONValue],
    *,
    author_id: int,
    allowlisted_bot_reviewers: frozenset[str] = frozenset(),
) -> frozenset[int]:
    actors: dict[int, str] = {}
    allowlisted_bot_ids: set[int] = set()
    for raw in reviews:
        review = _mapping(raw, "review")
        state = review.get("state")
        if not isinstance(state, str) or state.casefold() not in {
            "approved",
            "changes_requested",
            "dismissed",
        }:
            continue
        user = _mapping(review.get("user"), "review user")
        login = _string(user.get("login"), "review user login")
        user_id = _integer(user.get("id"), "review user id")
        user_type = _string(user.get("type"), "review user type")
        allowlisted_bot = _is_allowlisted_bot_reviewer(user_type, login, allowlisted_bot_reviewers)
        if user_id == author_id or (_is_bot(user_type, login) and not allowlisted_bot):
            continue
        existing = actors.get(user_id)
        if existing is not None and existing.casefold() != login.casefold():
            raise ReconciliationError("one reviewer ID was returned with multiple logins")
        actors[user_id] = login
        if allowlisted_bot:
            allowlisted_bot_ids.add(user_id)

    return frozenset(
        user_id
        for user_id, login in actors.items()
        if user_id in allowlisted_bot_ids or _can_write(client, user_id=user_id, login=login)
    )


def _can_write(client: GitHubClient, *, user_id: int, login: str) -> bool:
    encoded_login = quote(login, safe="")
    permission = _mapping(
        client.request(
            "GET",
            f"/repos/{client.repository}/collaborators/{encoded_login}/permission",
        ),
        "collaborator permission",
    )
    resolved_user = _mapping(permission.get("user"), "collaborator permission user")
    if _integer(resolved_user.get("id"), "collaborator permission user id") != user_id:
        raise ReconciliationError("collaborator permission resolved a different user ID")
    base_permission = permission.get("permission")
    role_name = permission.get("role_name")
    return base_permission in {"write", "admin"} or role_name in {"write", "maintain", "admin"}


def latest_human_reviews(
    reviews: Sequence[JSONValue],
    *,
    author_id: int,
    eligible_ids: frozenset[int],
    allowlisted_bot_reviewers: frozenset[str] = frozenset(),
) -> tuple[ReviewEvidence, ...]:
    latest: dict[int, tuple[tuple[str, int], ReviewEvidence]] = {}
    for raw in reviews:
        review = _mapping(raw, "review")
        user = _mapping(review.get("user"), "review user")
        login = _string(user.get("login"), "review user login")
        user_id = _integer(user.get("id"), "review user id")
        user_type = _string(user.get("type"), "review user type")
        reviewer_is_bot = _is_bot(user_type, login)
        if (
            user_id == author_id
            or user_id not in eligible_ids
            or (
                reviewer_is_bot
                and not _is_allowlisted_bot_reviewer(user_type, login, allowlisted_bot_reviewers)
            )
        ):
            continue
        state_value = review.get("state")
        if not isinstance(state_value, str):
            raise ReconciliationError("review state must be a string")
        state = state_value.casefold()
        if state not in {"approved", "changes_requested", "dismissed"}:
            continue
        submitted = review.get("submitted_at")
        submitted_key = submitted if isinstance(submitted, str) else ""
        review_id = review.get("id")
        if not isinstance(review_id, int):
            raise ReconciliationError("review id must be an integer")
        commit_sha = _review_commit_sha(review.get("commit_id"))
        value: ReviewEvidence = {
            "reviewer": f"{user_id}:{login}",
            "state": state,
            "commit_sha": commit_sha,
            "reviewer_is_bot": reviewer_is_bot,
        }
        key = user_id
        ordering = (submitted_key, review_id)
        if key not in latest or ordering > latest[key][0]:
            latest[key] = (ordering, value)
    return tuple(latest[key][1] for key in sorted(latest))


def _review_commit_sha(value: JSONValue) -> str | None:
    if value is not None and (not isinstance(value, str) or _OBJECT_ID.fullmatch(value) is None):
        raise ReconciliationError("review commit_id must be an exact SHA or null")
    return value


def collect_threads_resolved(client: GitHubClient, number: int) -> bool:
    owner, name = client.repository.split("/", 1)
    query = """
      query($owner:String!,$name:String!,$number:Int!,$after:String) {
        repository(owner:$owner,name:$name) {
          pullRequest(number:$number) {
            reviewThreads(first:100,after:$after) {
              nodes { isResolved }
              pageInfo { hasNextPage endCursor }
            }
          }
        }
      }
    """
    cursor: str | None = None
    resolved = True
    count = 0
    for _page in range(_MAX_PAGES):
        data = client.graphql(
            query,
            {"owner": owner, "name": name, "number": number, "after": cursor},
        )
        repository = _mapping(data.get("repository"), "GraphQL repository")
        pull_request = _mapping(repository.get("pullRequest"), "GraphQL pull request")
        threads = _mapping(pull_request.get("reviewThreads"), "GraphQL review threads")
        nodes = _array(threads.get("nodes"), "GraphQL review thread nodes")
        for raw in nodes:
            node = _mapping(raw, "GraphQL review thread")
            if not isinstance(node.get("isResolved"), bool):
                raise ReconciliationError("GraphQL review thread resolution must be boolean")
            resolved = resolved and bool(node["isResolved"])
        count += len(nodes)
        if count > _MAX_ITEMS:
            raise ReconciliationError("review thread evidence exceeds 10000 items")
        page_info = _mapping(threads.get("pageInfo"), "GraphQL review thread pageInfo")
        has_next = page_info.get("hasNextPage")
        if not isinstance(has_next, bool):
            raise ReconciliationError("GraphQL hasNextPage must be boolean")
        if not has_next:
            return resolved
        cursor_value = page_info.get("endCursor")
        cursor = _string(cursor_value, "GraphQL endCursor")
    raise ReconciliationError("review thread pagination exceeded 100 pages")


def collect_evidence(
    client: GitHubClient,
    *,
    number: int,
    check_names: Sequence[str],
    required_check_app_id: int,
    allowlisted_bot_reviewers: frozenset[str],
) -> CollectedEvidence:
    snapshot = pull_request_snapshot(client, number)
    checks = collect_required_checks(
        client,
        head_sha=snapshot.head_sha,
        names=check_names,
        required_app_id=required_check_app_id,
    )
    raw_reviews = tuple(client.rest_pages(f"/repos/{client.repository}/pulls/{number}/reviews"))
    eligible_ids = eligible_reviewer_ids(
        client,
        raw_reviews,
        author_id=snapshot.author_id,
        allowlisted_bot_reviewers=allowlisted_bot_reviewers,
    )
    reviews = latest_human_reviews(
        raw_reviews,
        author_id=snapshot.author_id,
        eligible_ids=eligible_ids,
        allowlisted_bot_reviewers=allowlisted_bot_reviewers,
    )
    return CollectedEvidence(
        snapshot=snapshot,
        checks=checks,
        raw_reviews=raw_reviews,
        reviews=reviews,
        threads_resolved=collect_threads_resolved(client, number),
    )


def require_unchanged_evidence(
    expected: CollectedEvidence,
    observed: CollectedEvidence,
    *,
    phase: str,
) -> None:
    if observed.fingerprint() != expected.fingerprint():
        raise ReconciliationError(f"pull request evidence changed {phase}; retry reconciliation")


def run_policy_cli(
    root: Path,
    *,
    base_sha: str,
    head_sha: str,
    evidence_path: Path,
    manifest_path: Path,
    project_root: Path,
) -> CommandResult:
    process = subprocess.run(  # ruff: ignore[subprocess-without-shell-equals-true] - fixed uv invocation and exact evidence paths
        (
            "uv",
            "run",
            "--project",
            str(project_root),
            "--no-sync",
            "repo-standards",
            "pull-request",
            "review-policy",
            str(root),
            "--base",
            base_sha,
            "--head",
            head_sha,
            "--evidence",
            str(evidence_path),
            "--manifest",
            str(manifest_path),
        ),
        check=False,
        capture_output=True,
        text=True,
        timeout=_COMMAND_TIMEOUT_SECONDS,
    )
    try:
        receipt = parse_json_value(process.stdout.encode())
    except ValueError as error:
        raise ReconciliationError(
            f"review policy CLI returned invalid JSON (exit {process.returncode}): "
            f"{process.stderr[:1000]}"
        ) from error
    if not _is_json_object(receipt) or process.returncode not in {0, 1, 2}:
        raise ReconciliationError(
            f"review policy CLI failed unexpectedly with exit {process.returncode}: "
            f"{process.stderr[:1000]}"
        )
    return CommandResult(process.returncode, receipt, process.stdout)


def _summary(receipt: Mapping[str, JSONValue]) -> Mapping[str, JSONValue]:
    return _mapping(receipt.get("summary"), "review policy receipt summary")


def render_comment(
    receipt: Mapping[str, JSONValue],
    *,
    final_passed: bool,
    lane_enabled: bool,
    operational_reason: str | None,
    unavailable: Mapping[str, str],
) -> str:
    summary = _summary(receipt)
    size = _mapping(receipt.get("size"), "review policy receipt size")
    tier = summary.get("tier", "?")
    reasons = _optional_array(summary.get("reasons"))
    reason_items = ["unknown"] if reasons is None else [str(item) for item in reasons]
    if operational_reason is not None:
        reason_items.append(operational_reason)
    reason_text = ", ".join(reason_items)
    missing = ", ".join(
        str(item) for item in _optional_array(summary.get("missing_body_sections")) or ()
    )
    missing_line = f"- Incomplete body sections: `{missing}`\n" if missing else ""
    lane = "enabled" if lane_enabled else "disabled"
    earlier = receipt.get("earlier_approvals")
    earlier_lines = "".join(
        _earlier_approval_line(_mapping(item, "earlier approval"), unavailable)
        for item in _optional_array(earlier) or ()
    )
    return (
        f"{_COMMENT_MARKER}\n"
        "### Review policy\n\n"
        f"- Decision: **{'pass' if final_passed else 'blocked'}**\n"
        f"- Tier: **{tier}** human review(s) required\n"
        f"{_approvals_line(summary)}"
        f"- Counted size: **{size.get('counted_lines', '?')}** lines "
        f"({size.get('excluded_lines', '?')} excluded)\n"
        f"{earlier_lines}"
        f"- Migration: **{'yes' if summary.get('touches_migration') else 'no'}**\n"
        f"- Domain: **{'yes' if summary.get('touches_domain') else 'no'}**\n"
        f"{_description_line(summary, receipt)}"
        f"- Review-optional lane: **{lane}**\n"
        f"- Reasons: `{reason_text}`\n"
        f"{missing_line}\n"
        f"Evaluated head `{_evaluated_head(receipt)}`.\n"
    )


def _description_line(summary: Mapping[str, JSONValue], receipt: Mapping[str, JSONValue]) -> str:
    description = _optional_mapping(summary.get("description"))
    policy = _optional_mapping(receipt.get("policy")) or {}
    if description is None:
        if "maximum_body_characters" in policy:
            return (
                f"- Description: **{summary.get('body_characters', '?')}/"
                f"{policy['maximum_body_characters']}** total characters\n"
            )
        return f"- Description: **{summary.get('body_characters', '?')}** characters\n"
    line = (
        f"- Description: **{description.get('prose_characters', '?')}/"
        f"{policy.get('maximum_prose_characters', '?')}** prose characters; "
        f"**{summary.get('body_characters', '?')}/"
        f"{policy.get('maximum_body_characters', '?')}** total; "
        f"**{description.get('code_examples', '?')}** code examples\n"
    )
    if description.get("invalid_code_examples"):
        line += "  Use nonempty, closed code fences with a language tag.\n"
    return line


def _approvals_line(summary: Mapping[str, JSONValue]) -> str:
    human_approvals = summary.get("current_human_approvals", "?")
    line = f"- Approvals: **{human_approvals}** current human approval(s)"
    bots = _optional_array(summary.get("allowlisted_bot_approvers"))
    if bots:
        names = ", ".join(f"`{str(bot).rpartition(':')[2]}`" for bot in bots)
        line += f", **{len(bots)}** allowlisted bot approval(s) ({names})"
    return f"{line}\n"


def _earlier_approval_line(
    approval: Mapping[str, JSONValue], unavailable: Mapping[str, str]
) -> str:
    reviewer = str(approval.get("reviewer", "unknown")).rpartition(":")[2]
    commit_sha = str(approval.get("commit_sha", ""))
    commit = commit_sha[:12]
    lines = approval.get("counted_lines_since_review")
    reason = unavailable.get(commit_sha)
    if reason is not None:
        measured = f"approved commit unavailable (`{reason}`)"
    elif lines is None:
        measured = "not measurable"
    else:
        measured = f"{lines} counted lines since"
    kind = "allowlisted bot approval" if approval.get("allowlisted_bot") is True else "approval"
    return f"- Earlier {kind} by @{reviewer} on `{commit}`: {measured}\n"


def _evaluated_head(receipt: Mapping[str, JSONValue]) -> JSONValue:
    provenance = _optional_mapping(receipt.get("provenance"))
    return "unknown" if provenance is None else provenance.get("evaluated_head", "unknown")


def render_incomplete_comment(receipt: Mapping[str, JSONValue]) -> str:
    issues = _optional_array(receipt.get("execution_issues")) or ()
    shown = "".join(_incomplete_issue_line(item) for item in issues[:_ISSUE_RENDER_LIMIT])
    hidden = len(issues) - _ISSUE_RENDER_LIMIT
    more = f"  - {hidden} more in the retained receipt\n" if hidden > 0 else ""
    return (
        f"{_COMMENT_MARKER}\n"
        "### Review policy\n\n"
        "- Decision: **incomplete**\n"
        "- The evidence transaction failed closed.\n"
        f"- Receipt issues: **{len(issues)}**\n"
        f"{shown}{more}"
    )


def _incomplete_issue_line(issue: JSONValue) -> str:
    fields = _optional_mapping(issue) or {}
    code = _issue_text(fields.get("code", "unknown"))
    phase = _issue_text(fields.get("phase", "unknown"))
    message = _issue_text(fields.get("message", ""))
    return f"  - `{code}` ({phase}): `{message}`\n"


def _issue_text(value: JSONValue) -> str:
    text = " ".join(str(value).replace("`", "'").split())
    if len(text) > _ISSUE_TEXT_LIMIT:
        return text[: _ISSUE_TEXT_LIMIT - 3] + "..."
    return text


def upsert_comment(client: GitHubClient, number: int, body: str) -> None:
    comments = client.rest_pages(f"/repos/{client.repository}/issues/{number}/comments")
    matching = [
        comment
        for comment in map(_optional_mapping, comments)
        if comment is not None and _COMMENT_MARKER in str(comment.get("body", ""))
    ]
    if len(matching) > 1:
        raise ReconciliationError("multiple review-policy marker comments exist")
    if matching:
        comment_id = matching[0].get("id")
        if not isinstance(comment_id, int):
            raise ReconciliationError("review-policy comment id must be an integer")
        client.request(
            "PATCH",
            f"/repos/{client.repository}/issues/comments/{comment_id}",
            payload={"body": body},
        )
    else:
        client.request(
            "POST",
            f"/repos/{client.repository}/issues/{number}/comments",
            payload={"body": body},
        )


def post_status(
    client: GitHubClient,
    *,
    head_sha: str,
    state: Literal["pending", "success", "failure", "error"],
    description: str,
    target_url: str | None,
) -> None:
    if state not in {"pending", "success", "failure", "error"}:
        raise ReconciliationError("invalid commit status request")
    payload: dict[str, JSONValue] = {
        "state": state,
        "context": _STATUS_CONTEXT,
        "description": description[:140],
    }
    if target_url:
        payload["target_url"] = target_url
    client.request(
        "POST",
        f"/repos/{client.repository}/statuses/{head_sha}",
        payload=payload,
    )


def review_policy_status_passed(
    client: GitHubClient,
    statuses: Sequence[JSONValue],
    *,
    head_sha: str,
    workflow_path: str,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> bool:
    latest = _latest_review_policy_status(statuses)
    if latest is None:
        return False
    creator = _mapping(latest.get("creator"), "commit status creator")
    if not (
        latest.get("state") == "success"
        and creator.get("login") == "github-actions[bot]"
        and creator.get("type") == "Bot"
    ):
        return False
    run_id = _actions_run_id(
        _string(latest.get("target_url"), "review policy status target URL"),
        repository=client.repository,
    )
    run = _completed_run(client, run_id, clock=clock, sleep=sleep)
    run_path = _string(run.get("path"), "review policy workflow path").split("@", 1)[0]
    if not (
        run_path == workflow_path
        and run.get("status") == "completed"
        and run.get("conclusion") == "success"
        and run.get("event")
        in {"pull_request_target", "workflow_run", "schedule", "workflow_dispatch"}
    ):
        return False
    # Another reconciliation may supersede this receipt while its Actions run finishes.
    refreshed = _latest_review_policy_status(
        client.rest_pages(f"/repos/{client.repository}/commits/{head_sha}/statuses")
    )
    return refreshed is not None and refreshed.get("id") == latest.get("id")


def _latest_review_policy_status(statuses: Sequence[JSONValue]) -> Mapping[str, JSONValue] | None:
    matching: list[Mapping[str, JSONValue]] = []
    for raw in statuses:
        status = _mapping(raw, "commit status")
        # The statuses endpoint is scoped to the exact commit; its items omit "sha".
        if status.get("context") == _STATUS_CONTEXT:
            matching.append(status)
    if not matching:
        return None
    return max(matching, key=lambda item: _integer(item.get("id"), "commit status id"))


def _completed_run(
    client: GitHubClient,
    run_id: int,
    *,
    clock: Callable[[], float],
    sleep: Callable[[float], None],
) -> Mapping[str, JSONValue]:
    deadline = clock() + _RUN_COMPLETION_TIMEOUT_SECONDS
    while True:
        run = _mapping(
            client.request("GET", f"/repos/{client.repository}/actions/runs/{run_id}"),
            "review policy workflow run",
        )
        if run.get("status") == "completed" or clock() >= deadline:
            return run
        sleep(_RUN_COMPLETION_POLL_SECONDS)


def merge_group_pull_request(head_ref: str) -> MergeGroupPullRequest:
    match = _MERGE_GROUP_REF.fullmatch(head_ref)
    if match is None:
        raise ReconciliationError("merge-group-head-ref must be an exact merge-queue ref")
    return MergeGroupPullRequest(
        match.group("base_ref"),
        int(match.group("number")),
        match.group("parent_sha"),
    )


def merge_queue_head_sha(client: GitHubClient, number: int) -> str:
    owner, repository = client.repository.split("/", 1)
    data = client.graphql(
        """query($owner: String!, $repository: String!, $number: Int!) {
          repository(owner: $owner, name: $repository) {
            pullRequest(number: $number) {
              mergeQueueEntry { headCommit { oid } }
            }
          }
        }""",
        {"owner": owner, "repository": repository, "number": number},
    )
    repo = _mapping(data.get("repository"), "merge queue repository")
    pull_request = _mapping(repo.get("pullRequest"), "merge queue pull request")
    entry = _mapping(pull_request.get("mergeQueueEntry"), "merge queue entry")
    head_commit = _mapping(entry.get("headCommit"), "merge queue head commit")
    sha = _string(head_commit.get("oid"), "merge queue head SHA")
    if _OBJECT_ID.fullmatch(sha) is None:
        raise ReconciliationError("merge queue head SHA must be an exact lowercase SHA")
    return sha


def queued_pull_request_at(
    client: GitHubClient,
    *,
    base_ref: str,
    sha: str,
) -> MergeGroupPullRequest | None:
    refs = client.request(
        "GET",
        f"/repos/{client.repository}/git/matching-refs/heads/gh-readonly-queue/{quote(base_ref)}/",
    )
    matches: list[MergeGroupPullRequest] = []
    for raw in _array(refs, "merge queue refs response"):
        ref = _mapping(raw, "merge queue ref")
        target = _mapping(ref.get("object"), "merge queue ref object")
        if target.get("sha") != sha:
            continue
        entry = merge_group_pull_request(_string(ref.get("ref"), "merge queue ref name"))
        if entry.base_ref == base_ref:
            matches.append(entry)
    if len(matches) > 1:
        raise ReconciliationError(f"more than one merge queue entry builds {sha}")
    return matches[0] if matches else None


def queued_stack_block_reason(  # ruff: ignore[too-many-return-statements] - each refusal names one stack invariant
    client: GitHubClient,
    snapshot: PullRequestSnapshot,
    *,
    base_ref: str,
    queue_parent_sha: str,
    workflow_path: str,
) -> str | None:
    child = snapshot
    parent_sha = queue_parent_sha
    for _ in range(_MAX_STACK_DEPTH):
        if child.base_ref == base_ref:
            return None
        entry = queued_pull_request_at(client, base_ref=base_ref, sha=parent_sha)
        if entry is None:
            return f"its base pull request is not queued directly below #{child.number}"
        parent = pull_request_snapshot(client, entry.number)
        if parent.state != "open":
            return f"base pull request #{parent.number} is not open"
        if (
            parent.head_ref != child.base_ref
            or parent.head_repository_id != child.base_repository_id
        ):
            return f"#{child.number} does not target the head branch of queued #{parent.number}"
        if merge_queue_head_sha(client, parent.number) != parent_sha:
            raise ReconciliationError(
                f"stacked base pull request {parent.number} queue entry changed during reconciliation"
            )
        if not _contains_commit(client, head=child.head_sha, ancestor=parent.head_sha):
            return f"#{child.number} does not contain the head of #{parent.number}; rebase it"
        statuses = client.rest_pages(
            f"/repos/{client.repository}/commits/{parent.head_sha}/statuses"
        )
        if not review_policy_status_passed(
            client, statuses, head_sha=parent.head_sha, workflow_path=workflow_path
        ):
            return f"base pull request #{parent.number} has no passing review policy receipt"
        child, parent_sha = parent, entry.parent_sha
    return f"pull request stack is deeper than {_MAX_STACK_DEPTH}"


def _contains_commit(client: GitHubClient, *, head: str, ancestor: str) -> bool:
    comparison = _mapping(
        client.request("GET", f"/repos/{client.repository}/compare/{ancestor}...{head}"),
        "commit comparison",
    )
    behind_by = comparison.get("behind_by")
    if not isinstance(behind_by, int) or isinstance(behind_by, bool) or behind_by < 0:
        raise ReconciliationError("commit comparison behind_by must be a non-negative integer")
    return behind_by == 0


def reconcile_merge_group(  # ruff: ignore[too-many-branches] -- merge queue validation stays linear
    *,
    client: GitHubClient,
    head_sha: str,
    head_ref: str,
    workflow_path: str,
) -> int:
    if _OBJECT_ID.fullmatch(head_sha) is None:
        raise ReconciliationError("merge-group-head-sha must be an exact lowercase SHA")
    base_ref, number, queue_parent_sha = merge_group_pull_request(head_ref)
    commit = _mapping(
        client.request("GET", f"/repos/{client.repository}/commits/{head_sha}"),
        "merge group commit",
    )
    if commit.get("sha") != head_sha:
        raise ReconciliationError("merge group commit lookup returned a different SHA")
    parents = _array(commit.get("parents"), "merge group commit parents")
    if not parents:
        raise ReconciliationError("merge group commit must have at least one parent")
    parent_shas = {
        _string(_mapping(parent, "merge group parent").get("sha"), "merge group parent SHA")
        for parent in parents
    }
    if queue_parent_sha not in parent_shas:
        raise ReconciliationError("merge-group-head-ref parent does not match the merge group")
    post_status(
        client,
        head_sha=head_sha,
        state="pending",
        description=f"Checking pull request {number} review policy receipt",
        target_url=_workflow_url(),
    )
    snapshot = pull_request_snapshot(client, number)
    if snapshot.state != "open":
        raise ReconciliationError(f"merge-group pull request {number} is not open")
    if merge_queue_head_sha(client, number) != head_sha:
        raise ReconciliationError(
            f"pull request {number} queue entry changed during reconciliation"
        )
    stack_block = queued_stack_block_reason(
        client,
        snapshot,
        base_ref=base_ref,
        queue_parent_sha=queue_parent_sha,
        workflow_path=workflow_path,
    )
    statuses = client.rest_pages(f"/repos/{client.repository}/commits/{snapshot.head_sha}/statuses")
    passed = stack_block is None and review_policy_status_passed(
        client,
        statuses,
        head_sha=snapshot.head_sha,
        workflow_path=workflow_path,
    )
    latest_policy = _latest_review_policy_status(statuses)
    latest_description = latest_policy.get("description") if latest_policy is not None else None
    if (
        passed
        and isinstance(latest_description, str)
        and latest_description.startswith("Verified activation:")
    ):
        proof = authenticate_activation(
            client,
            policy=policy_at_base(client, snapshot.base_sha),
            number=number,
            base_sha=snapshot.base_sha,
            head_sha=snapshot.head_sha,
        )
        passed = proof is not None
    refreshed = pull_request_snapshot(client, snapshot.number)
    if refreshed != snapshot:
        raise ReconciliationError(
            f"pull request {snapshot.number} changed during merge-group reconciliation"
        )
    if merge_queue_head_sha(client, number) != head_sha:
        raise ReconciliationError(
            f"pull request {number} queue entry changed during reconciliation"
        )
    refreshed_commit = _mapping(
        client.request("GET", f"/repos/{client.repository}/commits/{head_sha}"),
        "refreshed merge group commit",
    )
    if refreshed_commit.get("sha") != head_sha:
        raise ReconciliationError("merge group changed during reconciliation")
    if stack_block is not None:
        description = f"Pull request {number} blocked: {stack_block}"
    elif passed:
        description = f"Pull request {number} review policy receipt passed"
    else:
        description = f"Pull request {number} review policy receipt blocked"
    post_status(
        client,
        head_sha=head_sha,
        state="success" if passed else "failure",
        description=description,
        target_url=_workflow_url(),
    )
    _write_output("receipt-path", "")
    _write_output("tier", "merge-group")
    _write_output("merge-ready", str(passed).lower())
    return 0


def _write_output(name: str, value: str) -> None:
    path = os.environ.get("GITHUB_OUTPUT")
    if path:
        with Path(path).open("a", encoding="utf-8") as output:
            output.write(f"{name}={value}\n")


def _workflow_url() -> str | None:
    server = os.environ.get("GITHUB_SERVER_URL")
    repository = os.environ.get("GITHUB_REPOSITORY")
    run_id = os.environ.get("GITHUB_RUN_ID")
    if server and repository and run_id:
        return f"{server}/{repository}/actions/runs/{run_id}"
    return None


def final_policy_decision(  # ruff: ignore[too-many-return-statements] -- explicit fail-closed decisions
    *,
    policy_passed: bool,
    tier: JSONValue,
    lane_enabled: bool,
    same_repository: bool,
    author_is_bot: bool,
    draft: bool,
    transition_exempt: bool = False,
    verified_activation: VerifiedActivation | None = None,
) -> FinalPolicyDecision:
    if policy_passed and (type(tier) is not int or tier not in {0, 1, 2}):
        raise ReconciliationError("accepted policy requires valid tier evidence")
    if verified_activation is not None and same_repository and not draft:
        return PolicyAccepted() if policy_passed else PolicyRejected()
    if not policy_passed or tier != 0 or (transition_exempt and same_repository and not draft):
        return PolicyAccepted() if policy_passed else PolicyRejected()
    if not lane_enabled:
        return OperationalPolicyRejected("review_optional_lane_disabled")
    if not same_repository:
        return OperationalPolicyRejected("review_optional_fork_blocked")
    if author_is_bot:
        return OperationalPolicyRejected("review_optional_bot_author_blocked")
    if draft:
        return OperationalPolicyRejected("review_optional_draft_blocked")
    return PolicyAccepted()


def reconcile(args: ReconciliationCommand) -> int:  # ruff: ignore[too-many-statements] - orchestration stays linear and auditable
    root = Path(args.root).resolve(strict=True)
    repository = os.environ.get("GITHUB_REPOSITORY", "")
    api_url = os.environ.get("GITHUB_API_URL", "https://api.github.com")
    github_token = os.environ.get("GITHUB_TOKEN", "")
    client = GitHubClient(token=github_token, repository=repository, api_url=api_url)
    if isinstance(args, MergeGroupCommand):
        return reconcile_merge_group(
            client=client,
            head_sha=args.head_sha,
            head_ref=args.head_ref,
            workflow_path=args.policy_workflow_path,
        )
    snapshot = pull_request_snapshot(client, args.pr_number)
    if snapshot.state != "open":
        raise ReconciliationError("review policy only evaluates open pull requests")
    post_status(
        client,
        head_sha=snapshot.head_sha,
        state="pending",
        description="Review policy reconciliation in progress",
        target_url=_workflow_url(),
    )
    author_is_bot = _is_bot(snapshot.author_type, snapshot.author)
    ensure_git_objects(root, snapshot)

    with tempfile.TemporaryDirectory(prefix="repo-standards-review-policy-") as raw_temp:
        temporary = Path(raw_temp)
        manifest_path = temporary / "repository.toml"
        manifest = trusted_manifest(
            root,
            snapshot.base_sha,
            manifest_path,
            manifest_path=args.manifest_path,
        )
        check_names = required_check_names(manifest)
        allowlisted_bot_reviewers = allowlisted_bot_reviewer_logins(manifest)
        collected = collect_evidence(
            client,
            number=args.pr_number,
            check_names=check_names,
            required_check_app_id=args.required_check_app_id,
            allowlisted_bot_reviewers=allowlisted_bot_reviewers,
        )
        if collected.snapshot != snapshot:
            raise ReconciliationError("pull request changed before evidence collection completed")
        unavailable = fetch_reviewed_commits(
            root,
            collected.reviews,
            head_sha=snapshot.head_sha,
            token=github_token,
            server_url=os.environ.get("GITHUB_SERVER_URL", "https://github.com"),
        )
        evidence = {
            "schema_version": 1,
            "pr_number": args.pr_number,
            "evaluated_head_sha": snapshot.head_sha,
            "current_head_sha": snapshot.head_sha,
            "base_ref": snapshot.base_ref,
            "head_ref": snapshot.head_ref,
            "base_repository_id": snapshot.base_repository_id,
            "head_repository_id": snapshot.head_repository_id,
            "is_draft": snapshot.draft,
            "author_is_bot": author_is_bot,
            "author_login": snapshot.author,
            "required_checks_complete": True,
            "required_checks": collected.checks,
            "reviews_complete": True,
            "latest_human_reviews": collected.reviews,
            "threads_complete": True,
            "threads_resolved": collected.threads_resolved,
            "body": snapshot.body,
        }
        evidence_path = temporary / "evidence.json"
        evidence_path.write_text(
            json.dumps(evidence, sort_keys=True, separators=(",", ":")) + "\n",
            encoding="utf-8",
        )
        project_root = Path(__file__).resolve().parents[2]
        command = run_policy_cli(
            root,
            base_sha=snapshot.base_sha,
            head_sha=snapshot.head_sha,
            evidence_path=evidence_path,
            manifest_path=manifest_path,
            project_root=project_root,
        )
        receipt = command.receipt
        receipt_path = Path(os.environ.get("RUNNER_TEMP", raw_temp)) / (
            f"repo-standards-review-policy-pr-{args.pr_number}.json"
        )
        receipt_path.write_text(command.stdout, encoding="utf-8")

    if command.returncode == _INCOMPLETE_EXIT:
        comment = render_incomplete_comment(receipt)
        upsert_comment(client, args.pr_number, comment)
        _write_step_summary(comment)
        refreshed = pull_request_snapshot(client, args.pr_number)
        if refreshed.head_sha != snapshot.head_sha:
            raise ReconciliationError(
                "pull request head changed during reconciliation; no final status was posted"
            )
        post_status(
            client,
            head_sha=snapshot.head_sha,
            state="error",
            description="Review policy evidence is incomplete",
            target_url=_workflow_url(),
        )
        _write_output("receipt-path", str(receipt_path))
        _write_output("tier", "unknown")
        _write_output("merge-ready", "false")
        return _INCOMPLETE_EXIT

    activation = _activation_from_receipt(client, snapshot, receipt)
    summary = _summary(receipt)
    tier = summary.get("tier")
    policy_passed = command.returncode == 0 and summary.get("merge_ready") is True
    same_repository = snapshot.head_repository_id == snapshot.base_repository_id
    decision = final_policy_decision(
        policy_passed=policy_passed,
        tier=tier,
        lane_enabled=args.review_optional_enabled,
        same_repository=same_repository,
        author_is_bot=author_is_bot,
        draft=snapshot.draft,
        transition_exempt=summary.get("transition_exemption") is not None,
        verified_activation=activation,
    )
    final_passed, operational_reason = decision.passed, decision.reason
    comment = render_comment(
        receipt,
        final_passed=final_passed,
        lane_enabled=args.review_optional_enabled,
        operational_reason=operational_reason,
        unavailable=unavailable,
    )
    upsert_comment(client, args.pr_number, comment)
    _write_step_summary(comment)

    if final_passed:
        before_success = collect_evidence(
            client,
            number=args.pr_number,
            check_names=check_names,
            required_check_app_id=args.required_check_app_id,
            allowlisted_bot_reviewers=allowlisted_bot_reviewers,
        )
        require_unchanged_evidence(
            collected,
            before_success,
            phase="before final success",
        )
    else:
        refreshed = pull_request_snapshot(client, args.pr_number)
        if refreshed.head_sha != snapshot.head_sha:
            raise ReconciliationError(
                "pull request head changed during reconciliation; no final status was posted"
            )
    _require_final_activation(client, snapshot, activation, final_passed=final_passed)
    state = "success" if final_passed else "failure"
    description = (
        (
            "Verified activation: review policy passed"
            if activation is not None
            else f"Tier {tier}: review policy passed"
        )
        if final_passed
        else f"Tier {tier}: review policy blocked"
    )
    post_status(
        client,
        head_sha=snapshot.head_sha,
        state=state,
        description=description,
        target_url=_workflow_url(),
    )
    _write_output("receipt-path", str(receipt_path))
    _write_output("tier", str(tier))
    _write_output("merge-ready", str(final_passed).lower())
    return 0


def _require_final_activation(
    client: GitHubClient,
    snapshot: PullRequestSnapshot,
    activation: VerifiedActivation | None,
    *,
    final_passed: bool,
) -> None:
    if final_passed and activation is not None:
        refreshed_activation = authenticate_activation(
            client,
            policy=policy_at_base(client, snapshot.base_sha),
            number=snapshot.number,
            base_sha=snapshot.base_sha,
            head_sha=snapshot.head_sha,
        )
        if refreshed_activation != activation:
            raise ReconciliationError("activation proof changed before final status")


def _activation_from_receipt(
    client: GitHubClient, snapshot: PullRequestSnapshot, receipt: Mapping[str, JSONValue]
) -> VerifiedActivation | None:
    activation = None
    if receipt.get("nonproduction_activation") is not None:
        policy = policy_at_base(client, snapshot.base_sha)
        activation = authenticate_activation(
            client,
            policy=policy,
            number=snapshot.number,
            base_sha=snapshot.base_sha,
            head_sha=snapshot.head_sha,
        )
        if activation is None or activation.binding.payload() != receipt.get(
            "nonproduction_activation"
        ):
            raise ReconciliationError("activation proof changed before policy decision")
    return activation


def _write_step_summary(comment: str) -> None:
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with Path(path).open("a", encoding="utf-8") as output:
            output.write(comment.replace(_COMMENT_MARKER, "").lstrip())


def main() -> None:
    try:
        raise SystemExit(
            reconcile(reconciliation_command(_parser().parse_args(namespace=Arguments())))
        )
    except (ReconciliationError, OSError, subprocess.TimeoutExpired) as error:
        print(f"review policy reconciliation incomplete: {error}", file=sys.stderr)
        raise SystemExit(2) from error


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(  # sarj-noqa: SARJ533 -- action CLI; closed decode.
    )
    parser.add_argument("--root", default=".")
    parser.add_argument("--manifest-path", default=".repo-standards/repository.toml")
    parser.add_argument("--pr-number", type=int)
    parser.add_argument("--merge-group-head-sha")
    parser.add_argument("--merge-group-head-ref")
    parser.add_argument("--required-check-app-id", type=int, default=15368)
    parser.add_argument("--policy-workflow-path", default=".github/workflows/review-policy.yml")
    parser.add_argument("--review-optional-enabled", action="store_true")
    return parser


if __name__ == "__main__":
    main()
