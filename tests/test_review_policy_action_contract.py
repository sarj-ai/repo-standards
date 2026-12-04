from __future__ import annotations

from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import threading
from typing import TYPE_CHECKING

from pydantic import BaseModel
import pytest

from repo_standards.core.outcome import JSONValue
from repo_standards.github_review_policy import (
    Arguments,
    CollectedEvidence,
    GitHubClient,
    GitHubRepositoryId,
    GitHubUserId,
    MergeGroupCommand,
    PullRequestCommand,
    PullRequestNumber,
    PullRequestSnapshot,
    ReconciliationError,
    allowlisted_bot_reviewer_logins,
    check_conclusion,
    collect_required_checks,
    eligible_reviewer_ids,
    latest_human_reviews,
    merge_group_pull_request,
    merge_queue_head_sha,
    pull_request_snapshot,
    reconcile_merge_group,
    reconciliation_command,
    render_comment,
    require_unchanged_evidence,
    required_check_names,
    review_policy_status_passed,
    trusted_manifest,
)


if TYPE_CHECKING:
    from collections.abc import Callable, Mapping


ROOT = Path(__file__).parents[1]
INPUT_KEY = re.compile(r"^  ([a-z][a-z-]+):$", re.MULTILINE)


class _PostedStatus(BaseModel):
    state: str


class _RequestFixture(GitHubClient):
    def __init__(self, response: Callable[[str, str], JSONValue]) -> None:
        super().__init__(token="token", repository="owner/repo", api_url="https://api.test")
        self._response: Callable[[str, str], JSONValue] = response

    def request(
        self, method: str, path: str, *, payload: Mapping[str, JSONValue] | None = None
    ) -> JSONValue:
        assert payload is None
        return self._response(method, path)


def test_review_policy_action_contract() -> None:
    source = (ROOT / "pull-request-review-policy" / "action.yml").read_text(encoding="utf-8")
    inputs = source.split("inputs:\n", 1)[1].split("outputs:\n", 1)[0]

    assert set(INPUT_KEY.findall(inputs)) == {
        "root",
        "manifest-path",
        "pr-number",
        "merge-group-head-sha",
        "merge-group-head-ref",
        "github-token",
        "review-optional-enabled",
        "required-check-app-id",
        "policy-workflow-path",
    }
    assert "default: '15368'" in inputs
    assert 'run: bash "$GITHUB_ACTION_PATH/reconcile.sh"' in source
    script = (ROOT / "pull-request-review-policy/reconcile.sh").read_text(encoding="utf-8")
    assert "repo_standards.github_review_policy" in script
    assert "APPROVAL_TOKEN" not in source
    assert "GITHUB_TOKEN" in source


@pytest.mark.parametrize("injection", ["package", "pythonpath"])
def test_review_policy_action_ignores_candidate_python_code(tmp_path: Path, injection: str) -> None:
    candidate = tmp_path / "candidate"
    candidate.mkdir()
    marker = tmp_path / "executed"
    payload = f"from pathlib import Path\nPath({str(marker)!r}).touch()\n"
    if injection == "package":
        package = candidate / "repo_standards"
        package.mkdir()
        (package / "__init__.py").write_text(payload, encoding="utf-8")
        (package / "github_review_policy.py").write_text("", encoding="utf-8")
    else:
        (candidate / "sitecustomize.py").write_text(payload, encoding="utf-8")
    script = ROOT / "pull-request-review-policy/reconcile.sh"
    uv = shutil.which("uv")
    assert uv is not None
    completed = subprocess.run(
        ["bash", str(script)],
        cwd=candidate,
        env={
            "PATH": str(Path(uv).parent) + os.pathsep + os.defpath,
            "GITHUB_ACTION_PATH": str(ROOT / "pull-request-review-policy"),
            "GITHUB_REPOSITORY": "owner/repo",
            "GITHUB_TOKEN": "",
            "INPUT_ROOT": ".",
            "INPUT_MANIFEST_PATH": ".repo-standards/repository.toml",
            "INPUT_PR_NUMBER": "42",
            "INPUT_MERGE_GROUP_HEAD_SHA": "",
            "INPUT_REQUIRED_CHECK_APP_ID": "15368",
            "INPUT_POLICY_WORKFLOW_PATH": ".github/workflows/review-policy.yml",
            "PYTHONPATH": str(candidate),
        },
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert not marker.exists(), completed.stderr
    assert completed.returncode == 2
    assert "github-token is required" in completed.stderr


@pytest.mark.parametrize(
    ("state", "merged", "previous_status"),
    [
        pytest.param("closed", True, "success", id="merged-preserves-success"),
        pytest.param("closed", False, "failure", id="closed-preserves-failure"),
        pytest.param("open", False, "failure", id="open-still-publishes-pending"),
    ],
)
def test_closed_pull_request_refusal_does_not_overwrite_status(
    tmp_path: Path, state: str, merged: bool, previous_status: str
) -> None:
    head = "b" * 40
    posted: list[_PostedStatus] = []
    current_status = {"state": previous_status}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            assert self.path == "/repos/owner/repo/pulls/42"
            self._respond(
                {
                    "base": {"sha": "a" * 40, "ref": "dev", "repo": {"id": 1}},
                    "head": {
                        "sha": head,
                        "ref": "feature",
                        "repo": {"id": 1, "full_name": "owner/repo"},
                    },
                    "user": {"id": 10, "login": "author", "type": "User"},
                    "body": "",
                    "draft": False,
                    "state": state,
                    "merged": merged,
                }
            )

        def do_POST(self) -> None:
            assert self.path == f"/repos/owner/repo/statuses/{head}"
            payload = _PostedStatus.model_validate_json(
                self.rfile.read(int(self.headers.get("Content-Length", "0")))
            )
            posted.append(payload)
            current_status["state"] = payload.state
            self._respond({"id": len(posted)})

        def _respond(self, payload: object) -> None:
            body = json.dumps(payload).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            completed = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "repo_standards.github_review_policy",
                    "--root",
                    str(tmp_path),
                    "--pr-number",
                    "42",
                ],
                env={
                    "GITHUB_REPOSITORY": "owner/repo",
                    "GITHUB_API_URL": f"http://127.0.0.1:{server.server_address[1]}",
                    "GITHUB_TOKEN": "owned-api-token",
                    "GIT_CEILING_DIRECTORIES": str(tmp_path.parent),
                },
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
        finally:
            server.shutdown()
            thread.join(timeout=5)
            assert not thread.is_alive()

    assert completed.returncode == 2
    if state == "closed":
        assert "review policy only evaluates open pull requests" in completed.stderr
        assert posted == []
        assert current_status["state"] == previous_status
    else:
        # The open snapshot still starts reconciliation; this owned directory has
        # no repository or origin, so the existing Git evidence check refuses it.
        assert "cannot fetch exact pull request revisions" in completed.stderr
        assert [payload.state for payload in posted] == ["pending"]
        assert current_status["state"] == "pending"


@pytest.mark.parametrize("manifest_path", ["", "/absolute.toml", "../escape.toml", "a/../b.toml"])
def test_trusted_manifest_rejects_unsafe_paths(
    tmp_path: Path,
    manifest_path: str,
) -> None:
    with pytest.raises(ReconciliationError, match="manifest-path"):
        trusted_manifest(
            tmp_path, "a" * 40, tmp_path / "manifest.toml", manifest_path=manifest_path
        )


def test_required_checks_come_from_trusted_manifest() -> None:
    manifest: dict[str, JSONValue] = {
        "pull_request": {
            "review_policy": {"required_checks": ["lint", "test"]},
        }
    }

    assert required_check_names(manifest) == ("lint", "test")


@pytest.mark.parametrize(
    ("policy", "expected"),
    [
        pytest.param({}, frozenset[str](), id="absent-key-trusts-no-bot"),
        pytest.param(
            {"allowlisted_bot_reviewers": ["Bulbul-Review[bot]"]},
            frozenset({"bulbul-review[bot]"}),
            id="listed-login-is-casefolded",
        ),
    ],
)
def test_allowlisted_bot_reviewers_come_from_trusted_manifest(
    policy: dict[str, JSONValue], expected: frozenset[str]
) -> None:
    manifest: dict[str, JSONValue] = {"pull_request": {"review_policy": policy}}

    assert allowlisted_bot_reviewer_logins(manifest) == expected


@pytest.mark.parametrize(
    "value",
    [
        pytest.param("bulbul-review[bot]", id="string-not-array"),
        pytest.param(["bulbul-review"], id="login-without-bot-suffix"),
        pytest.param([7], id="non-string-entry"),
    ],
)
def test_allowlisted_bot_reviewers_reject_non_bot_entries(value: JSONValue) -> None:
    manifest: dict[str, JSONValue] = {
        "pull_request": {"review_policy": {"allowlisted_bot_reviewers": value}}
    }

    with pytest.raises(ReconciliationError, match="allowlisted_bot_reviewers"):
        allowlisted_bot_reviewer_logins(manifest)


def test_rest_pagination_collects_every_page() -> None:
    calls: list[str] = []

    def request(method: str, path: str) -> JSONValue:
        assert method == "GET"
        calls.append(path)
        return list(range(100)) if path.endswith("page=1") else [100]

    client = _RequestFixture(request)

    assert len(client.rest_pages("/items")) == 101
    assert calls == ["/items?per_page=100&page=1", "/items?per_page=100&page=2"]


@pytest.mark.parametrize(
    ("check", "expected"),
    [
        ({"status": "queued", "conclusion": None}, "pending"),
        ({"status": "completed", "conclusion": "success"}, "success"),
        ({"status": "completed", "conclusion": None}, "failure"),
    ],
)
def test_check_conclusions_fail_closed(check: dict[str, JSONValue], expected: str) -> None:
    assert check_conclusion(check) == expected


def test_required_check_uses_provider_head_sha() -> None:
    client = GitHubClient(token="token", repository="owner/repo", api_url="https://api.test")

    def pages(path: str, *, collection_key: str | None = None) -> list[JSONValue]:
        assert collection_key in {None, "check_runs"}
        if "check-runs" not in path:
            return []
        return [
            {
                "id": 1,
                "name": "lint",
                "status": "completed",
                "conclusion": "success",
                "head_sha": "b" * 40,
                "details_url": "https://github.com/owner/repo/actions/runs/123/job/456",
                "app": {"id": 15368},
            }
        ]

    client.rest_pages = pages

    with pytest.raises(ReconciliationError, match="different head SHA"):
        collect_required_checks(
            client,
            head_sha="a" * 40,
            names=("lint",),
            required_app_id=15368,
        )


@pytest.mark.parametrize("conclusion", ["success", "failure", None])
def test_required_checks_read_only_the_configured_app_evidence(conclusion: str | None) -> None:
    head = "a" * 40
    calls: list[str] = []

    def request(method: str, path: str) -> JSONValue:
        assert method == "GET"
        calls.append(path)
        assert path == f"/repos/owner/repo/commits/{head}/check-runs?filter=all&per_page=100&page=1"
        check = {
            "name": "lint",
            "status": "completed" if conclusion is not None else "queued",
            "conclusion": conclusion,
            "head_sha": head,
            "details_url": "https://github.com/owner/repo/actions/runs/123/job/456",
        }
        return {
            "check_runs": [
                {**check, "id": 1, "app": {"id": 15368}},
                {**check, "id": 2, "conclusion": "success", "app": {"id": 999}},
            ]
        }

    result = collect_required_checks(
        _RequestFixture(request), head_sha=head, names=("lint", "test"), required_app_id=15368
    )

    assert result == (
        {"name": "lint", "conclusion": conclusion or "pending", "head_sha": head},
        {"name": "test", "conclusion": "missing", "head_sha": head},
    )
    assert len(calls) == 1


def test_single_required_check_filters_by_name_and_preserves_pagination() -> None:
    head = "a" * 40
    name = "lint/python + types"
    calls: list[str] = []
    check = {
        "name": name,
        "status": "completed",
        "head_sha": head,
        "details_url": "https://github.com/owner/repo/actions/runs/123/job/456",
    }

    def request(method: str, path: str) -> JSONValue:
        assert method == "GET"
        calls.append(path)
        assert path == (
            f"/repos/owner/repo/commits/{head}/check-runs?filter=all"
            f"&check_name=lint%2Fpython+%2B+types&per_page=100&page={len(calls)}"
        )
        if len(calls) == 1:
            return {
                "check_runs": [
                    *[
                        {**check, "id": 1000 + index, "conclusion": "success", "app": {"id": 999}}
                        for index in range(99)
                    ],
                    {**check, "id": 2, "conclusion": "failure", "app": {"id": 15368}},
                ]
            }
        return {"check_runs": [{**check, "id": 1, "conclusion": "success", "app": {"id": 15368}}]}

    result = collect_required_checks(
        _RequestFixture(request), head_sha=head, names=(name,), required_app_id=15368
    )

    assert result == ({"name": name, "conclusion": "failure", "head_sha": head},)
    assert len(calls) == 2


def test_single_required_check_missing_still_blocks() -> None:
    def request(method: str, path: str) -> JSONValue:
        assert method == "GET"
        assert "&check_name=lint&" in path
        return {"check_runs": []}

    assert collect_required_checks(
        _RequestFixture(request), head_sha="a" * 40, names=("lint",), required_app_id=15368
    ) == ({"name": "lint", "conclusion": "missing", "head_sha": "a" * 40},)


def test_latest_reviews_exclude_author_and_bots_and_keep_latest_decisive() -> None:
    head = "a" * 40
    reviews: list[dict[str, JSONValue]] = [
        {
            "id": 1,
            "user": {"id": 20, "login": "reviewer", "type": "User"},
            "state": "APPROVED",
            "submitted_at": "2026-01-01T00:00:00Z",
            "commit_id": head,
        },
        {
            "id": 2,
            "user": {"id": 20, "login": "reviewer", "type": "User"},
            "state": "CHANGES_REQUESTED",
            "submitted_at": "2026-01-02T00:00:00Z",
            "commit_id": head,
        },
        {
            "id": 3,
            "user": {"id": 10, "login": "author", "type": "User"},
            "state": "APPROVED",
            "submitted_at": "2026-01-03T00:00:00Z",
            "commit_id": head,
        },
        {
            "id": 4,
            "user": {"id": 30, "login": "policy[bot]", "type": "Bot"},
            "state": "APPROVED",
            "submitted_at": "2026-01-04T00:00:00Z",
            "commit_id": head,
        },
    ]

    assert latest_human_reviews(reviews, author_id=10, eligible_ids=frozenset({20})) == (
        {
            "reviewer": "20:reviewer",
            "state": "changes_requested",
            "commit_sha": head,
            "reviewer_is_bot": False,
        },
    )


def test_invalid_review_shape_fails_closed() -> None:
    with pytest.raises(ReconciliationError, match="review id"):
        latest_human_reviews(
            [
                {
                    "id": "bad",
                    "user": {"id": 20, "login": "reviewer", "type": "User"},
                    "state": "APPROVED",
                    "submitted_at": "2026-01-01T00:00:00Z",
                    "commit_id": "a" * 40,
                }
            ],
            author_id=10,
            eligible_ids=frozenset({20}),
        )


def test_bot_transition_still_excludes_bot_approval() -> None:
    head = "a" * 40
    reviews: list[dict[str, JSONValue]] = [
        {
            "id": 1,
            "user": {"id": 30, "login": "sdk-reviewer[bot]", "type": "Bot"},
            "state": "APPROVED",
            "submitted_at": "2026-01-01T00:00:00Z",
            "commit_id": head,
        }
    ]

    assert latest_human_reviews(reviews, author_id=10, eligible_ids=frozenset({30})) == ()


def test_reviewer_requires_resolved_write_permission() -> None:
    reviews: list[dict[str, JSONValue]] = [
        {
            "id": 1,
            "user": {"id": 20, "login": "reviewer", "type": "User"},
            "state": "APPROVED",
        }
    ]

    def request(method: str, path: str) -> JSONValue:
        assert method == "GET"
        assert path.startswith("/repos/owner/repo/")
        return {
            "permission": "write",
            "role_name": "write",
            "user": {"id": 20},
        }

    client = _RequestFixture(request)

    assert eligible_reviewer_ids(client, reviews, author_id=10) == frozenset({20})


ALLOWLISTED_BOT_REVIEWERS = frozenset({"bulbul-review[bot]"})


def _bot_review(user_id: int, login: str, *, user_type: str = "Bot") -> dict[str, JSONValue]:
    return {
        "id": user_id,
        "user": {"id": user_id, "login": login, "type": user_type},
        "state": "APPROVED",
        "submitted_at": "2026-01-01T00:00:00Z",
        "commit_id": "a" * 40,
    }


def _no_permission_lookup(method: str, path: str) -> JSONValue:
    pytest.fail(f"unexpected permission lookup: {method} {path}")


def test_listed_bot_reviewer_is_eligible_without_a_collaborator_permission() -> None:
    reviews: list[dict[str, JSONValue]] = [
        _bot_review(348999126, "Bulbul-Review[bot]"),
        _bot_review(30, "other-bot[bot]"),
        _bot_review(31, "evil-bulbul-review[bot]"),
    ]

    eligible = eligible_reviewer_ids(
        _RequestFixture(_no_permission_lookup),
        reviews,
        author_id=10,
        allowlisted_bot_reviewers=ALLOWLISTED_BOT_REVIEWERS,
    )

    assert eligible == frozenset({348999126})


@pytest.mark.parametrize(
    ("user_type", "author_id"), [("User", 10), ("Organization", 10), ("Bot", 348999126)]
)
def test_listed_bot_login_needs_bot_type_and_must_not_be_the_author(
    user_type: str, author_id: int
) -> None:
    reviews: list[dict[str, JSONValue]] = [
        _bot_review(348999126, "bulbul-review[bot]", user_type=user_type)
    ]

    eligible = eligible_reviewer_ids(
        _RequestFixture(_no_permission_lookup),
        reviews,
        author_id=author_id,
        allowlisted_bot_reviewers=ALLOWLISTED_BOT_REVIEWERS,
    )

    assert eligible == frozenset()


def test_latest_reviews_mark_listed_bot_and_drop_unlisted_bots() -> None:
    reviews: list[dict[str, JSONValue]] = [
        _bot_review(348999126, "bulbul-review[bot]"),
        _bot_review(30, "other-bot[bot]"),
    ]

    latest = latest_human_reviews(
        reviews,
        author_id=10,
        eligible_ids=frozenset({348999126, 30}),
        allowlisted_bot_reviewers=ALLOWLISTED_BOT_REVIEWERS,
    )

    assert latest == (
        {
            "reviewer": "348999126:bulbul-review[bot]",
            "state": "approved",
            "commit_sha": "a" * 40,
            "reviewer_is_bot": True,
        },
    )


def _pull_payload(body: JSONValue) -> dict[str, JSONValue]:
    return {
        "base": {"sha": "a" * 40, "ref": "dev", "repo": {"id": 1}},
        "head": {
            "sha": "b" * 40,
            "ref": "feature",
            "repo": {"id": 1, "full_name": "owner/repo"},
        },
        "user": {"id": 10, "login": "author", "type": "User"},
        "body": body,
        "draft": False,
        "state": "open",
    }


@pytest.mark.parametrize(
    "body",
    [
        pytest.param(123, id="numeric-body"),
        pytest.param(False, id="false-body"),
        pytest.param([], id="empty-sequence-body"),
        pytest.param({}, id="empty-object-body"),
    ],
)
def test_pull_request_snapshot_rejects_non_text_body(body: JSONValue) -> None:
    client = _RequestFixture(lambda _method, _path: _pull_payload(body))

    with pytest.raises(ReconciliationError, match="body must be a string or null"):
        pull_request_snapshot(client, 42)


@pytest.mark.parametrize("body", [None, "", "Fix the behavior."])
def test_pull_request_snapshot_preserves_nullable_text_body(body: str | None) -> None:
    client = _RequestFixture(lambda _method, _path: _pull_payload(body))

    assert pull_request_snapshot(client, 42).body == (body or "")


def test_complete_evidence_fingerprint_detects_body_drift() -> None:
    snapshot = PullRequestSnapshot(
        number=PullRequestNumber(1),
        base_sha="a" * 40,
        head_sha="b" * 40,
        base_ref="dev",
        head_ref="feature",
        body="original",
        author="author",
        author_id=GitHubUserId(10),
        author_type="User",
        head_repository="owner/repo",
        base_repository_id=GitHubRepositoryId(1),
        head_repository_id=GitHubRepositoryId(1),
        draft=False,
        state="open",
    )
    expected = CollectedEvidence(snapshot, (), (), (), True)
    observed = replace(expected, snapshot=replace(snapshot, body="changed"))

    with pytest.raises(ReconciliationError, match="changed before final success"):
        require_unchanged_evidence(expected, observed, phase="before final success")


def test_merge_group_requires_latest_actions_status_for_exact_head() -> None:
    statuses: list[dict[str, JSONValue]] = [
        {
            "id": 1,
            "context": "Review Policy",
            "state": "success",
            "creator": {"login": "github-actions[bot]", "type": "Bot"},
        },
        {
            "id": 2,
            "context": "Review Policy",
            "state": "failure",
            "creator": {"login": "github-actions[bot]", "type": "Bot"},
        },
    ]

    client = GitHubClient(token="token", repository="owner/repo", api_url="https://api.test")
    assert not review_policy_status_passed(
        client,
        statuses,
        head_sha="b" * 40,
        workflow_path=".github/workflows/review-policy.yml",
    )


def test_merge_group_rejects_spoofed_success_status() -> None:
    statuses: list[dict[str, JSONValue]] = [
        {
            "id": 1,
            "context": "Review Policy",
            "state": "success",
            "creator": {"login": "person", "type": "User"},
        }
    ]

    client = GitHubClient(token="token", repository="owner/repo", api_url="https://api.test")
    assert not review_policy_status_passed(
        client,
        statuses,
        head_sha="b" * 40,
        workflow_path=".github/workflows/review-policy.yml",
    )


def test_merge_group_accepts_configured_successful_actions_run() -> None:
    pull_head = "b" * 40
    statuses: list[dict[str, JSONValue]] = [
        {
            "id": 1,
            "context": "Review Policy",
            "state": "success",
            "target_url": "https://github.com/owner/repo/actions/runs/123",
            "creator": {"login": "github-actions[bot]", "type": "Bot"},
        }
    ]

    def request(method: str, path: str) -> JSONValue:
        assert method == "GET"
        if path == f"/repos/owner/repo/commits/{pull_head}/statuses?per_page=100&page=1":
            return list[JSONValue](statuses)
        assert path == "/repos/owner/repo/actions/runs/123"
        return {
            "path": ".github/workflows/review-policy.yml@refs/heads/dev",
            "status": "completed",
            "conclusion": "success",
            "event": "pull_request_target",
        }

    client = _RequestFixture(request)

    assert review_policy_status_passed(
        client,
        statuses,
        head_sha=pull_head,
        workflow_path=".github/workflows/review-policy.yml",
    )


def _successful_status() -> list[dict[str, JSONValue]]:
    return [
        {
            "id": 1,
            "context": "Review Policy",
            "state": "success",
            "target_url": "https://github.com/owner/repo/actions/runs/123",
            "creator": {"login": "github-actions[bot]", "type": "Bot"},
        }
    ]


@pytest.mark.parametrize(
    ("conclusion", "expected"),
    [
        pytest.param("success", True, id="successful-run"),
        pytest.param("failure", False, id="failed-run"),
        pytest.param("cancelled", False, id="cancelled-run"),
    ],
)
def test_merge_group_waits_for_the_status_run_to_complete(conclusion: str, expected: bool) -> None:
    pull_head = "b" * 40
    runs = iter(
        [
            {"status": "in_progress", "conclusion": None},
            {"status": "completed", "conclusion": conclusion},
        ]
    )
    sleeps: list[float] = []

    def request(method: str, path: str) -> JSONValue:
        assert method == "GET"
        if path == f"/repos/owner/repo/commits/{pull_head}/statuses?per_page=100&page=1":
            return list[JSONValue](_successful_status())
        assert path == "/repos/owner/repo/actions/runs/123"
        return {
            "path": ".github/workflows/review-policy.yml@refs/heads/dev",
            "event": "workflow_run",
            **next(runs),
        }

    client = _RequestFixture(request)

    assert (
        review_policy_status_passed(
            client,
            _successful_status(),
            head_sha=pull_head,
            workflow_path=".github/workflows/review-policy.yml",
            clock=lambda: 0.0,
            sleep=sleeps.append,
        )
        is expected
    )
    assert sleeps == [5]


@pytest.mark.parametrize(
    ("context", "state", "expected"),
    [
        pytest.param("Review Policy", "pending", False, id="pending-receipt"),
        pytest.param("Review Policy", "failure", False, id="failed-receipt"),
        pytest.param("Review Policy", "success", False, id="new-successful-receipt"),
        pytest.param("CI", "failure", True, id="unrelated-context"),
    ],
)
def test_merge_group_rechecks_latest_receipt_after_waiting(
    context: str, state: str, expected: bool
) -> None:
    pull_head = "b" * 40
    run_path = "/repos/owner/repo/actions/runs/123"
    statuses_path = f"/repos/owner/repo/commits/{pull_head}/statuses?per_page=100&page=1"
    statuses = _successful_status()
    current_statuses: list[JSONValue] = list(statuses)
    calls: list[str] = []
    runs = iter(
        [
            {"status": "in_progress", "conclusion": None},
            {"status": "completed", "conclusion": "success"},
        ]
    )

    def request(method: str, path: str) -> JSONValue:
        assert method == "GET"
        calls.append(path)
        if path == statuses_path:
            return current_statuses
        assert path == run_path
        return {
            "path": ".github/workflows/review-policy.yml@refs/heads/dev",
            "event": "workflow_run",
            **next(runs),
        }

    def sleep(seconds: float) -> None:
        assert seconds == 5
        current_statuses.insert(0, {**statuses[0], "id": 2, "context": context, "state": state})

    assert (
        review_policy_status_passed(
            _RequestFixture(request),
            statuses,
            head_sha=pull_head,
            workflow_path=".github/workflows/review-policy.yml",
            clock=lambda: 0.0,
            sleep=sleep,
        )
        is expected
    )
    assert calls == [run_path, run_path, statuses_path]


def test_merge_group_rejects_a_status_run_that_never_completes() -> None:
    clock = iter([0.0, 100.0, 200.0, 300.0])
    sleeps: list[float] = []

    def request(method: str, path: str) -> JSONValue:
        assert method == "GET"
        assert path == "/repos/owner/repo/actions/runs/123"
        return {
            "path": ".github/workflows/review-policy.yml@refs/heads/dev",
            "status": "in_progress",
            "conclusion": None,
            "event": "workflow_run",
        }

    client = _RequestFixture(request)

    assert not review_policy_status_passed(
        client,
        _successful_status(),
        head_sha="b" * 40,
        workflow_path=".github/workflows/review-policy.yml",
        clock=lambda: next(clock),
        sleep=sleeps.append,
    )
    assert sleeps == [5, 5]


def test_merge_group_resolves_pull_request_from_queue_ref_before_merge() -> None:
    merge_head = "c" * 40
    pull_head = "b" * 40
    queue_parent = "a" * 40
    client = GitHubClient(token="token", repository="owner/repo", api_url="https://api.test")
    calls: list[tuple[str, str]] = []
    posted_statuses: list[dict[str, JSONValue]] = []

    def request(
        method: str, path: str, *, payload: Mapping[str, JSONValue] | None = None
    ) -> JSONValue:
        calls.append((method, path))
        if method == "POST" and path == f"/repos/owner/repo/statuses/{merge_head}":
            assert payload is not None
            posted_statuses.append(dict(payload))
            return None
        if path == f"/repos/owner/repo/commits/{merge_head}":
            return {"sha": merge_head, "parents": [{"sha": queue_parent}]}
        if path == "/repos/owner/repo/pulls/42":
            return {
                "base": {
                    "sha": queue_parent,
                    "ref": "dev",
                    "repo": {"id": 1},
                },
                "head": {
                    "sha": pull_head,
                    "ref": "feature",
                    "repo": {"id": 1, "full_name": "owner/repo"},
                },
                "user": {"id": 10, "login": "author", "type": "User"},
                "body": "",
                "draft": False,
                "state": "open",
            }
        if path == "/repos/owner/repo/actions/runs/123":
            return {
                "path": ".github/workflows/review-policy.yml@refs/heads/dev",
                "status": "completed",
                "conclusion": "success",
                "event": "pull_request_target",
            }
        message = f"unexpected request: {method} {path}"
        raise AssertionError(message)

    def pages(path: str, *, collection_key: str | None = None) -> list[JSONValue]:
        assert collection_key is None
        calls.append(("PAGES", path))
        assert path == f"/repos/owner/repo/commits/{pull_head}/statuses"
        return [
            {
                "id": 1,
                "context": "Review Policy",
                "state": "success",
                "target_url": "https://github.com/owner/repo/actions/runs/123",
                "creator": {"login": "github-actions[bot]", "type": "Bot"},
            }
        ]

    client.request = request
    client.rest_pages = pages

    def graphql(query: str, variables: Mapping[str, JSONValue]) -> dict[str, JSONValue]:
        assert "mergeQueueEntry" in query
        assert variables == {"owner": "owner", "repository": "repo", "number": 42}
        return {
            "repository": {"pullRequest": {"mergeQueueEntry": {"headCommit": {"oid": merge_head}}}}
        }

    client.graphql = graphql

    assert (
        reconcile_merge_group(
            client=client,
            head_sha=merge_head,
            head_ref=f"refs/heads/gh-readonly-queue/dev/pr-42-{queue_parent}",
            workflow_path=".github/workflows/review-policy.yml",
        )
        == 0
    )
    assert [status["state"] for status in posted_statuses] == ["pending", "success"]
    assert not any(path.endswith(f"/commits/{merge_head}/pulls") for _, path in calls)
    assert not any("/compare/" in path for _, path in calls)


@pytest.mark.parametrize(
    "head_ref",
    [
        "gh-readonly-queue/dev/pr-42-" + "a" * 40,
        "refs/heads/gh-readonly-queue/dev/not-pr-42-" + "a" * 40,
        "refs/heads/gh-readonly-queue/dev/pr-0-" + "a" * 40,
        "refs/heads/gh-readonly-queue/dev/pr-42-not-a-sha",
    ],
)
def test_merge_group_rejects_noncanonical_queue_ref(head_ref: str) -> None:
    with pytest.raises(ReconciliationError, match="exact merge-queue ref"):
        merge_group_pull_request(head_ref)


@pytest.mark.parametrize("entry", [None, {"headCommit": {"oid": "d" * 40}}])
def test_merge_group_requires_current_queue_entry(
    entry: dict[str, JSONValue] | None,
) -> None:
    client = GitHubClient(token="token", repository="owner/repo", api_url="https://api.test")

    def graphql(query: str, variables: Mapping[str, JSONValue]) -> dict[str, JSONValue]:
        assert "mergeQueueEntry" in query
        assert variables == {"owner": "owner", "repository": "repo", "number": 42}
        return {"repository": {"pullRequest": {"mergeQueueEntry": entry}}}

    client.graphql = graphql
    if entry is None:
        with pytest.raises(ReconciliationError, match="merge queue entry"):
            merge_queue_head_sha(client, 42)
    else:
        assert merge_queue_head_sha(client, 42) == "d" * 40


def _receipt(earlier_approvals: list[dict[str, JSONValue]]) -> dict[str, JSONValue]:
    return {
        "summary": {"required_human_reviews": 1, "current_human_approvals": 1, "reasons": []},
        "size": {"counted_lines": 300, "excluded_lines": 0},
        "provenance": {"evaluated_head": "a" * 40},
        "earlier_approvals": list[JSONValue](earlier_approvals),
    }


def test_comment_names_allowlisted_bot_approvals_apart_from_human_ones() -> None:
    receipt = _receipt(
        [
            {
                "reviewer": "348999126:bulbul-review[bot]",
                "commit_sha": "b" * 40,
                "carried_forward": True,
                "allowlisted_bot": True,
            }
        ]
    )
    receipt["summary"] = {
        "required_human_reviews": 2,
        "current_human_approvals": 1,
        "current_allowlisted_bot_approvals": 1,
        "allowlisted_bot_approvers": ["348999126:bulbul-review[bot]"],
        "reasons": [],
    }

    comment = render_comment(
        receipt,
        final_passed=True,
    )

    assert (
        "- Approvals: **1** current human approval(s), "
        "**1** allowlisted bot approval(s) (`bulbul-review[bot]`)\n"
    ) in comment
    assert f"- Earlier allowlisted bot approval by @bulbul-review[bot] on `{'b' * 12}`\n" in comment


def test_comment_explains_prose_and_example_limits() -> None:
    receipt = _receipt([])
    receipt["policy"] = {"maximum_body_characters": 2000, "maximum_prose_characters": 500}
    receipt["summary"] = {
        "body_characters": 700,
        "description": {
            "prose_characters": 501,
            "code_examples": 0,
            "invalid_code_examples": 1,
        },
    }

    comment = render_comment(
        receipt,
        final_passed=False,
    )

    assert "**501/500** prose characters" in comment
    assert "**700/2000** total" in comment
    assert "Use nonempty, closed code fences with a language tag." in comment


def test_comment_shows_total_limit_when_raw_budget_prevents_parsing() -> None:
    receipt = _receipt([])
    receipt["policy"] = {"maximum_body_characters": 2000, "maximum_prose_characters": 500}
    receipt["summary"] = {"body_characters": 2001, "description": None}

    comment = render_comment(
        receipt,
        final_passed=False,
    )

    assert "**2001/2000** total characters" in comment
    assert "prose characters" not in comment


def test_comment_names_each_incomplete_body_section() -> None:
    receipt = _receipt([])
    receipt["summary"] = {
        "missing_body_sections": ["Merge Risk"],
        "reasons": ["body_sections_incomplete"],
    }

    comment = render_comment(
        receipt,
        final_passed=False,
    )

    assert (
        "- Reasons: `body_sections_incomplete`\n- Incomplete body sections: `Merge Risk`\n\n"
    ) in comment


def test_comment_without_allowlisted_bot_approvals_keeps_the_human_count_line() -> None:
    comment = render_comment(
        _receipt([]),
        final_passed=True,
    )

    assert "- Approvals: **1** current human approval(s)\n" in comment


@pytest.mark.parametrize(
    ("number", "sha", "reference"),
    [
        (None, None, None),
        (1, "a" * 40, "refs/heads/gh-readonly-queue/main/pr-1-" + "b" * 40),
        (None, "a" * 40, None),
        (1, None, "refs/heads/example"),
        (0, None, None),
        (-1, None, None),
        (True, None, None),
        (False, None, None),
    ],
)
def test_reconciliation_refuses_incomplete_or_competing_commands(
    number: int | None, sha: str | None, reference: str | None
) -> None:
    args = Arguments()
    args.pr_number = number
    args.merge_group_head_sha = sha
    args.merge_group_head_ref = reference
    with pytest.raises(ReconciliationError):
        reconciliation_command(args)


def test_reconciliation_commands_contain_only_their_required_data() -> None:
    args = Arguments()
    args.pr_number = 7
    request = reconciliation_command(args)
    assert isinstance(request, PullRequestCommand)
    assert request.pr_number == 7
    args.pr_number = None
    args.merge_group_head_sha = "a" * 40
    args.merge_group_head_ref = "refs/heads/gh-readonly-queue/main/pr-7-" + "b" * 40
    group = reconciliation_command(args)
    assert isinstance(group, MergeGroupCommand)
    assert group.head_sha == "a" * 40
    assert group.head_ref == args.merge_group_head_ref


@pytest.mark.parametrize("identifier", [True, False, 0, -1])
def test_reconciliation_refuses_invalid_app_identifiers(identifier: int) -> None:
    args = Arguments()
    args.pr_number = 7
    args.required_check_app_id = identifier
    with pytest.raises(ReconciliationError, match="positive"):
        reconciliation_command(args)
