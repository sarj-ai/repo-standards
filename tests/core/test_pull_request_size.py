from __future__ import annotations

from pathlib import Path
import shutil
import subprocess
from typing import NamedTuple

import pytest

from repo_standards.core.errors import ConfigurationError
from repo_standards.core.pull_request_size import (
    PullRequestFileSize,
    PullRequestSize,
    PullRequestSizeSummary,
    analyze_pull_request_size,
    analyze_size_since_review,
    is_test_path,
)


class RepositoryFixture(NamedTuple):
    path: Path
    base_revision: str


@pytest.mark.parametrize(
    ("files", "expected"),
    [
        ((), PullRequestSizeSummary(0, 0, 0, 0, 0, 0, 0, 0, 0, 0)),
        (
            (PullRequestFileSize("app.py", 7, 3, "production"),),
            PullRequestSizeSummary(1, 1, 0, 0, 7, 3, 7, 3, 0, 0),
        ),
        (
            (
                PullRequestFileSize("tests/test_app.py", 11, 4, "test"),
                PullRequestFileSize("generated.py", 5, 2, "generated"),
                PullRequestFileSize("icon.png", 0, 0, "binary"),
                PullRequestFileSize("custom.txt", 9, 1, "custom"),
            ),
            PullRequestSizeSummary(4, 1, 3, 1, 25, 7, 11, 4, 14, 3),
        ),
        (
            (
                PullRequestFileSize("app.py", 7, 3, "production"),
                PullRequestFileSize("tests/test_app.py", 11, 4, "test"),
                PullRequestFileSize("icon.png", 0, 0, "binary"),
            ),
            PullRequestSizeSummary(3, 2, 1, 1, 18, 7, 18, 7, 0, 0),
        ),
    ],
    ids=["empty", "production", "excluded-and-custom", "mixed"],
)
def test_summary_preserves_churn_and_category_totals(
    files: tuple[PullRequestFileSize, ...], expected: PullRequestSizeSummary
) -> None:
    size = PullRequestSize("base", "head", "pr-size-excluded", files)

    assert size.summary == expected
    assert size.counted_lines + size.excluded_lines == size.total_lines


def _git(repository: Path, *arguments: str) -> str:
    executable = shutil.which("git")
    assert executable is not None
    completed = subprocess.run(
        [executable, "-C", str(repository), *arguments],
        check=True,
        capture_output=True,
        text=True,
        timeout=10,
    )
    return completed.stdout.strip()


def _commit(repository: Path, message: str) -> str:
    _git(repository, "add", ".")
    _git(
        repository,
        "-c",
        "user.name=Repository Lint",
        "-c",
        "user.email=repository-lint@example.invalid",
        "commit",
        "--quiet",
        "-m",
        message,
    )
    return _git(repository, "rev-parse", "HEAD")


def _repository(tmp_path: Path) -> RepositoryFixture:
    _git(tmp_path, "init", "--quiet")
    (tmp_path / ".gitattributes").write_text(
        "generated/** pr-size-excluded\n",
        encoding="utf-8",
    )
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text("value = 1\n", encoding="utf-8")
    return RepositoryFixture(tmp_path, _commit(tmp_path, "base"))


@pytest.mark.parametrize(
    "path",
    [
        "python/worker/tests/test_worker.py",
        "python/bell/test/test_rpc.py",
        "typescript/app/__tests__/service.ts",
        "typescript/app/src/service.test.ts",
        "scripts/verify.spec.mjs",
        "python/unit_test.py",
        "python/test_unit.py",
        "conftest.py",
        "python/project/conftest.py",
        "typescript/app/__snapshots__/service.snap",
        "test/setup.ts",
        "server/src/test/resources/application.yml",
        "android/src/androidTest/resources/config.xml",
        "WidgetTests/fixture.json",
        "WidgetUITests/fixture.json",
        "src/WidgetTest.java",
        "src/WidgetTests.kt",
        "src/WidgetTest.kts",
        "src/WidgetTest.groovy",
        "src/WidgetTest.scala",
        "src/WidgetTests.cs",
        "src/WidgetTests.CS",
        "src/test/java/Latest.java",
    ],
)
def test_test_conventions_are_classified(path: str) -> None:
    assert is_test_path(path)


@pytest.mark.parametrize(
    "path",
    [
        "src/contest.py",
        "src/testimonials.ts",
        "vitest.config.ts",
        "migrations/test_data.sql",
        "src/conftest_helpers.py",
        "src/my_conftest.py",
        "templates/conftest.py.in",
        "environments/test/main.tf",
        "deployments/test/config.yml",
        "src/contests/scoring.py",
        "src/Contests/scoring.py",
        "src/main/java/FlowableCombineLatest.java",
        "src/main/java/Contest.java",
        "src/main/kotlin/Latest.kt",
        "src/main/kotlin/Latest.kts",
        "src/main/groovy/Latest.groovy",
        "src/main/scala/Latest.scala",
        "src/Latest.cs",
        "src/Contests.cs",
    ],
)
def test_test_near_misses_remain_production(path: str) -> None:
    assert not is_test_path(path)


def test_analysis_reports_counted_and_excluded_churn(tmp_path: Path) -> None:
    repository, base = _repository(tmp_path)
    (repository / "src" / "app.py").write_text("value = 2\nextra = 3\n", encoding="utf-8")
    (repository / "tests").mkdir()
    (repository / "tests" / "test_app.py").write_text("assert True\n" * 50, encoding="utf-8")
    (repository / "generated").mkdir()
    (repository / "generated" / "client.py").write_text("generated = True\n" * 40, encoding="utf-8")
    head = _commit(repository, "head")

    result = analyze_pull_request_size(repository, base=base, head=head)

    assert result.counted_lines == 53
    assert result.excluded_lines == 40
    assert result.category_lines() == {"generated": 40, "production": 3, "test": 50}
    assert result.summary.changed_files == 3
    assert result.summary.counted_files == 2
    assert result.summary.excluded_files == 1
    assert result.summary.binary_files == 0
    assert result.summary.additions == 92
    assert result.summary.deletions == 1
    assert result.summary.counted_additions == 52
    assert result.summary.counted_deletions == 1
    assert result.summary.excluded_additions == 40
    assert result.summary.excluded_deletions == 0
    assert [category.category for category in result.category_sizes()] == [
        "production",
        "test",
        "generated",
        "binary",
    ]
    assert [category.lines for category in result.category_sizes()] == [3, 50, 40, 0]
    assert [directory.path for directory in result.directory_sizes()] == [
        "generated",
        "src",
        "tests",
    ]
    assert result.directory_sizes()[1].counted_lines == 3
    assert result.directory_sizes()[2].counted_lines == 50
    assert result.directory_sizes()[2].excluded_lines == 0
    assert [item.path for item in result.files] == [
        "generated/client.py",
        "src/app.py",
        "tests/test_app.py",
    ]


def test_policy_is_loaded_from_base_not_head(tmp_path: Path) -> None:
    repository, base = _repository(tmp_path)
    (repository / ".gitattributes").write_text("** pr-size-excluded\n", encoding="utf-8")
    (repository / "src" / "new.py").write_text("review_me = True\n", encoding="utf-8")
    head = _commit(repository, "attempt policy bypass")

    result = analyze_pull_request_size(repository, base=base, head=head)

    assert result.counted_lines == 3
    assert {item.path for item in result.files if item.category == "production"} == {
        ".gitattributes",
        "src/new.py",
    }
    assert [directory.path for directory in result.directory_sizes()] == [".", "src"]


@pytest.mark.parametrize(
    "path",
    [
        "environments/test/main.tf",
        "deployments/test/config.yml",
        "src/contests/scoring.py",
        "src/main/java/FlowableCombineLatest.java",
        "src/Latest.cs",
    ],
)
def test_production_churn_is_counted_in_ambiguous_directories(tmp_path: Path, path: str) -> None:
    repository, base = _repository(tmp_path)
    target = repository / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("# deployment change\n" * 801, encoding="utf-8")
    head = _commit(repository, "change production")

    result = analyze_pull_request_size(repository, base=base, head=head)

    assert result.counted_lines == 801
    assert result.excluded_lines == 0


@pytest.mark.parametrize("destination", ["tests/test_app.py", "conftest.py"])
def test_production_to_test_move_counts_both_sides(tmp_path: Path, destination: str) -> None:
    repository, base = _repository(tmp_path)
    target = repository / destination
    target.parent.mkdir(exist_ok=True)
    (repository / "src" / "app.py").rename(target)
    head = _commit(repository, "move")

    result = analyze_pull_request_size(repository, base=base, head=head)

    assert result.counted_lines == 2
    assert result.category_lines()["test"] == 1


def test_binary_changes_are_reported_but_count_zero(tmp_path: Path) -> None:
    repository, base = _repository(tmp_path)
    (repository / "asset.bin").write_bytes(b"\x00\x01")
    head = _commit(repository, "binary")

    result = analyze_pull_request_size(repository, base=base, head=head)

    assert any(item.category == "binary" for item in result.files)
    assert result.total_lines == 0
    assert result.summary.binary_files == 1
    assert result.summary.excluded_files == 1


def test_invalid_revision_is_incomplete(tmp_path: Path) -> None:
    repository, _base = _repository(tmp_path)

    with pytest.raises(ConfigurationError, match="could not resolve"):
        analyze_pull_request_size(repository, base="missing", head="HEAD")


class ReviewedBranch(NamedTuple):
    path: Path
    base_revision: str
    reviewed: str


def _reviewed_branch(tmp_path: Path) -> ReviewedBranch:
    repository, _base = _repository(tmp_path)
    (repository / "src" / "other.py").write_text("other = 1\n", encoding="utf-8")
    _commit(repository, "second base file")
    _git(repository, "branch", "-M", "dev")
    _git(repository, "switch", "--quiet", "-c", "feature")
    (repository / "src" / "app.py").write_text("value = 1\nfeature = 1\n", encoding="utf-8")
    reviewed = _commit(repository, "feature")
    _git(repository, "switch", "--quiet", "dev")
    (repository / "src" / "other.py").write_text(
        "other = 2\n" + "drift = 1\n" * 300, encoding="utf-8"
    )
    base = _commit(repository, "base drift")
    _git(repository, "switch", "--quiet", "feature")
    return ReviewedBranch(repository, base, reviewed)


def _rebase_onto_dev(repository: Path) -> str:
    _git(
        repository,
        "-c",
        "user.name=Repository Lint",
        "-c",
        "user.email=repository-lint@example.invalid",
        "rebase",
        "--quiet",
        "dev",
    )
    return _git(repository, "rev-parse", "HEAD")


def _since_review(branch: ReviewedBranch, head: str) -> int | None:
    result = analyze_size_since_review(
        branch.path, reviewed=branch.reviewed, base=branch.base_revision, head=head
    )
    return None if result is None else result.counted_lines


def test_pure_rebase_changes_nothing_since_review(tmp_path: Path) -> None:
    branch = _reviewed_branch(tmp_path)

    head = _rebase_onto_dev(branch.path)

    assert head != branch.reviewed
    assert _since_review(branch, head) == 0


def test_rebase_counts_only_the_edit_and_not_base_drift(tmp_path: Path) -> None:
    branch = _reviewed_branch(tmp_path)
    _rebase_onto_dev(branch.path)
    (branch.path / "src" / "app.py").write_text("value = 1\nfeature = 2\n", encoding="utf-8")

    head = _commit(branch.path, "address review")

    assert _since_review(branch, head) == 2


def test_commits_added_without_rebase_are_counted(tmp_path: Path) -> None:
    branch = _reviewed_branch(tmp_path)
    (branch.path / "src" / "new.py").write_text("added = 1\n" * 5, encoding="utf-8")

    head = _commit(branch.path, "follow-up")

    assert _since_review(branch, head) == 5


def test_merging_the_base_branch_changes_nothing_since_review(tmp_path: Path) -> None:
    branch = _reviewed_branch(tmp_path)
    _git(
        branch.path,
        "-c",
        "user.name=Repository Lint",
        "-c",
        "user.email=repository-lint@example.invalid",
        "merge",
        "--quiet",
        "--no-edit",
        "dev",
    )

    assert _since_review(branch, _git(branch.path, "rev-parse", "HEAD")) == 0


def test_conflict_resolution_is_counted_since_review(tmp_path: Path) -> None:
    branch = _reviewed_branch(tmp_path)
    _git(branch.path, "switch", "--quiet", "dev")
    (branch.path / "src" / "app.py").write_text("value = 9\n", encoding="utf-8")
    base = _commit(branch.path, "conflicting base change")
    _git(branch.path, "switch", "--quiet", "--detach", base)
    (branch.path / "src" / "app.py").write_text("value = 9\nfeature = 1\n", encoding="utf-8")
    head = _commit(branch.path, "rebased by hand")

    result = analyze_size_since_review(branch.path, reviewed=branch.reviewed, base=base, head=head)

    assert result is not None
    assert result.counted_lines > 0
    assert [item.path for item in result.files] == ["src/app.py"]


@pytest.mark.parametrize("path", ["tests/test_app.py", "package/conftest.py"])
def test_test_edits_since_review_are_counted(tmp_path: Path, path: str) -> None:
    branch = _reviewed_branch(tmp_path)
    target = branch.path / path
    target.parent.mkdir(exist_ok=True)
    target.write_text("assert True\n" * 40, encoding="utf-8")

    head = _commit(branch.path, "more tests")
    result = analyze_size_since_review(
        branch.path, reviewed=branch.reviewed, base=branch.base_revision, head=head
    )

    assert result is not None
    assert result.counted_lines == 40
    assert result.excluded_lines == 0


def test_diff_and_exclusion_attributes_since_review_use_replayed_tree(tmp_path: Path) -> None:
    branch = _reviewed_branch(tmp_path)
    attributes = branch.path / ".gitattributes"
    attributes.write_text("generated/** pr-size-excluded\nsrc/*.data -diff\n", encoding="utf-8")
    reviewed = _commit(branch.path, "reviewed binary policy")
    attributes.write_text("** pr-size-excluded\nsrc/new.py -diff\n", encoding="utf-8")
    (branch.path / "src" / "new.data").write_text("opaque data\n", encoding="utf-8")
    (branch.path / "src" / "new.py").write_text("review_me = True\n", encoding="utf-8")
    head = _commit(branch.path, "attempt policy bypass")

    result = analyze_size_since_review(
        branch.path, reviewed=reviewed, base=branch.base_revision, head=head
    )

    assert result is not None
    assert result.files == (
        PullRequestFileSize(".gitattributes", 2, 2, "production"),
        PullRequestFileSize("src/new.data", 0, 0, "binary"),
        PullRequestFileSize("src/new.py", 1, 0, "production"),
    )


def test_unavailable_reviewed_commit_cannot_be_measured(tmp_path: Path) -> None:
    branch = _reviewed_branch(tmp_path)

    result = analyze_size_since_review(
        branch.path, reviewed="f" * 40, base=branch.base_revision, head="HEAD"
    )

    assert result is None
