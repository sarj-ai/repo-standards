from __future__ import annotations

from dataclasses import replace
import io
import shutil
import subprocess
from typing import TYPE_CHECKING
import zipfile

import pytest
from typer.testing import CliRunner

from repo_standards.cli import app
from repo_standards.core.inspection import load_repository_snapshot
from repo_standards.core.rule_reviews import RuleVersion
from repo_standards.policy_sarj.migrations import MIGRATION_CONSOLIDATION_RULE_ID, migration_roots
from repo_standards.repository import RepositoryAnalysisRequest, analyze_repository
from repo_standards.repository.comparison import with_migration_comparison


if TYPE_CHECKING:
    from pathlib import Path


_RULE = "repository/artifacts/migration-consolidation"
_MANIFEST = f'repository_id = "example"\ncomponents = []\nenabled_rules = ["{_RULE}"]\n'
_DBMATE_SQL = "-- migrate:up\nSELECT 1;\n-- migrate:down\nSELECT 2;\n"


@pytest.mark.parametrize(
    ("paths", "expected"),
    [
        (("db/migrations/README.md",), ("db/migrations",)),
        (("db/migrations-old/001.sql", "src/migrations.py"), ()),
        (("tests/migrations/001.sql", "generated/migrations/002.sql"), ()),
        (
            ("db/migrations/nested/migrations/001.sql",),
            ("db/migrations", "db/migrations/nested/migrations"),
        ),
    ],
    ids=("non-sql-discovery", "near-misses", "nonproduction", "nested"),
)
def test_migration_root_discovery_preserves_directory_boundaries(
    paths: tuple[str, ...], expected: tuple[str, ...]
) -> None:
    assert migration_roots(None, paths) == expected


def _git(root: Path, *arguments: str) -> str:
    executable = shutil.which("git")
    assert executable is not None
    result = subprocess.run(
        (executable, "-C", str(root), *arguments),
        check=True,
        capture_output=True,
        text=True,
        timeout=10,
    )
    return result.stdout.strip()


def _write(root: Path, path: str, content: str = "SELECT 1;\n") -> None:
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content)


def _commit(root: Path) -> str:
    _git(root, "add", ".")
    _git(
        root,
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.invalid",
        "commit",
        "--quiet",
        "-m",
        "fixture",
    )
    return _git(root, "rev-parse", "HEAD")


@pytest.fixture
def repository(tmp_path: Path) -> Path:
    _git(tmp_path, "init", "--quiet")
    _write(tmp_path, ".repo-standards/repository.toml", _MANIFEST)
    _commit(tmp_path)
    return tmp_path


@pytest.mark.parametrize(
    ("paths", "expected"),
    [
        (("db/migrations/001.sql", "db/migrations/002.sql"), 1),
        (("db/migrations/001.sql",), 0),
        (("db/migrations/001.up.sql", "db/migrations/001.down.sql"), 0),
        (("db/migrations/up/001.sql", "db/migrations/down/001.sql"), 0),
        (("db/migrations/001.up.sql", "db/migrations/002.up.sql"), 1),
        (("db/migrations/V001__add.sql", "db/migrations/U1__add.sql"), 0),
        (("db/migrations/V001__add.sql", "db/migrations/U1.0__add.sql"), 0),
        (("db/migrations/V1__add.sql", "db/migrations/V2__other.sql"), 1),
        (("db/migrations/R__first.sql", "db/migrations/R__second.sql"), 0),
        (("prisma/migrations/001/migration.sql", "prisma/migrations/002/migration.sql"), 1),
        (("a/migrations/001.sql", "b/migrations/002.sql"), 0),
        (("db/migrations-old/001.sql", "db/migrations-old/002.sql"), 0),
        (("db/migrations/001.py", "db/migrations/002.py"), 0),
        (("db/migrations/snapshots/001.sql", "db/migrations/snapshots/002.sql"), 0),
        (("db/migrations/001.sql", "db/migrations/002.json"), 0),
    ],
)
def test_counts_new_logical_sql_revisions_per_stream(
    repository: Path, paths: tuple[str, ...], expected: int
) -> None:
    base = _git(repository, "rev-parse", "HEAD")
    for path in paths:
        _write(repository, path)
    _commit(repository)
    report = analyze_repository(RepositoryAnalysisRequest(root=repository, base_revision=base))
    assert report.completion == "complete"
    assert len(report.diagnostics) == expected
    if expected:
        assert report.diagnostics[0].severity == "warning"
        assert report.diagnostics[0].observed_value == 2
        assert report.diagnostics[0].expected_value == 1


def test_pr_comparison_covers_all_commits_and_ignores_untracked_files(repository: Path) -> None:
    base = _git(repository, "rev-parse", "HEAD")
    _write(repository, "migrations/001.sql")
    _commit(repository)
    _write(repository, "migrations/002.sql")
    _commit(repository)
    _write(repository, "migrations/003.sql")
    report = analyze_repository(RepositoryAnalysisRequest(root=repository, base_revision=base))
    assert len(report.diagnostics) == 1
    assert report.diagnostics[0].observed_value == 2
    assert {item.location.path for item in report.diagnostics[0].related_locations} == {
        "migrations/001.sql",
        "migrations/002.sql",
    }
    assert analyze_repository(RepositoryAnalysisRequest(root=repository)).diagnostics == ()
    result = CliRunner().invoke(app, ["report", str(repository), "--base", base])
    assert result.exit_code == 0, result.output
    assert _RULE in result.stdout


@pytest.mark.parametrize(
    "prefix",
    [
        "tests",
        "test",
        "testing",
        "__tests__",
        "fixtures",
        "fixture",
        "__fixtures__",
        "testdata",
        "examples",
        "example",
        "vendor",
        "node_modules",
        "generated",
    ],
)
def test_auto_discovery_ignores_nonproduction_migration_paths(
    repository: Path, prefix: str
) -> None:
    base = _git(repository, "rev-parse", "HEAD")
    for name in ("001.sql", "002.sql"):
        _write(repository, f"{prefix}/migrations/{name}")
    _commit(repository)
    report = analyze_repository(RepositoryAnalysisRequest(root=repository, base_revision=base))
    assert report.completion == "complete"
    assert report.diagnostics == ()


def test_explicit_migration_root_retains_ownership_in_a_nonproduction_path(
    repository: Path,
) -> None:
    manifest = _MANIFEST.replace("components = []", "") + (
        '\n[[components]]\nid = "db"\nkind = "migration-set"\n'
        'path = "tests/migrations"\nowner = "@example/database"\n'
    )
    _write(repository, ".repo-standards/repository.toml", manifest)
    base = _commit(repository)
    for name in ("001.sql", "002.sql"):
        _write(repository, f"tests/migrations/{name}")
    _commit(repository)
    report = analyze_repository(RepositoryAnalysisRequest(root=repository, base_revision=base))
    assert report.completion == "complete"
    assert len(report.diagnostics) == 1


def test_existing_revisions_and_added_rollback_are_not_new(repository: Path) -> None:
    _write(repository, "migrations/001.up.sql")
    base = _commit(repository)
    _write(repository, "migrations/001.up.sql", "SELECT 2;\n")
    _write(repository, "migrations/001.down.sql")
    _write(repository, "migrations/002.sql")
    _commit(repository)
    report = analyze_repository(RepositoryAnalysisRequest(root=repository, base_revision=base))
    assert report.completion == "complete"
    assert report.diagnostics == ()


def test_exact_renames_are_not_new_but_copies_are(repository: Path) -> None:
    _write(repository, "migrations/001.sql")
    base = _commit(repository)
    _git(repository, "mv", "migrations/001.sql", "migrations/002.sql")
    _write(repository, "migrations/003.sql", "SELECT 3;\n")
    _commit(repository)
    report = analyze_repository(RepositoryAnalysisRequest(root=repository, base_revision=base))
    assert report.diagnostics == ()
    _write(repository, "migrations/004.sql", "SELECT 3;\n")
    _commit(repository)
    report = analyze_repository(RepositoryAnalysisRequest(root=repository, base_revision=base))
    assert len(report.diagnostics) == 1


def test_staged_uses_selected_index_and_cannot_be_hidden_by_unstaged_deletions(
    repository: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    selected_index = repository / ".git/pending-index"
    monkeypatch.setenv("GIT_INDEX_FILE", str(selected_index))
    _git(repository, "read-tree", "HEAD")
    for path in ("migrations/001.sql", "migrations/002.sql"):
        _write(repository, path)
    _git(repository, "add", ".")
    selected_bytes = selected_index.read_bytes()
    (repository / "migrations/002.sql").unlink()
    report = analyze_repository(RepositoryAnalysisRequest(root=repository, staged=True))
    assert len(report.diagnostics) == 1
    assert selected_index.read_bytes() == selected_bytes


@pytest.mark.parametrize("stream", ["db/migrations", "database/changes"])
def test_reports_duplicate_dbmate_version_from_the_staged_tree(
    repository: Path, monkeypatch: pytest.MonkeyPatch, stream: str
) -> None:
    if stream == "database/changes":
        manifest = _MANIFEST.replace("components = []", "") + (
            '\n[[components]]\nid = "db"\nkind = "migration-set"\n'
            'path = "database/changes"\nowner = "@example/database"\n'
        )
        _write(repository, ".repo-standards/repository.toml", manifest)
    existing = f"{stream}/20260601120000_create_accounts.sql"
    added = f"{stream}/20260601120000_add_notifications.sql"
    _write(repository, existing, _DBMATE_SQL)
    _commit(repository)

    monkeypatch.setenv("GIT_INDEX_FILE", str(repository / ".git/pending-index"))
    _git(repository, "read-tree", "HEAD")
    _write(repository, added, _DBMATE_SQL.replace("SELECT 1", "SELECT 2"))
    _git(repository, "add", added)
    (repository / added).unlink()
    _write(repository, existing, "SELECT 3;\n")

    report = analyze_repository(RepositoryAnalysisRequest(root=repository, staged=True))
    assert report.completion == "complete"
    (diagnostic,) = report.diagnostics
    assert diagnostic.subject_kind == "duplicate-dbmate-version"
    assert diagnostic.severity == "warning"
    assert diagnostic.path == added
    assert diagnostic.observed == "20260601120000"
    assert diagnostic.manifest_anchor == f"migration_streams.{stream}"
    assert tuple(item.location.path for item in diagnostic.related_locations) == (existing,)


def test_two_new_dbmate_files_with_one_version_produce_only_the_collision_warning(
    repository: Path,
) -> None:
    base = _git(repository, "rev-parse", "HEAD")
    _write(repository, "db/migrations/20260601120000_create_accounts.sql", _DBMATE_SQL)
    _write(repository, "db/migrations/20260601120000_add_notifications.sql", _DBMATE_SQL)
    _commit(repository)
    report = analyze_repository(RepositoryAnalysisRequest(root=repository, base_revision=base))
    assert report.completion == "complete"
    assert [item.subject_kind for item in report.diagnostics] == ["duplicate-dbmate-version"]


@pytest.mark.parametrize(
    ("existing", "added", "content"),
    [
        (
            "db/migrations/20260601120000_create_accounts.sql",
            "db/migrations/20260601120001_add_notifications.sql",
            _DBMATE_SQL,
        ),
        (
            "db/migrations/20260601120000_create_accounts.sql",
            "events/migrations/20260601120000_add_notifications.sql",
            _DBMATE_SQL,
        ),
        (
            "db/migrations/20260601120000_create_accounts.sql",
            "db/migrations/archive/20260601120000_add_notifications.sql",
            _DBMATE_SQL,
        ),
        (
            "tests/migrations/20260601120000_create_accounts.sql",
            "tests/migrations/20260601120000_add_notifications.sql",
            _DBMATE_SQL,
        ),
        (
            "db/migrations/0001_create_accounts.sql",
            "db/migrations/0001_add_notifications.sql",
            "SELECT 1;\n",
        ),
        (
            "db/migrations/20260601120000_create_accounts.sql",
            "db/migrations/20260601120000_add_notifications.sql",
            "SELECT 1;\n",
        ),
        (
            "db/migrations/20260601120000_accounts.up.sql",
            "db/migrations/20260601120000_accounts.down.sql",
            "SELECT 1;\n",
        ),
    ],
    ids=("unique", "separate", "nested", "fixtures", "wrangler", "unmarked", "reversible"),
)
def test_dbmate_version_comparison_keeps_neighboring_layouts_clean(
    repository: Path, existing: str, added: str, content: str
) -> None:
    _write(repository, existing, content)
    base = _commit(repository)
    _write(repository, added, content)
    _commit(repository)
    report = analyze_repository(RepositoryAnalysisRequest(root=repository, base_revision=base))
    assert report.completion == "complete"
    assert report.diagnostics == ()


def test_existing_dbmate_collision_and_exact_move_do_not_warn(repository: Path) -> None:
    _write(repository, "db/migrations/20260601120000_create_accounts.sql", _DBMATE_SQL)
    _write(repository, "db/migrations/20260601120000_add_notifications.sql", _DBMATE_SQL)
    source = "events/migrations/20260601120000_create_events.sql"
    _write(repository, source, _DBMATE_SQL)
    base = _commit(repository)
    _git(repository, "mv", source, "events/migrations/20260601120000_create_event_log.sql")
    _write(repository, "db/migrations/20260601120000_create_accounts.sql", _DBMATE_SQL + "\n")
    _commit(repository)
    report = analyze_repository(RepositoryAnalysisRequest(root=repository, base_revision=base))
    assert report.completion == "complete"
    assert report.diagnostics == ()


def test_declared_custom_root_is_retained_from_base_manifest(repository: Path) -> None:
    manifest = _MANIFEST.replace("components = []", "") + (
        '\n[[components]]\nid = "db"\nkind = "migration-set"\n'
        'path = "database/changes"\nowner = "@example/database"\n'
    )
    _write(repository, ".repo-standards/repository.toml", manifest)
    base = _commit(repository)
    _write(repository, ".repo-standards/repository.toml", _MANIFEST)
    for path in ("database/changes/001.sql", "database/changes/002.sql"):
        _write(repository, path)
    _commit(repository)
    report = analyze_repository(RepositoryAnalysisRequest(root=repository, base_revision=base))
    assert report.completion == "complete"
    assert len(report.diagnostics) == 1


def test_missing_base_is_incomplete_only_when_rule_is_enabled(repository: Path) -> None:
    request = RepositoryAnalysisRequest(root=repository, base_revision="f" * 40)
    assert analyze_repository(request).completion == "incomplete"
    _write(
        repository,
        ".repo-standards/repository.toml",
        'repository_id = "example"\ncomponents = []\n',
    )
    _commit(repository)
    assert analyze_repository(request).completion == "complete"


def test_head_parent_root_cannot_hide_a_trusted_child_stream(repository: Path) -> None:
    component = (
        '\n[[components]]\nid = "db"\nkind = "migration-set"\n'
        'path = "database/changes"\nowner = "@example/database"\n'
    )
    manifest = _MANIFEST.replace("components = []", "") + component
    _write(repository, ".repo-standards/repository.toml", manifest)
    base = _commit(repository)
    _write(
        repository,
        ".repo-standards/repository.toml",
        manifest.replace('path = "database/changes"', 'path = "database"'),
    )
    for path in ("database/changes/001.sql", "database/changes/002.sql"):
        _write(repository, path)
    _commit(repository)
    report = analyze_repository(RepositoryAnalysisRequest(root=repository, base_revision=base))
    assert report.completion == "complete"
    assert len(report.diagnostics) == 1
    assert report.diagnostics[0].manifest_anchor == "migration_streams.database/changes"


def test_head_child_roots_cannot_split_a_trusted_prisma_stream(repository: Path) -> None:
    _write(repository, "prisma/migrations/000/migration.sql")
    base = _commit(repository)
    manifest = _MANIFEST.replace("components = []", "")
    for revision in ("001", "002"):
        manifest += (
            f'\n[[components]]\nid = "db-{revision}"\nkind = "migration-set"\n'
            f'path = "prisma/migrations/{revision}"\nowner = "@example/database"\n'
        )
        _write(repository, f"prisma/migrations/{revision}/migration.sql")
    _write(repository, ".repo-standards/repository.toml", manifest)
    _commit(repository)
    report = analyze_repository(RepositoryAnalysisRequest(root=repository, base_revision=base))
    assert report.completion == "complete"
    assert len(report.diagnostics) == 1
    assert report.diagnostics[0].manifest_anchor == "migration_streams.prisma/migrations"


def test_moving_an_existing_stream_does_not_reclassify_history(repository: Path) -> None:
    for path in ("old/migrations/001.sql", "old/migrations/002.sql"):
        _write(repository, path)
    base = _commit(repository)
    _git(repository, "mv", "old", "new")
    _commit(repository)
    report = analyze_repository(RepositoryAnalysisRequest(root=repository, base_revision=base))
    assert report.completion == "complete"
    assert report.diagnostics == ()


def test_deleting_then_readding_base_revision_does_not_create_a_new_revision(
    repository: Path,
) -> None:
    _write(repository, "migrations/001.sql")
    base = _commit(repository)
    _git(repository, "rm", "migrations/001.sql")
    _commit(repository)
    _write(repository, "migrations/001.sql", "SELECT 2;\n")
    _write(repository, "migrations/002.sql")
    _commit(repository)
    report = analyze_repository(RepositoryAnalysisRequest(root=repository, base_revision=base))
    assert report.completion == "complete"
    assert report.diagnostics == ()


def test_root_commit_and_unborn_index_use_an_empty_base(tmp_path: Path) -> None:
    _git(tmp_path, "init", "--quiet")
    _write(tmp_path, ".repo-standards/repository.toml", _MANIFEST)
    _write(tmp_path, "migrations/001.sql")
    _write(tmp_path, "migrations/002.sql")
    _git(tmp_path, "add", ".")
    staged = analyze_repository(RepositoryAnalysisRequest(root=tmp_path, staged=True))
    assert staged.completion == "complete"
    assert len(staged.diagnostics) == 1
    _commit(tmp_path)
    committed = analyze_repository(RepositoryAnalysisRequest(root=tmp_path))
    assert committed.completion == "complete"
    assert len(committed.diagnostics) == 1


@pytest.mark.parametrize(
    "prefix",
    [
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
        "FIXTURES",
    ],
)
def test_auto_root_exclusions_also_apply_inside_discovered_stream(
    repository: Path, prefix: str
) -> None:
    base = _git(repository, "rev-parse", "HEAD")
    for path in ("migrations/001/migration.sql", f"migrations/{prefix}/migration.sql"):
        _write(repository, path)
    _commit(repository)
    automatic = analyze_repository(RepositoryAnalysisRequest(root=repository, base_revision=base))
    assert automatic.completion == "complete"
    assert automatic.diagnostics == ()

    manifest = _MANIFEST.replace("components = []", "") + (
        '\n[[components]]\nid = "db"\nkind = "migration-set"\n'
        'path = "migrations"\nowner = "@example/database"\n'
    )
    _write(repository, ".repo-standards/repository.toml", manifest)
    _commit(repository)
    explicit = analyze_repository(RepositoryAnalysisRequest(root=repository, base_revision=base))
    assert explicit.completion == "complete"
    assert len(explicit.diagnostics) == 1
    assert explicit.diagnostics[0].observed_value == 2


@pytest.mark.parametrize("head_root", [None, "database/changes"])
def test_base_explicit_root_keeps_excluded_descendants_authoritative(
    repository: Path, head_root: str | None
) -> None:
    manifest = _MANIFEST.replace("components = []", "") + (
        '\n[[components]]\nid = "db"\nkind = "migration-set"\n'
        'path = "migrations"\nowner = "@example/database"\n'
    )
    _write(repository, ".repo-standards/repository.toml", manifest)
    base = _commit(repository)
    head_manifest = (
        _MANIFEST
        if head_root is None
        else manifest.replace('path = "migrations"', f'path = "{head_root}"')
    )
    _write(repository, ".repo-standards/repository.toml", head_manifest)
    for path in ("migrations/001/migration.sql", "migrations/fixtures/migration.sql"):
        _write(repository, path)
    _commit(repository)
    report = analyze_repository(RepositoryAnalysisRequest(root=repository, base_revision=base))
    assert report.completion == "complete"
    assert len(report.diagnostics) == 1
    assert report.diagnostics[0].observed_value == 2
    assert report.diagnostics[0].manifest_anchor == "migration_streams.migrations"


def test_nested_explicit_authority_does_not_split_a_trusted_automatic_root(
    repository: Path,
) -> None:
    _write(repository, "migrations/000.sql")
    base = _commit(repository)
    for path in ("migrations/001/migration.sql", "migrations/fixtures/migration.sql"):
        _write(repository, path)
    _commit(repository)
    automatic = analyze_repository(RepositoryAnalysisRequest(root=repository, base_revision=base))
    assert automatic.completion == "complete"
    assert automatic.diagnostics == ()

    manifest = _MANIFEST.replace("components = []", "") + (
        '\n[[components]]\nid = "db"\nkind = "migration-set"\n'
        'path = "migrations/fixtures"\nowner = "@example/database"\n'
    )
    _write(repository, ".repo-standards/repository.toml", manifest)
    _commit(repository)
    explicit = analyze_repository(RepositoryAnalysisRequest(root=repository, base_revision=base))
    assert explicit.completion == "complete"
    assert len(explicit.diagnostics) == 1
    assert explicit.diagnostics[0].observed_value == 2
    assert explicit.diagnostics[0].manifest_anchor == "migration_streams.migrations"


_COLUMN = (
    "-- migrate:up\nALTER TABLE t ADD COLUMN c uuid;\n\n"
    "-- migrate:down\nALTER TABLE t DROP COLUMN c;\n"
)
_INDEX_UP = "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_c ON t (c)\nWHERE c IS NOT NULL;\n"
_INDEX_DOWN = "DROP INDEX CONCURRENTLY IF EXISTS idx_c;\n"
_LONE_INDEX = (
    f"-- migrate:up transaction:false\n-- why\n{_INDEX_UP}\n"
    f"-- migrate:down transaction:false\n{_INDEX_DOWN}"
)


@pytest.mark.parametrize(
    ("second", "expected"),
    [
        (_LONE_INDEX, 0),
        (_COLUMN, 1),
        (f"-- migrate:up transaction:false\n{_INDEX_UP}ANALYZE t;\n-- migrate:down\n", 1),
        (f"-- migrate:up\n{_INDEX_UP}\n-- migrate:down\n{_INDEX_DOWN}", 1),
        (f"-- migrate:up transaction:false\n{_INDEX_UP}\n-- migrate:down\nDROP TABLE t;\n", 1),
    ],
)
def test_lone_concurrent_index_revision_is_not_consolidatable(
    repository: Path, second: str, expected: int
) -> None:
    base = _git(repository, "rev-parse", "HEAD")
    _write(repository, "db/migrations/001_column.sql", _COLUMN)
    _write(repository, "db/migrations/002_index.sql", second)
    _commit(repository)
    report = analyze_repository(RepositoryAnalysisRequest(root=repository, base_revision=base))
    assert report.completion == "complete"
    assert len(report.diagnostics) == expected


def _wheel(sql: str, *names: str) -> bytes:
    content = io.BytesIO()
    with zipfile.ZipFile(content, "w") as archive:
        for name in names:
            archive.writestr(f"package/migrations/{name}", sql)
    return content.getvalue()


@pytest.mark.parametrize(
    ("path", "wheel", "expected"),
    [
        pytest.param(
            "engine/a.whl", _wheel(_COLUMN, "001.sql", "002.sql", "003.sql"), [], id="copied"
        ),
        pytest.param("engine/a.whl", _wheel(_COLUMN, "001.sql"), [2], id="two-local"),
        pytest.param(
            "engine/a.whl", _wheel(_LONE_INDEX, "001.sql", "002.sql", "003.sql"), [3], id="edited"
        ),
        pytest.param(
            "other/a.whl", _wheel(_COLUMN, "001.sql", "002.sql", "003.sql"), [3], id="elsewhere"
        ),
        pytest.param("engine/a.whl", b"not a wheel", [3], id="unreadable"),
    ],
)
def test_migrations_copied_from_the_wheel_beside_them_are_not_counted(
    repository: Path, path: str, wheel: bytes, expected: list[int]
) -> None:
    base = _git(repository, "rev-parse", "HEAD")
    for name in ("001.sql", "002.sql", "003.sql"):
        _write(repository, f"engine/migrations/{name}", _COLUMN)
    target = repository / path
    target.parent.mkdir(exist_ok=True)
    target.write_bytes(wheel)
    _commit(repository)
    report = analyze_repository(RepositoryAnalysisRequest(root=repository, base_revision=base))
    assert report.completion == "complete"
    assert [item.observed_value for item in report.diagnostics] == expected


_VALIDATE_BODY = (
    "BEGIN;\nSET LOCAL lock_timeout = '5s';\nSET LOCAL statement_timeout = '300s';\n\n"
    "ALTER TABLE t VALIDATE CONSTRAINT t_c_fkey;\nALTER TABLE u VALIDATE CONSTRAINT u_c_fkey;\n"
    "COMMIT;\n"
)
_VALIDATE_DOWN = (
    "-- migrate:down\nSET LOCAL lock_timeout = '5s';\n"
    "ALTER TABLE t DROP CONSTRAINT IF EXISTS t_c_fkey, "
    "ADD CONSTRAINT t_c_fkey FOREIGN KEY (c) REFERENCES u (id) NOT VALID;\n"
)
_UP_HEAD = "-- migrate:up transaction:false\n"
_UPDATE = "UPDATE t SET c = 1;\n\n"
_VALIDATE_WITH_UPDATE = _UP_HEAD + _VALIDATE_BODY + _UPDATE + _VALIDATE_DOWN


@pytest.mark.parametrize(
    ("second", "expected"),
    [
        (f"-- migrate:up transaction:false\n{_VALIDATE_BODY}\n{_VALIDATE_DOWN}", 0),
        (f"-- migrate:up\n{_VALIDATE_BODY}\n{_VALIDATE_DOWN}", 1),
        (_VALIDATE_WITH_UPDATE, 1),
    ],
)
def test_validate_only_revision_is_not_consolidatable(
    repository: Path, second: str, expected: int
) -> None:
    base = _git(repository, "rev-parse", "HEAD")
    _write(repository, "db/migrations/001_column.sql", _COLUMN)
    _write(repository, "db/migrations/002_validate.sql", second)
    _commit(repository)
    report = analyze_repository(RepositoryAnalysisRequest(root=repository, base_revision=base))
    assert report.completion == "complete"
    assert len(report.diagnostics) == expected


def test_index_and_validate_only_revisions_are_both_skipped(repository: Path) -> None:
    base = _git(repository, "rev-parse", "HEAD")
    _write(repository, "db/migrations/001_column.sql", _COLUMN)
    _write(repository, "db/migrations/002_index.sql", _LONE_INDEX)
    _write(
        repository,
        "db/migrations/003_validate.sql",
        f"-- migrate:up transaction:false\n{_VALIDATE_BODY}\n{_VALIDATE_DOWN}",
    )
    _commit(repository)
    report = analyze_repository(RepositoryAnalysisRequest(root=repository, base_revision=base))
    assert report.completion == "complete"
    assert len(report.diagnostics) == 0


@pytest.mark.parametrize("previous_flag", [False, True])
def test_migration_comparison_recomputes_flags_without_mutating_input(
    repository: Path, previous_flag: bool
) -> None:
    _write(repository, "README.md", "Repository\n")
    _write(repository, "db/migrations/001_index.sql", _LONE_INDEX)
    base = _commit(repository)
    _write(repository, "db/migrations/002_column.sql", _COLUMN)
    _write(repository, "db/migrations/003_index.sql", _LONE_INDEX)
    _commit(repository)
    snapshot = load_repository_snapshot(repository)
    snapshot = replace(
        snapshot,
        inspection=replace(
            snapshot.inspection,
            tracked_files=tuple(
                replace(item, non_consolidatable=previous_flag)
                for item in snapshot.inspection.tracked_files
            ),
        ),
    )

    compared = with_migration_comparison(
        repository,
        snapshot,
        enabled_rules=frozenset({RuleVersion(MIGRATION_CONSOLIDATION_RULE_ID, 1)}),
        base_revision=base,
    )

    assert compared.migration_comparison is not None
    assert {
        item.path for item in compared.migration_comparison.head_files if item.non_consolidatable
    } == {"db/migrations/003_index.sql"}
    assert all(
        item.non_consolidatable is previous_flag for item in snapshot.inspection.tracked_files
    )
