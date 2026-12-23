import json

import pytest

from repo_standards.core.canonical import scope_digest
from repo_standards.core.errors import ConfigurationError
from repo_standards.core.parser import parse_manifest_bytes
from repo_standards.core.terraform_tests import validate_terraform_test_roots


_BASE = 'repository_id = "example-repository"\ncomponents = []\n'


def _manifest(*records: dict[str, str]) -> bytes:
    return (
        _BASE
        + "".join(
            "\n[[terraform_tests.roots]]\n"
            + "".join(
                f"{key} = {json.dumps(value, ensure_ascii=False)}\n" for key, value in item.items()
            )
            for item in records
        )
    ).encode()


_ROOT = {"path": "iac", "reason": "Only coverage of IAM and SQL hardening."}


def test_declared_roots_parse_and_change_the_scope_digest() -> None:
    declared = parse_manifest_bytes(_manifest(_ROOT))
    undeclared = parse_manifest_bytes(_manifest())
    assert [(root.path, root.reason) for root in declared.terraform_test_roots] == [
        (_ROOT["path"], _ROOT["reason"])
    ]
    assert undeclared.terraform_test_roots == ()
    assert scope_digest(declared) != scope_digest(undeclared)


@pytest.mark.parametrize("path", [".", "/iac", "./iac", "iac/", "a//b", "../iac", "a\\b", ""])
def test_roots_require_an_exact_directory_below_the_repository(path: str) -> None:
    with pytest.raises(ConfigurationError):
        parse_manifest_bytes(_manifest({**_ROOT, "path": path}))


@pytest.mark.parametrize(
    "records",
    [
        pytest.param(({**_ROOT, "reason": " "},), id="blank-reason"),
        pytest.param(({"path": "iac"},), id="missing-reason"),
        pytest.param(({**_ROOT, "owner": "team"},), id="unknown-field"),
        pytest.param((_ROOT, _ROOT), id="duplicate"),
    ],
)
def test_invalid_root_records_are_rejected(records: tuple[dict[str, str], ...]) -> None:
    with pytest.raises(ConfigurationError):
        parse_manifest_bytes(_manifest(*records))


@pytest.mark.parametrize(
    "tracked",
    [
        pytest.param("iac/main.tf", id="no-tests-left"),
        pytest.param("iac-benchmark/tests/a.tftest.hcl", id="sibling-prefix"),
    ],
)
def test_a_root_without_a_tracked_test_is_stale(tracked: str) -> None:
    roots = parse_manifest_bytes(_manifest(_ROOT)).terraform_test_roots
    validate_terraform_test_roots(roots, frozenset({"iac/tests/a.tftest.hcl"}))
    with pytest.raises(ConfigurationError, match="must contain a tracked"):
        validate_terraform_test_roots(roots, frozenset({tracked}))
