from typing import TYPE_CHECKING

from .errors import ConfigurationError


if TYPE_CHECKING:
    from .models import TerraformTestRoot


TERRAFORM_TEST_SUFFIXES = (".tftest.hcl", ".tftest.json")


def is_terraform_test_path(path: str) -> bool:
    return path.casefold().endswith(TERRAFORM_TEST_SUFFIXES)


def is_declared_terraform_test(path: str, roots: tuple[TerraformTestRoot, ...]) -> bool:
    return any(path.startswith(f"{root.path}/") for root in roots)


def validate_terraform_test_roots(
    roots: tuple[TerraformTestRoot, ...], tracked_paths: frozenset[str]
) -> None:
    if not roots:
        return
    tests = tuple(path for path in tracked_paths if is_terraform_test_path(path))
    for root in roots:
        if not any(is_declared_terraform_test(path, (root,)) for path in tests):
            ConfigurationError.fail(
                f"terraform_tests root must contain a tracked Terraform test file: {root.path}"
            )
