from __future__ import annotations

from enum import StrEnum
from itertools import pairwise
from pathlib import PurePosixPath
import re
from types import MappingProxyType
from typing import TYPE_CHECKING, ClassVar, Final, Literal, NamedTuple

from repo_standards.core.canonical import (
    ComponentIndex,
    canonical_json,
    workspace_pattern_matches,
)
from repo_standards.core.models import (
    Component,
    ComponentId,
    Diagnostic,
    ExampleLanguage,
    FixtureId,
    PackageEvidence,
    PolicyId,
    Remediation,
    RepositorySnapshot,
    Rule,
    RuleExamplePair,
    RuleId,
    Severity,
    WorkspaceEvidence,
)
from repo_standards.core.taxonomy import (
    ARTIFACTS,
    CHANGE_SAFETY,
    DOCUMENTATION,
    taxonomy,
)
from repo_standards.core.terraform_tests import (
    is_declared_terraform_test,
    is_terraform_test_path,
)

from .documentation import (
    ADDED_MARKDOWN_RULE_ID,
    GENERATED_DOCUMENTATION_RULE_ID,
    LOCAL_LINKS_RULE_ID,
    MAKE_TARGETS_RULE_ID,
    MARKDOWN_ONLY_RULE_ID,
    MARKDOWN_WORD_GROWTH_RULE_ID,
    added_markdown_diagnostics,
    generated_documentation_diagnostics,
    local_link_diagnostics,
    make_target_diagnostics,
    markdown_only_diagnostics,
    markdown_word_growth_diagnostics,
)
from .frontend import (
    CONFLICTING_FRONTEND_CONFIGS_RULE_ID,
    LEGACY_STYLESHEETS_RULE_ID,
    NEXTJS_ROUTE_BOUNDARIES_RULE_ID,
    NEXTJS_ROUTER_TOPOLOGY_RULE_ID,
    UNREFERENCED_PUBLIC_ASSETS_RULE_ID,
    conflicting_frontend_configs_diagnostics,
    legacy_stylesheets_diagnostics,
    nextjs_route_boundaries_diagnostics,
    nextjs_router_topology_diagnostics,
    unreferenced_public_assets_diagnostics,
)
from .images import UNDECLARED_IMAGES_RULE_ID, image_diagnostics
from .javascript import UNTYPED_JAVASCRIPT_RULE_ID, javascript_diagnostics
from .local_residue import LOCAL_RESIDUE_RULE_ID, local_residue_diagnostics
from .makefiles import MAKEFILE_GROWTH_RULE_ID, makefile_diagnostics
from .migrations import MIGRATION_CONSOLIDATION_RULE_ID, migration_diagnostics
from .pull_request_templates import (
    PULL_REQUEST_TEMPLATE_SECTIONS_RULE_ID,
    pull_request_template_diagnostics,
)
from .scripts import UNREFERENCED_SCRIPT_RULE_ID, unreferenced_script_diagnostics
from .spec import (
    PATH_TEMPLATES,
    PROFILE_ID,
    PolicySpec,
    ProfileId,
    RuleClassification,
    RuleGovernance,
    RuleMaturity,
)
from .terraform import (
    MODULE_CLUSTER_RULE_ID,
    MODULE_LAYOUT_RULE_ID,
    module_cluster_diagnostics,
    module_layout_diagnostics,
)


if TYPE_CHECKING:
    from collections.abc import Collection, Mapping


class _ArtifactRoots(NamedTuple):
    packages: frozenset[str]
    python_imports: frozenset[str]
    standalone: frozenset[str]
    terraform: frozenset[str]


class ComponentKind(StrEnum):
    """Closed component kinds understood by the Sarj policy."""

    APPLICATION = "application"
    PRODUCT_LIBRARY = "product-library"
    SHARED_LIBRARY = "shared-library"
    FOUNDATION_SERVICE = "foundation-service"
    CONTRACT = "contract"
    GENERATED_CLIENT = "generated-client"
    MIGRATION_SET = "migration-set"
    TERRAFORM_ROOT = "terraform-root"
    CLOUD_BUILD = "cloud-build"
    KUBERNETES = "kubernetes"
    CLOUDFLARE = "cloudflare"
    TOOL = "tool"


EDGE_KINDS = frozenset(
    {
        "source-import",
        "package-dependency",
        "build-input",
        "generates",
        "implements-contract",
        "runtime-call",
        "deploys",
        "owns-data",
        "applies-migration",
        "terraform-consumes",
        "ci-validates",
    }
)
_DOCUMENTATION_ROOTS = frozenset({"adr", "architecture", "docs"})
_PACKAGE_DOCUMENT_NAMES = frozenset(
    {
        "CHANGELOG.md",
        "CODE_OF_CONDUCT.md",
        "CONTRIBUTING.md",
        "HISTORY.md",
        "LICENSE.md",
        "README.md",
        "SECURITY.md",
    }
)
_AGENT_CONTRACT_NAMES = frozenset({"AGENTS.md", "CLAUDE.md", "SKILL.md"})
_AGENT_CONTRACT_ROOTS = (
    (".agents", "skills"),
    (".claude", "commands"),
    (".claude", "skills"),
    (".codex", "skills"),
)
_RETIRED_IAC_VERIFIER_NAMES = frozenset({"verify-dev-apply-plan.jq"})
_ENV_SCHEMA_SUFFIXES = (
    ".schema",
    ".schema.json",
    ".schema.toml",
    ".schema.yaml",
    ".schema.yml",
)
_ENV_EXAMPLE_SUFFIXES = (".example", ".sample", ".template")
_TFVARS_EXAMPLE_SUFFIXES = tuple(f".tfvars{suffix}" for suffix in _ENV_EXAMPLE_SUFFIXES)
_DERIVED_ENV_BASENAMES = frozenset(
    {
        *(f"{kind}.env" for kind in ("example", "sample", "template")),
        *(f"env.{kind}" for kind in ("example", "sample", "template")),
    }
)
_DERIVED_BACKEND_BASENAMES = frozenset(f"backend.conf{suffix}" for suffix in _ENV_EXAMPLE_SUFFIXES)
_MANAGED_BASELINE_BASENAMES = frozenset({"diagnostic-baseline.json", "suppression-baseline.json"})
_EXECUTABLE_SCRIPT_EXTENSIONS = frozenset(
    {"bash", "cjs", "cts", "jq", "js", "jsx", "mjs", "mts", "py", "sh", "ts", "tsx", "zsh"}
)
_CROSS_PACKAGE_DUPLICATE_EXTENSIONS = _EXECUTABLE_SCRIPT_EXTENSIONS | frozenset({"css", "svg"})
_PACKAGE_TEST_DIRECTORY_NAMES = frozenset({"spec", "specs", "test", "tests", "__tests__"})
_SCRIPT_TEST_DIRECTORIES_RULE_ID = RuleId("repository/artifacts/script-test-directories")
_BESPOKE_VERIFIERS_RULE_ID = RuleId("repository/artifacts/bespoke-iac-verifiers")
_TERRAFORM_TEST_FILES_RULE_ID = RuleId("repository/artifacts/terraform-test-files")
CROSS_PACKAGE_DUPLICATES_RULE_ID = RuleId("repository/artifacts/cross-package-duplicates")
_CONVENTIONAL_OPERATIONAL_ROOTS = frozenset(
    {
        "cloudbuild",
        "ci",
        "deploy",
        "deployments",
        "examples",
        "iac",
        "infra",
        "k8s",
        "ops",
        "samples",
        "scripts",
        "templates",
        "terraform",
        "tools",
    }
)
_NESTED_OPERATIONAL_DIRECTORY_NAMES = frozenset(
    {"cloudbuild", "ci", "deploy", "deployments", "iac", "infra", "k8s", "ops", "terraform"}
)
_NON_OPERATIONAL_COMPONENT_KINDS = frozenset(
    {
        "application",
        "contract",
        "foundation-service",
        "generated-client",
        "product-library",
        "shared-library",
        "tool",
    }
)


def _example(  # ruff: ignore[too-many-parameters] - keyword-only declarative fixture
    *,
    example_id: str,
    title: str,
    language: ExampleLanguage,
    before: str,
    after: str,
    expected_severity: Severity = "error",
) -> RuleExamplePair:
    return RuleExamplePair(
        example_id=FixtureId(example_id),
        title=title,
        language=language,
        before=before,
        after=after,
        expected_severity=expected_severity,
    )


def _tracked_files_example(*paths: str, manifest: str | None = None) -> str:
    return canonical_json(
        {
            "tracked": paths,
            "manifest": manifest
            if manifest is not None
            else 'repository_id = "example-repository"\ncomponents = []\n',
        }
    )


RULES = (
    Rule(
        rule_id=UNREFERENCED_SCRIPT_RULE_ID,
        version=2,
        default_severity="error",
        title="Keep tracked scripts connected to a caller",
        description=(
            "Scripts under scripts, bin, tools or hack need a tracked caller. "
            "Paths, including shell-variable roots, imports, Make recipes, hook roots and "
            "Markdown mentions count; baselines and suppression ledgers do not. Tests, "
            "fixtures and generated files are excluded as candidates. A script cannot "
            "establish its own use."
        ),
        why="Scripts with no caller accumulate and can outlive the workflows they served.",
        fix=(
            "Remove the unused script or link it from its runbook. Record a one-off "
            "script as a dated exception; analysis fails once it expires."
        ),
        taxonomy=taxonomy(CHANGE_SAFETY, ARTIFACTS),
        examples=(
            _example(
                example_id="sarj-unreferenced-script",
                title="A runbook names a manual script",
                language="json",
                before='{"tracked":["scripts/run.py"],"readme":"Run the release check."}',
                after='{"tracked":["scripts/run.py"],"readme":"Run scripts/run.py."}',
            ),
        ),
    ),
    Rule(
        rule_id=MODULE_CLUSTER_RULE_ID,
        version=1,
        default_severity="warning",
        title="Review Terraform filename clusters for cohesive modules",
        description=(
            "Warn for at least three tracked Terraform files sharing a meaningful prefix or "
            "suffix in one module folder. Conventional names and vendor/generated/example/fixture "
            "trees are excluded. One advisory covers overlapping clusters. "
            "Names cannot prove cohesion."
        ),
        why="Repeated capability names can expose an interface boundary worth reviewing.",
        references=(
            "https://developer.hashicorp.com/terraform/language/modules/develop/composition",
            "https://developer.hashicorp.com/terraform/language/modules/develop/structure",
        ),
        fix=(
            "Review cohesion, coupling and meaningful duplication with semantic analysis. Preserve "
            "flat composition. Never extract from names alone; address changes require reviewed "
            "state migration and fixture plans. No autofix."
        ),
        taxonomy=taxonomy(CHANGE_SAFETY, ARTIFACTS),
        examples=(
            _example(
                example_id="sarj-terraform-module-cluster",
                title="Review a named capability cluster",
                language="json",
                before=_tracked_files_example(
                    "infra/query-dns.tf", "infra/query-service.tf", "infra/query-access.tf"
                ),
                after=_tracked_files_example(
                    "infra/query/main.tf", "infra/query/variables.tf", "infra/query/outputs.tf"
                ),
                expected_severity="warning",
            ),
        ),
    ),
    Rule(
        rule_id=MODULE_LAYOUT_RULE_ID,
        version=1,
        default_severity="error",
        title="Keep Terraform interfaces inside their owning component module",
        description=(
            "Find Terraform sources in variables/ or outputs/ immediately below another module. "
            "These folders do not load into their parent. Separately declared terraform-root "
            "components remain valid; semantic declaration placement belongs in Code Standards."
        ),
        why="Declaration-kind subdirectories can silently stop the parent evaluating declarations.",
        references=(
            "https://developer.hashicorp.com/terraform/language/files",
            "https://developer.hashicorp.com/terraform/language/modules/develop/structure",
        ),
        fix=(
            "Use a cohesive component module with canonical interface files, or declare a real "
            "separately invoked component in the existing repository contract. Do not require "
            "empty files or relocate tfvars, entrypoints, providers or backends. No automatic "
            "module movement."
        ),
        taxonomy=taxonomy(CHANGE_SAFETY, ARTIFACTS),
        examples=(
            _example(
                example_id="sarj-terraform-module-layout",
                title="Keep declarations in the owning module folder",
                language="json",
                before=_tracked_files_example("infra/main.tf", "infra/variables/region.tf"),
                after=_tracked_files_example("infra/main.tf", "infra/variables.tf"),
                expected_severity="error",
            ),
        ),
    ),
    Rule(
        rule_id=MARKDOWN_ONLY_RULE_ID,
        version=1,
        default_severity="warning",
        title="Review standalone Markdown-only changes",
        description=(
            "With an explicit Git base, warn once when every changed old and new path is a "
            "regular .md or .mdx file, case-insensitively. Existing-page edits and deletions "
            "count; empty comparisons, mixed source changes and nonregular paths do not warn. "
            "Native repository inspection retains its separate symlink restrictions. "
            "An added-page budget finding takes precedence when both rules are enabled."
        ),
        why="Standalone task notes and prose-only changes can create review and maintenance noise.",
        fix=(
            "Keep necessary documentation with its implementation when practical. Retain "
            "required guides and useful correction-only PRs after review. Do not delete or "
            "rename content to silence this advisory. Requires --base; staged, last-commit "
            "and worktree-only scans do not establish the full PR boundary. No autofix."
        ),
        taxonomy=taxonomy(CHANGE_SAFETY, DOCUMENTATION),
        examples=(
            _example(
                example_id="sarj-documentation-markdown-only-change",
                title="Review an existing-page-only change",
                language="json",
                before='{"changed":["README.md"]}',
                after='{"changed":["README.md","src/app.py"]}',
                expected_severity="warning",
            ),
        ),
    ),
    Rule(
        rule_id=ADDED_MARKDOWN_RULE_ID,
        version=1,
        default_severity="error",
        title="Review new Markdown pages against the trusted documentation budget",
        description=(
            "Compare exact Git paths with the base tree or HEAD for staged checks. New .md "
            "and .mdx paths, case-insensitively, count toward documentation.maximum_added_pages "
            "(default zero). Only exact addition_exemptions from the base manifest apply; "
            "a candidate cannot authorize its own additions. Renamed and copied destinations "
            "count as new paths. Existing-page edits, deletions, non-Markdown files and paths "
            "under the base manifest's documentation.generated outputs pass."
        ),
        why=(
            "New notes, reports and duplicated guides increase review and maintenance noise. "
            "Required documentation can justify another page through the trusted base budget "
            "or an exact addition exemption; a candidate cannot authorize itself."
        ),
        fix=(
            "Prefer the existing canonical document or native CLI help. Keep private audit "
            "artifacts outside source. Review necessary pages using the existing documentation "
            "budget; do not rename files or delete required contracts to bypass review. "
            "Use --base for branch-wide comparison. No content rewrite or autofix is offered."
        ),
        taxonomy=taxonomy(CHANGE_SAFETY, DOCUMENTATION),
        examples=(
            _example(
                example_id="sarj-documentation-added-markdown",
                title="Update an existing guide instead of adding another page",
                language="json",
                before='{"base":["README.md"],"head":["README.md","docs/notes.md"]}',
                after='{"base":["README.md"],"head":["README.md"]}',
                expected_severity="error",
            ),
        ),
    ),
    Rule(
        rule_id=MARKDOWN_WORD_GROWTH_RULE_ID,
        version=1,
        default_severity="warning",
        title="Keep net tracked Markdown growth within the trusted word budget",
        description=(
            "Compare whitespace-separated words in every tracked .md and .mdx file, "
            "case-insensitively, outside the base manifest's documentation.generated outputs, "
            "with the base tree or HEAD for staged checks. Deletions "
            "offset additions and unchanged content is neutral wherever it moves. Warn once "
            "when net growth exceeds documentation.maximum_added_words from the base manifest "
            "(default 150); a candidate cannot raise its own budget."
        ),
        why=(
            "Documentation that only grows accumulates stale and duplicated context that "
            "readers and agents must load. A small net budget admits a short update with "
            "ordinary changes while larger additions replace existing text."
        ),
        fix=(
            "Trim or replace existing Markdown so net growth fits the budget: delete stale or "
            "duplicated text, link the canonical page, or move checkable guidance into rules "
            "or CLI help. Raise the base budget in a separate reviewed change when growth is "
            "required. Use --base for branch-wide comparison. No autofix."
        ),
        taxonomy=taxonomy(CHANGE_SAFETY, DOCUMENTATION),
        examples=(
            _example(
                example_id="sarj-documentation-markdown-word-growth",
                title="Replace text instead of appending more",
                language="json",
                before='{"added_words":400}',
                after='{"added_words":40}',
                expected_severity="warning",
            ),
        ),
    ),
    Rule(
        rule_id=GENERATED_DOCUMENTATION_RULE_ID,
        version=2,
        default_severity="warning",
        title="Change generated documentation only through its declared generator",
        description=(
            "Each documentation.generated entry names a tracked output path (file or "
            "directory), the tracked source path that its command regenerates it from, and "
            "the command. Warn when the source or output is not tracked, or when the Git "
            "comparison changes the output while nothing under the source changes. Changes "
            "under any declared output do not count as source changes. Also warn for each "
            "tracked Markdown file that Git attributes mark linguist-generated outside every "
            "declared output."
        ),
        why=(
            "A hand edit to generated documentation drifts from its owner and is lost at the "
            "next regeneration; a declaration whose generator is gone leaves readers trusting "
            "a page nothing maintains."
        ),
        fix=(
            "Change the declared source and rerun the declared command, committing both. "
            "Update or remove the entry when the generator moves or the page becomes "
            "hand-maintained. Declare linguist-generated Markdown or drop the attribute. "
            "No autofix."
        ),
        taxonomy=taxonomy(CHANGE_SAFETY, DOCUMENTATION),
        examples=(
            _example(
                example_id="sarj-documentation-generated-sources",
                title="Regenerate documentation from its source",
                language="json",
                before='{"changed":["docs/api.md"]}',
                after='{"changed":["docs/api.md","openapi.json"]}',
                expected_severity="warning",
            ),
        ),
    ),
    Rule(
        rule_id=LOCAL_LINKS_RULE_ID,
        version=3,
        default_severity="warning",
        title="Point relative Markdown links at tracked paths",
        description=(
            "Read every tracked .md file and resolve each relative inline link and reference "
            "definition, without its #fragment and ?query, against the file's directory. Warn "
            "once per file and target that is neither a tracked file nor a directory holding "
            "one, whose #fragment matches no GitHub heading slug or HTML id/name in its tracked "
            ".md target, or whose link text is a different .md filename than the target. Code "
            "blocks, code spans, URLs with a scheme, same-page #fragments and root-relative / "
            "links are skipped, as are #L line fragments and ?query links for anchors. In a Git "
            "comparison, also warn once per unchanged file and code span that is a path of two "
            "or more components ending a removed file's path and no tracked path."
        ),
        why=(
            "Deleting or moving a page leaves links elsewhere pointing nowhere, so readers and "
            "agents lose the canonical copy the link promised."
        ),
        fix=(
            "Point the link and its text at the page's current tracked path and heading, remove "
            "it when the target was deleted, or use an absolute URL for content outside the "
            "repository. No autofix."
        ),
        taxonomy=taxonomy(CHANGE_SAFETY, DOCUMENTATION),
        examples=(
            _example(
                example_id="sarj-documentation-local-links",
                title="Link the page at its tracked path",
                language="json",
                before='{"tracked":["docs/guide.md"],"readme":"[Guide](docs/old.md)"}',
                after='{"tracked":["docs/guide.md"],"readme":"[Guide](docs/guide.md)"}',
                expected_severity="warning",
            ),
        ),
    ),
    Rule(
        rule_id=MAKE_TARGETS_RULE_ID,
        version=1,
        default_severity="warning",
        title="Name existing Make targets in Markdown commands",
        description=(
            "Read `make [-C <dir>] <target>` commands in code spans and shell code blocks of "
            "every tracked .md file. Resolve `-C` against the repository root or the page's "
            "directory and a bare command against every tracked Makefile, following tracked "
            "includes and literal variables. Warn when no resolved Makefile defines the target "
            "as a rule or pattern rule. Commands with -f, placeholders, or Makefiles using "
            "unresolvable includes, variables or generated rules are skipped."
        ),
        why=(
            "Renaming or deleting a Make target leaves runbooks naming a command that fails, "
            "so operators and agents stop at the first step."
        ),
        fix="Name the current target or remove the stale command. No autofix.",
        taxonomy=taxonomy(CHANGE_SAFETY, DOCUMENTATION),
        examples=(
            _example(
                example_id="sarj-documentation-make-targets",
                title="Run a target the Makefile defines",
                language="json",
                before='{"makefile":"check:\\n","readme":"`make lint`"}',
                after='{"makefile":"check:\\n","readme":"`make check`"}',
                expected_severity="warning",
            ),
        ),
    ),
    Rule(
        rule_id=MIGRATION_CONSOLIDATION_RULE_ID,
        version=2,
        default_severity="warning",
        title="Review new SQL revisions and duplicate dbmate versions within a stream",
        description=(
            "A Git comparison adding multiple logical SQL revisions in one migration stream "
            "needs consolidation review. Conventional migrations directories, migration-set "
            "components and configured review-policy migration roots identify separate streams. "
            "Automatic discovery excludes test, fixture, example, vendor and generated paths; "
            "explicit manifest roots remain authoritative. "
            "Base stream roots retain their ownership: head changes cannot remove them or "
            "split them into child streams. New roots outside those streams remain independent. "
            "A new direct SQL file sharing a 14-digit version also warns when both files carry "
            "dbmate up and down directives. The comparison targets newly added filenames."
        ),
        why=(
            "Separate unapplied migrations from one change add needless history and execution "
            "boundaries. Required transaction, rollback and deployment boundaries can still "
            "justify multiple revisions, so filenames alone support a warning rather than "
            "proving that concatenation is safe. dbmate records the leading numeric version, "
            "so duplicate versions can skip a migration on upgrade or fail a fresh migration run."
        ),
        fix=(
            "Combine compatible new revisions in their original statement order, preserve "
            "framework metadata and rollback contracts, and rerun against the pull-request "
            "base. Do not rewrite applied history. Retain necessary boundaries with an exact "
            "reviewed exception. For a duplicate dbmate version, assign an unused version to "
            "the unapplied file and update references to its path. Direct SQL files, up/down "
            "pairs, Flyway V/U versions and Prisma revision directories are recognized; "
            "repeatable Flyway R__ scripts and other nested layouts are outside this rule. "
            "A migration that a wheel tracked beside its folder ships byte for byte is not "
            "counted: the package's repository owns that history."
        ),
        taxonomy=taxonomy(CHANGE_SAFETY, ARTIFACTS),
        examples=(
            _example(
                example_id="sarj-migration-consolidation",
                title="One new logical SQL revision per stream",
                language="json",
                before='{"base":[],"head":["db/migrations/001.sql","db/migrations/002.sql"]}',
                after='{"base":[],"head":["db/migrations/001.sql"]}',
                expected_severity="warning",
            ),
        ),
    ),
    Rule(
        rule_id=LOCAL_RESIDUE_RULE_ID,
        version=4,
        default_severity="error",
        title="Review tracked caches, backups, logs, coverage data and OS metadata",
        description=(
            "Tracked .pyc, .pyo, .tsbuildinfo, .bak, .orig, .backup, .log and .err filenames, "
            "exact .DS_Store, Thumbs.db, .eslintcache and .coverage basenames, Coverage.py "
            "parallel data filenames, and every path under a _backups, _chats, .firecrawl, "
            ".pytest_cache, .mypy_cache, .next, .nuxt, .svelte-kit, .astro, .turbo, .vite, "
            ".parcel-cache, .tanstack, playwright-report, storybook-static or .nyc_output "
            "directory need review as local residue. Matching is case-insensitive. Parallel "
            "data filenames require the generated hostname, process ID and random suffix shape. "
            "Other directories grant no exemptions."
        ),
        why=(
            "Interpreter bytecode, incremental build or lint state, coverage data and desktop "
            "metadata can drift from checked source or local tools. Some distributions and "
            "fixtures are intentional, so a matching filename is review evidence rather than proof "
            "that deletion is safe."
        ),
        fix=(
            "Review the file's behavior and distribution contract. Untrack disposable output "
            "and ignore future copies; gitignore does not affect existing tracked files. "
            "Retain required fixtures or runtime artifacts with an existing exact, dated "
            "fingerprint exception. Do not rename the file or delete a distinct test contract "
            "merely to silence the finding."
        ),
        taxonomy=taxonomy(CHANGE_SAFETY, ARTIFACTS),
        examples=(
            _example(
                example_id="sarj-artifact-local-residue-bytecode",
                title="Retain Python source and untrack its local cache",
                language="json",
                before=_tracked_files_example(
                    "src/package/client.py", "src/package/__pycache__/client.cpython-315.pyc"
                ),
                after=_tracked_files_example("src/package/client.py"),
                expected_severity="error",
            ),
            _example(
                example_id="sarj-artifact-local-residue-build-cache",
                title="Retain build settings and untrack incremental state",
                language="json",
                before=_tracked_files_example("tsconfig.json", "tsconfig.tsbuildinfo"),
                after=_tracked_files_example("tsconfig.json"),
                expected_severity="error",
            ),
            _example(
                example_id="sarj-artifact-local-residue-desktop-metadata",
                title="Retain the asset and untrack desktop thumbnail metadata",
                language="json",
                before=_tracked_files_example("assets/theme.css", "assets/Thumbs.db"),
                after=_tracked_files_example("assets/theme.css"),
                expected_severity="error",
            ),
            _example(
                example_id="sarj-artifact-local-residue-eslint-cache",
                title="Retain lint settings and untrack local lint state",
                language="json",
                before=_tracked_files_example("eslint.config.ts", ".eslintcache"),
                after=_tracked_files_example("eslint.config.ts"),
                expected_severity="error",
            ),
            _example(
                example_id="sarj-artifact-local-residue-pytest-cache",
                title="Retain the test and untrack pytest's local cache",
                language="json",
                before=_tracked_files_example(
                    "services/ledger/tests/test_amount.py",
                    "services/ledger/.pytest_cache/v/cache/nodeids",
                ),
                after=_tracked_files_example("services/ledger/tests/test_amount.py"),
                expected_severity="error",
            ),
            _example(
                example_id="sarj-artifact-local-residue-coverage-data",
                title="Retain coverage settings and untrack measured state",
                language="json",
                before=_tracked_files_example(".coveragerc", ".coverage.worker.pid4242.Xabc123x"),
                after=_tracked_files_example(".coveragerc"),
                expected_severity="error",
            ),
            _example(
                example_id="sarj-artifact-local-residue-frontend-cache",
                title="Retain source and untrack frontend build cache",
                language="json",
                before=_tracked_files_example(
                    "apps/web/src/app/page.tsx",
                    "apps/web/.next/build-manifest.json",
                ),
                after=_tracked_files_example("apps/web/src/app/page.tsx"),
                expected_severity="error",
            ),
        ),
    ),
    Rule(
        rule_id=UNDECLARED_IMAGES_RULE_ID,
        version=2,
        default_severity="error",
        title="Declare durable image assets and keep review evidence out of Git",
        description=(
            "Tracked PNG, JPEG, GIF, WebP, AVIF, SVG, SVGZ, ICO, BMP, TIFF, APNG, HEIC, "
            "HEIF and JXL paths require an exact images.artifacts declaration with an "
            "application, documentation or fixture purpose and a nonblank reason. "
            "The rule is explicitly activated by a consumer; directories and file size "
            "do not grant exemptions."
        ),
        why=(
            "PR screenshots and transient QA output add binary history without being "
            "application assets or maintained test inputs. Legitimate logos, icons, "
            "documentation illustrations and image fixtures remain valid through "
            "reviewed declarations. Paths establish missing ownership, not image quality "
            "or author intent."
        ),
        fix=(
            "Attach PR evidence to its review or retain it externally, then untrack the "
            "review-only file. For a durable asset, declare its exact tracked path, "
            "purpose and reason. Glob-looking characters are literal and declarations "
            "must match regular files in the selected Git tree or index. No automatic "
            "deletion, content decoding or recognition of extensionless images is offered."
        ),
        taxonomy=taxonomy(CHANGE_SAFETY, ARTIFACTS),
        examples=(
            _example(
                example_id="sarj-image-review-evidence",
                title="Attach review screenshots instead of tracking them",
                language="json",
                before=_tracked_files_example("docs/review/before.png"),
                after=_tracked_files_example(),
                expected_severity="error",
            ),
            _example(
                example_id="sarj-image-application-asset",
                title="Declare an application image without deleting it",
                language="json",
                before=_tracked_files_example("public/logo.svg"),
                after=_tracked_files_example(
                    "public/logo.svg",
                    manifest='repository_id = "example-repository"\ncomponents = []\n'
                    '[[images.artifacts]]\npath = "public/logo.svg"\n'
                    'kind = "application"\nreason = "Application brand mark."\n',
                ),
                expected_severity="error",
            ),
            _example(
                example_id="sarj-image-fixture",
                title="Retain image bytes required by a real test",
                language="json",
                before=_tracked_files_example("tests/fixtures/input.png"),
                after=_tracked_files_example(
                    "tests/fixtures/input.png",
                    manifest='repository_id = "example-repository"\ncomponents = []\n'
                    '[[images.artifacts]]\npath = "tests/fixtures/input.png"\n'
                    'kind = "fixture"\nreason = "Decoder regression input."\n',
                ),
                expected_severity="error",
            ),
        ),
    ),
    Rule(
        rule_id=CROSS_PACKAGE_DUPLICATES_RULE_ID,
        version=2,
        default_severity="warning",
        title="Share files copied across packages",
        description=(
            "Warn once per Git blob tracked as a script source (the executable-script "
            "extensions), .css stylesheet or .svg asset under two or more package roots, where "
            "a package root is the nearest directory holding a tracked package manifest. "
            "__init__.py, *.config.* and *.d.ts basenames are skipped. Size and generated status "
            "are not inspected."
        ),
        why=(
            "Byte-identical sources and tests copied between packages must be fixed and "
            "reviewed once per copy, and the copies drift silently after the first divergent edit."
        ),
        fix=(
            "Move the file to a shared package and import it, deleting duplicated tests once "
            "the shared suite covers the same contracts. Retain required copies with an existing "
            "exact, dated fingerprint exception. No autofix."
        ),
        taxonomy=taxonomy(CHANGE_SAFETY, ARTIFACTS),
        examples=(
            _example(
                example_id="sarj-artifact-cross-package-duplicates",
                title="Import one shared helper instead of two copies",
                language="json",
                before=_tracked_files_example(
                    "apps/a/package.json",
                    "apps/a/src/retry.ts",
                    "apps/b/package.json",
                    "apps/b/src/retry.ts",
                ),
                after=_tracked_files_example(
                    "apps/a/package.json",
                    "apps/b/package.json",
                    "packages/retry/package.json",
                    "packages/retry/src/retry.ts",
                ),
                expected_severity="warning",
            ),
        ),
    ),
    Rule(
        rule_id=UNTYPED_JAVASCRIPT_RULE_ID,
        version=2,
        default_severity="error",
        title="Prefer typed source and declare required JavaScript artifacts",
        description=(
            "Tracked .js, .jsx, .mjs and .cjs paths, case-insensitively, need an exact "
            "javascript.artifacts declaration or migration to typed source. Config, vendor, "
            "generated and test names do not grant automatic exemptions."
        ),
        why=(
            "Authored JavaScript can escape the TypeScript checking contract. Runtime, "
            "tool, vendor and fixture artifacts may require JavaScript; explicit declarations "
            "make that intent reviewable without inferring it from a filename."
        ),
        fix=(
            "Use .mts for authored ESM tooling, .cts for CommonJS, and the framework's typed "
            "source convention for applications. Review module loading and callers before "
            "migrating. For required JavaScript, declare the exact path, artifact kind and "
            "reason; generated output also needs a tracked non-JavaScript source. A declaration "
            "records intent and does not prove generation or semantic necessity."
        ),
        taxonomy=taxonomy(CHANGE_SAFETY, ARTIFACTS),
        examples=(
            _example(
                example_id="sarj-artifact-untyped-javascript-source",
                title="Typed tooling source",
                language="text",
                before="scripts/generate-catalog.mjs",
                after="scripts/generate-catalog.mts",
                expected_severity="error",
            ),
            _example(
                example_id="sarj-artifact-untyped-javascript-generated",
                title="Required Python-generated JavaScript",
                language="json",
                before=(
                    '{"tracked":["generated/rules.mjs","scripts/generate.py"],'
                    '"manifest":"repository_id = \\"example-repository\\"\\ncomponents = []\\n"}'
                ),
                after=(
                    '{"tracked":["generated/rules.mjs","scripts/generate.py"],'
                    '"manifest":"repository_id = \\"example-repository\\"\\ncomponents = []\\n'
                    '[[javascript.artifacts]]\\npath = \\"generated/rules.mjs\\"\\n'
                    'kind = \\"generated\\"\\nsource = \\"scripts/generate.py\\"\\n'
                    'reason = \\"External tools load this generated ESM artifact.\\"\\n"}'
                ),
                expected_severity="error",
            ),
        ),
    ),
    Rule(
        rule_id=RuleId("repository/artifacts/terraform-examples"),
        version=1,
        default_severity="error",
        title="Do not commit example tfvars files",
        description=(
            "Tracked filenames ending in .tfvars.example, .tfvars.sample, or "
            ".tfvars.template are prohibited."
        ),
        why="One typed variable interface prevents copied configuration from drifting.",
        fix="Delete the example file and document validated inputs in variables.tf.",
        taxonomy=taxonomy(CHANGE_SAFETY, ARTIFACTS),
        examples=(
            _example(
                example_id="sarj-artifact-no-example-tfvars",
                title="Terraform example variables",
                language="text",
                before="deployments/alpha/terraform/terraform.tfvars.example",
                after="deployments/alpha/terraform/variables.tf",
            ),
        ),
    ),
    Rule(
        rule_id=RuleId("repository/artifacts/schema-derived-config-examples"),
        version=3,
        default_severity="error",
        title="Require review of configuration example artifacts",
        description=(
            "Tracked backend.conf and env example, sample, template, or schema basenames are "
            "prohibited, case-insensitively."
        ),
        why=(
            "Hand-maintained configuration examples duplicate Terraform, Zod, or Pydantic "
            "contracts and drift from the settings the application actually accepts."
        ),
        fix=(
            "Generate developer-facing configuration from the authoritative Terraform, Zod, "
            "Pydantic, or deployment schema. Retain required artifacts with an existing exact, "
            "dated fingerprint exception; a filename does not prove that deletion is safe."
        ),
        taxonomy=taxonomy(CHANGE_SAFETY, ARTIFACTS),
        examples=(
            _example(
                example_id="sarj-artifact-no-schema-derived-config-examples",
                title="Schema-derived configuration example",
                language="text",
                before="services/api/.env.local.example",
                after="services/api/settings.py",
                expected_severity="error",
            ),
        ),
    ),
    Rule(
        rule_id=RuleId("repository/artifacts/unmanaged-lint-baselines"),
        version=2,
        default_severity="warning",
        title="Keep lint baselines in Standards-managed ledgers",
        description=(
            "Tracked lint-exempt.json and *-baseline.json, *-baseline-bootstrap.json or "
            "*-baseline.txt basenames, "
            "case-insensitively, need review. diagnostic-baseline.json, suppression-baseline.json, "
            "dot-prefixed native analyzer baselines and coverage baselines are excluded."
        ),
        why=(
            "A consumer-owned ledger and its reader script form a second ratchet that drifts "
            "from the managed baseline and hides accepted debt from Standards reports."
        ),
        fix=(
            "Fix the recorded findings or record them with the owning Standards baseline command, "
            "then delete the ledger and its reader. No autofix."
        ),
        taxonomy=taxonomy(CHANGE_SAFETY, ARTIFACTS),
        examples=(
            _example(
                example_id="sarj-artifact-unmanaged-lint-baselines",
                title="Consumer-owned lint baseline",
                language="text",
                before="pyright-baseline.json",
                after="diagnostic-baseline.json",
                expected_severity="warning",
            ),
        ),
    ),
    Rule(
        rule_id=_BESPOKE_VERIFIERS_RULE_ID,
        version=9,
        default_severity="error",
        title="Do not commit bespoke verifier scripts",
        description=(
            "Retired verifier basenames are prohibited everywhere. Other executable-script "
            "basenames beginning with verify require objective source, test, script, bin, or "
            "component ownership, including at the repository root. Operational placement "
            "remains prohibited except for conventional source inside an objectively owned "
            "tool or harness. The rule is always active and accepts no exception. A reviewed "
            "baseline may record existing findings; new ones still fail."
        ),
        why=(
            "Repository-specific verifier entrypoints create parallel validation paths that "
            "drift from shared policy, owned test suites, and deployment contracts. Durable "
            "executable verification belongs in an objectively owned tool or harness."
        ),
        fix=(
            "Run one-off IaC rehearsals outside Git and summarize evidence in the PR. "
            "For a permanent check, name the recurring regression existing gates miss, "
            "its owned harness, execution cost, and failure action. Preserve distinct "
            "behavior and safety contracts in native checks or that harness; then remove "
            "the redundant helper, invocations, and unused dependencies. Renaming, moving, "
            "or translating the helper does not resolve duplication."
        ),
        taxonomy=taxonomy(CHANGE_SAFETY, ARTIFACTS),
        examples=(
            _example(
                example_id="sarj-artifact-no-bespoke-iac-verifiers",
                title="Bespoke IaC verifier",
                language="text",
                before="iac/scripts/verify-dev-apply-plan.jq",
                after="explicit environment tfvars",
            ),
        ),
    ),
    Rule(
        rule_id=RuleId("repository/artifacts/operational-script-tests"),
        version=6,
        default_severity="warning",
        title="Review operational script tests for duplicate contracts",
        description=(
            "Tracked script test/spec artifacts in operational trees are review candidates. "
            "Top-level .github/scripts test/spec artifacts also require review, including "
            "nested paths and declared packages; this does not change verifier ownership. "
            "An exact declared nonoperational native package may own conventional tests "
            "when substantive tracked lockfile or source-entrypoint evidence supports it. "
            "This package exception excludes top-level operational roots, package-local "
            "operational directories, GitHub automation, and native Terraform modules. "
            "Repository Standards owns this path boundary; semantic workflow analysis belongs "
            "in Code Standards."
        ),
        why=(
            "Deployment tests can repeat contracts owned by Terraform, providers, shared "
            "policy, or runtime behavior. Filenames and placement do not establish "
            "redundancy or test value; workflow contents are outside this rule's evidence."
        ),
        fix=(
            "Name the wrong outcome and retained check that rejects it. Keep one-off "
            "rollout rehearsals and reports outside Git. Recurring tests need a distinct "
            "regression, an owned harness, and a bounded execution cost. Remove redundant "
            "tests and invocations only after proving equivalent coverage; retain distinct "
            "behavior and safety contracts. Moving or renaming is not remediation."
        ),
        taxonomy=taxonomy(CHANGE_SAFETY, ARTIFACTS),
        examples=(
            _example(
                example_id="sarj-artifact-no-operational-script-tests",
                title="Operational test requiring contract review",
                language="text",
                before="iac/bell/preview-contract.test.ts",
                after="Retained distinct coverage or an equivalent existing check",
                expected_severity="warning",
            ),
            _example(
                example_id="sarj-artifact-github-script-tests",
                title="GitHub script test requiring contract review",
                language="text",
                before=".github/scripts/deployment-steps.test.mts",
                after="Retained distinct coverage or an equivalent existing check",
                expected_severity="warning",
            ),
        ),
    ),
    Rule(
        rule_id=_SCRIPT_TEST_DIRECTORIES_RULE_ID,
        version=2,
        default_severity="error",
        title="Keep test code out of script test directories",
        description=(
            "Prohibit script-language source under scripts/{test,tests,spec,specs,__tests__}, "
            "including nested roots and support files, case-insensitively. Documentation and "
            "data remain allowed. The rule is always active, cannot be baselined and accepts "
            "no exception."
        ),
        why=(
            "An explicit directory policy prevents a growing parallel script-test suite. "
            "This is a placement gate, not evidence that an existing test lacks value or "
            "that a one-off change needs a new unit test."
        ),
        fix=(
            "Reuse native lint, type, build, plan or smoke checks when they establish a one-off "
            "change's contract. Put distinct durable coverage in its owning package or shared "
            "policy suite. Renaming duplicates is not remediation."
        ),
        taxonomy=taxonomy(CHANGE_SAFETY, ARTIFACTS),
        examples=(
            _example(
                example_id="sarj-artifact-script-test-directories",
                title="Script test code belongs with its durable owner",
                language="text",
                before="python/scripts/tests/test_release.py",
                after="python/release/tests/test_release.py",
            ),
        ),
    ),
    Rule(
        rule_id=_TERRAFORM_TEST_FILES_RULE_ID,
        version=4,
        default_severity="error",
        title="Declare the roots that keep native Terraform tests",
        description=(
            "Tracked paths ending in .tftest.hcl or .tftest.json are prohibited, "
            "case-insensitively, unless the manifest declares a directory above them in "
            "terraform_tests.roots with a reason. A declared root must still contain a "
            "tracked test. The rule is always active, cannot be baselined and accepts no "
            "fingerprint exception."
        ),
        why=(
            "A separate Terraform-native test harness duplicates setup and review conventions; "
            "one shared rendered-plan, provider, or runtime validation path keeps "
            "infrastructure checks discoverable and consistent. A repository whose native "
            "tests are its only coverage of an invariant should keep them deliberately."
        ),
        fix=(
            "Express the invariant structurally (types, references, for_each keys) or in the "
            "shared rendered-plan, provider or runtime checks, then delete the file and its "
            "terraform test invocations. If the tests run in CI and nothing else covers the "
            "invariant, declare their Terraform root in terraform_tests.roots instead."
        ),
        taxonomy=taxonomy(CHANGE_SAFETY, ARTIFACTS),
        examples=(
            _example(
                example_id="sarj-artifact-no-terraform-test-files",
                title="Terraform-native test file",
                language="text",
                before="iac/tests/routing.tftest.hcl",
                after="shared rendered-plan validation",
            ),
        ),
    ),
    Rule(
        rule_id=MAKEFILE_GROWTH_RULE_ID,
        version=2,
        default_severity="error",
        title="Do not add or grow Makefiles without a scoped exception",
        description=(
            "Do not create Makefiles or grow existing ones without a scoped, documented exception. "
            "Compare exact Git snapshots per path, counting comments, blank lines and an "
            "unterminated final line; CRLF and LF count equally. New paths, including empty "
            "files and move/copy destinations, require an exception. Equal size, shrinkage and "
            "deletion pass; changes in one file do not offset another. Match Makefile, "
            "GNUmakefile, Makecall, Makefile.*, GNUmakefile.* and *.mk case-insensitively; "
            "exclude suffix variants ending in .md, .mdx, .rst, .adoc or .txt. Vendor, generated "
            "and fixture paths have no automatic exemption. Arbitrary custom names and included "
            "non-Make files "
            "are outside this scope. Exact-path makefiles.exceptions records require max_lines, "
            "owner, reason, issue, created_on and expires_on, with at most 90 days of validity. "
            "Standalone exception use requires --as-of; the Code Standards bridge supplies UTC. "
            "Baselines and generic diagnostic exceptions cannot authorize growth."
        ),
        why=(
            "Convenience wrappers duplicate native command interfaces and add maintenance "
            "and review noise."
        ),
        fix=(
            "Prefer existing native commands; remove redundant wrappers with their callers "
            "and preserve necessary contracts until safely migrated. Do not transfer aliases "
            "into replacement scripts or task files. Use --base for branch-wide committed "
            "comparisons; the local default covers the last commit and staged checks use HEAD. "
            "Missing comparison objects produce incomplete analysis."
        ),
        taxonomy=taxonomy(CHANGE_SAFETY, ARTIFACTS),
        examples=(
            _example(
                example_id="sarj-artifact-makefile-growth",
                title="Existing Makefile grows between Git snapshots",
                language="json",
                before='{"base":{"Makefile":2},"head":{"Makefile":3}}',
                after='{"base":{"Makefile":2},"head":{"Makefile":2}}',
                expected_severity="error",
            ),
            _example(
                example_id="sarj-artifact-new-empty-makefile",
                title="An empty Makefile is still a new artifact",
                language="json",
                before='{"base":{},"head":{"tools/Makefile":0}}',
                after='{"base":{},"head":{}}',
                expected_severity="error",
            ),
        ),
    ),
    Rule(
        rule_id=RuleId("repository/documentation/placement"),
        version=4,
        default_severity="error",
        title="Keep Markdown in durable owned locations",
        description="Tracked Markdown must have a durable documentation or tool-contract role.",
        why="Owned documentation stays discoverable instead of becoming repository debris.",
        fix=(
            "Move durable guidance into an approved docs root or delete transient notes. "
            "Before relocating required skill references, review the owning SKILL.md and "
            "preserve its relative-path contract. This path-only rule does not resolve "
            "Markdown references; a plugin or references directory alone proves no ownership."
        ),
        taxonomy=taxonomy(CHANGE_SAFETY, DOCUMENTATION),
        examples=(
            _example(
                example_id="sarj-layout-markdown-placement",
                title="Markdown placement",
                language="text",
                before="deployments/alpha/terraform/README.md",
                after="docs/deployment/alpha-terraform.md",
            ),
        ),
    ),
    Rule(
        rule_id=PULL_REQUEST_TEMPLATE_SECTIONS_RULE_ID,
        version=4,
        default_severity="error",
        title="Keep the PR template in sync with required sections",
        description=(
            "Each required PR section needs a heading in the PR template. "
            "Merge Risk is required by default. Set require_merge_risk = false "
            "and omit it from required_body_sections to make it optional."
        ),
        why=(
            "People write PRs from the template. "
            "If a required heading is not there, their PR fails the check."
        ),
        fix="Add the missing heading to the PR template.",
        taxonomy=taxonomy(CHANGE_SAFETY, DOCUMENTATION),
        examples=(
            _example(
                example_id="sarj-documentation-pull-request-template-sections",
                title="The PR template has no Test evidence heading",
                language="json",
                before=(
                    '{"required":["What & why","Test evidence"],"template":"## What & why\\n"}'
                ),
                after=(
                    '{"required":["What & why","Test evidence"],'
                    '"template":"## What & why\\n\\n## Test evidence\\n"}'
                ),
                expected_severity="error",
            ),
            _example(
                example_id="sarj-documentation-pull-request-template-absent",
                title="There is no PR template",
                language="json",
                before='{"required":["What & why"],"template":null}',
                after='{"required":["What & why"],"template":"## What & why\\n"}',
                expected_severity="error",
            ),
            _example(
                example_id="sarj-documentation-pull-request-template-optional",
                title="No required headings need no template",
                language="json",
                before='{"required":["Test evidence"],"template":null}',
                after='{"required":[],"template":null}',
                expected_severity="error",
            ),
        ),
    ),
    Rule(
        rule_id=CONFLICTING_FRONTEND_CONFIGS_RULE_ID,
        version=1,
        default_severity="error",
        title="Keep one lockfile and frontend tool config per package root",
        description=(
            "Reject directories tracking two or more competing JavaScript lockfiles "
            "(package-lock.json, yarn.lock, pnpm-lock.yaml, bun.lock, bun.lockb), competing "
            "ESLint flat and legacy configs, duplicate vite/next/postcss/tailwind configs, or a "
            "leftover tailwind.config.* in a package whose package.json declares Tailwind CSS v4 "
            "(tailwindcss major 4, @tailwindcss/postcss or @tailwindcss/vite)."
        ),
        why=(
            "Competing lockfiles and duplicate frontend configs cause non-deterministic installs "
            "and silent config shadowing; leftover Tailwind JS/TS configs are ignored by v4."
        ),
        fix=(
            "Keep one authoritative lockfile and one config file per tool in each package root. "
            "For Tailwind CSS v4, migrate theme settings to CSS @theme and delete "
            "tailwind.config.*."
        ),
        taxonomy=taxonomy(CHANGE_SAFETY, ARTIFACTS),
        examples=(
            _example(
                example_id="sarj-artifact-conflicting-frontend-configs",
                title="Keep one package-manager lockfile",
                language="json",
                before='{"tracked":["package.json","package-lock.json","yarn.lock"]}',
                after='{"tracked":["package.json","yarn.lock"]}',
                expected_severity="error",
            ),
            _example(
                example_id="sarj-artifact-obsolete-tailwind-v4-config",
                title="Remove obsolete Tailwind v4 JS config",
                language="json",
                before=(
                    '{"tracked":["package.json","tailwind.config.ts"],'
                    '"files":{"package.json":"{\\"dependencies\\":{\\"tailwindcss\\":\\"^4.0.0\\"}}"}}'
                ),
                after=(
                    '{"tracked":["package.json","src/globals.css"],'
                    '"files":{"package.json":"{\\"dependencies\\":{\\"tailwindcss\\":\\"^4.0.0\\"}}"}}'
                ),
                expected_severity="error",
            ),
        ),
    ),
    Rule(
        rule_id=NEXTJS_ROUTER_TOPOLOGY_RULE_ID,
        version=1,
        default_severity="error",
        title="Keep Next.js App Router segments free of collisions and pages drift",
        description=(
            "For packages whose tracked package.json declares next, reject App Router segments "
            "containing both page.* and route.* files and reject legacy Pages Router route files "
            "under pages/ or src/pages/ (excluding pages/api/) when the package uses App Router. "
            "Colocated test files inside app/ remain allowed."
        ),
        why=(
            "Co-located page and route handlers fail Next.js builds, and parallel pages/ routes "
            "alongside app/ create split layouts and routing drift."
        ),
        fix=(
            "Move the route handler to a separate segment (such as api/) and migrate legacy "
            "pages/ routes into the App Router."
        ),
        taxonomy=taxonomy(CHANGE_SAFETY, ARTIFACTS),
        examples=(
            _example(
                example_id="sarj-frontend-nextjs-router-topology",
                title="Separate page and route handler segments",
                language="json",
                before=(
                    '{"tracked":["package.json","src/app/layout.tsx","src/app/error.tsx",'
                    '"src/app/not-found.tsx","src/app/items/page.tsx","src/app/items/loading.tsx",'
                    '"src/app/items/error.tsx","src/app/items/route.ts"],'
                    '"files":{"package.json":"{\\"dependencies\\":{\\"next\\":\\"15.0.0\\"}}"}}'
                ),
                after=(
                    '{"tracked":["package.json","src/app/layout.tsx","src/app/error.tsx",'
                    '"src/app/not-found.tsx","src/app/items/page.tsx","src/app/items/loading.tsx",'
                    '"src/app/items/error.tsx","src/app/api/items/route.ts"],'
                    '"files":{"package.json":"{\\"dependencies\\":{\\"next\\":\\"15.0.0\\"}}"}}'
                ),
                expected_severity="error",
            ),
        ),
    ),
    Rule(
        rule_id=LEGACY_STYLESHEETS_RULE_ID,
        version=1,
        default_severity="warning",
        title="Avoid legacy CSS preprocessor stylesheets",
        description=(
            "Warn for tracked .scss, .sass, .less, .styl and .pcss stylesheets in repositories "
            "standardized on Tailwind CSS v4 or native CSS. Matching is case-insensitive and "
            "supports baseline ratcheting and dated exceptions."
        ),
        why=(
            "Legacy preprocessors add extra build dependencies and diverge from native CSS "
            "variables, nesting and Tailwind v4 design tokens."
        ),
        fix=(
            "Migrate preprocessor styles to native CSS or Tailwind v4 utilities, or record a "
            "baseline or dated exception for intentionally retained stylesheets."
        ),
        taxonomy=taxonomy(CHANGE_SAFETY, ARTIFACTS),
        examples=(
            _example(
                example_id="sarj-artifact-legacy-stylesheets",
                title="Use native CSS instead of SCSS",
                language="text",
                before="src/styles/theme.scss",
                after="src/styles/theme.css",
                expected_severity="warning",
            ),
        ),
    ),
    Rule(
        rule_id=NEXTJS_ROUTE_BOUNDARIES_RULE_ID,
        version=1,
        default_severity="warning",
        title="Provide Next.js App Router root and segment boundaries",
        description=(
            "For Next.js packages with an App Router root layout, warn when the App Router root "
            "lacks error.* or not-found.*, or when a top-level route segment with page.* lacks "
            "loading.* or error.*. Private _-prefixed folders are ignored."
        ),
        why=(
            "Missing root and segment boundaries cause unhandled errors to collapse the entire "
            "application shell and leave data-fetching navigations without loading states."
        ),
        fix=(
            "Add root error.tsx and not-found.tsx alongside layout.tsx, and add segment "
            "loading.tsx and error.tsx files reusing the app's shared error boundary."
        ),
        taxonomy=taxonomy(CHANGE_SAFETY, ARTIFACTS),
        examples=(
            _example(
                example_id="sarj-frontend-nextjs-route-boundaries",
                title="Add root error, not-found, and segment boundaries",
                language="json",
                before=(
                    '{"tracked":["package.json","src/app/layout.tsx","src/app/not-found.tsx"],'
                    '"files":{"package.json":"{\\"dependencies\\":{\\"next\\":\\"15.0.0\\"}}"}}'
                ),
                after=(
                    '{"tracked":["package.json","src/app/layout.tsx","src/app/error.tsx",'
                    '"src/app/not-found.tsx"],'
                    '"files":{"package.json":"{\\"dependencies\\":{\\"next\\":\\"15.0.0\\"}}"}}'
                ),
                expected_severity="warning",
            ),
        ),
    ),
    Rule(
        rule_id=UNREFERENCED_PUBLIC_ASSETS_RULE_ID,
        version=1,
        default_severity="warning",
        title="Keep tracked public assets referenced",
        description=(
            "Warn for tracked files under public/ that have no literal path reference or "
            "dynamic directory prefix reference in tracked text files outside the asset itself "
            "and policy manifests. Standard browser/crawler files (favicon*, robots.txt, "
            "sitemap*.xml, manifest.*, site.webmanifest, _headers, _redirects, .well-known/**, "
            "apple-touch-icon*, og-*, sw.js, mockServiceWorker.js) and linguist-generated files "
            "are excluded."
        ),
        why=(
            "Unreferenced static files under public/ remain publicly served at runtime, bloat "
            "deployments and mislead maintainers about active brand or UI assets."
        ),
        fix=(
            "Delete unused files from public/ or reference them explicitly from source or "
            "configuration. Record externally fetched assets with a dated exception."
        ),
        taxonomy=taxonomy(CHANGE_SAFETY, ARTIFACTS),
        examples=(
            _example(
                example_id="sarj-artifact-unreferenced-public-assets",
                title="Reference a tracked public image from source",
                language="json",
                before=(
                    '{"tracked":["public/brand.txt","src/app.tsx"],'
                    '"files":{"src/app.tsx":"export const title = \\"App\\";"}}'
                ),
                after=(
                    '{"tracked":["public/brand.txt","src/app.tsx"],'
                    '"files":{"src/app.tsx":"export const url = \\"/brand.txt\\";"}}'
                ),
                expected_severity="warning",
            ),
        ),
    ),
)

_RULE_CLASSIFICATION: Mapping[RuleId, RuleClassification] = MappingProxyType(
    {
        ADDED_MARKDOWN_RULE_ID: RuleClassification.JUDGMENT,
        MARKDOWN_ONLY_RULE_ID: RuleClassification.JUDGMENT,
        MARKDOWN_WORD_GROWTH_RULE_ID: RuleClassification.JUDGMENT,
        GENERATED_DOCUMENTATION_RULE_ID: RuleClassification.JUDGMENT,
        LOCAL_LINKS_RULE_ID: RuleClassification.OBJECTIVE,
        MAKE_TARGETS_RULE_ID: RuleClassification.OBJECTIVE,
        MIGRATION_CONSOLIDATION_RULE_ID: RuleClassification.JUDGMENT,
        LOCAL_RESIDUE_RULE_ID: RuleClassification.JUDGMENT,
        MODULE_CLUSTER_RULE_ID: RuleClassification.JUDGMENT,
        MODULE_LAYOUT_RULE_ID: RuleClassification.OBJECTIVE,
        UNTYPED_JAVASCRIPT_RULE_ID: RuleClassification.JUDGMENT,
        UNDECLARED_IMAGES_RULE_ID: RuleClassification.OBJECTIVE,
        CROSS_PACKAGE_DUPLICATES_RULE_ID: RuleClassification.JUDGMENT,
        UNREFERENCED_SCRIPT_RULE_ID: RuleClassification.JUDGMENT,
        CONFLICTING_FRONTEND_CONFIGS_RULE_ID: RuleClassification.OBJECTIVE,
        NEXTJS_ROUTER_TOPOLOGY_RULE_ID: RuleClassification.OBJECTIVE,
        LEGACY_STYLESHEETS_RULE_ID: RuleClassification.JUDGMENT,
        NEXTJS_ROUTE_BOUNDARIES_RULE_ID: RuleClassification.JUDGMENT,
        UNREFERENCED_PUBLIC_ASSETS_RULE_ID: RuleClassification.JUDGMENT,
        RuleId("repository/artifacts/terraform-examples"): RuleClassification.OBJECTIVE,
        RuleId("repository/artifacts/schema-derived-config-examples"): RuleClassification.JUDGMENT,
        RuleId("repository/artifacts/unmanaged-lint-baselines"): RuleClassification.JUDGMENT,
        _BESPOKE_VERIFIERS_RULE_ID: RuleClassification.OBJECTIVE,
        RuleId("repository/artifacts/operational-script-tests"): RuleClassification.JUDGMENT,
        _SCRIPT_TEST_DIRECTORIES_RULE_ID: RuleClassification.OBJECTIVE,
        _TERRAFORM_TEST_FILES_RULE_ID: RuleClassification.OBJECTIVE,
        MAKEFILE_GROWTH_RULE_ID: RuleClassification.JUDGMENT,
        RuleId("repository/documentation/placement"): RuleClassification.OBJECTIVE,
        PULL_REQUEST_TEMPLATE_SECTIONS_RULE_ID: RuleClassification.OBJECTIVE,
    }
)
_RULE_PRECEDENCE: Mapping[RuleId, int] = MappingProxyType(
    {
        ADDED_MARKDOWN_RULE_ID: 56,
        MARKDOWN_ONLY_RULE_ID: 57,
        MARKDOWN_WORD_GROWTH_RULE_ID: 60,
        GENERATED_DOCUMENTATION_RULE_ID: 61,
        LOCAL_LINKS_RULE_ID: 62,
        MAKE_TARGETS_RULE_ID: 63,
        MIGRATION_CONSOLIDATION_RULE_ID: 53,
        LOCAL_RESIDUE_RULE_ID: 51,
        MODULE_CLUSTER_RULE_ID: 58,
        MODULE_LAYOUT_RULE_ID: 59,
        UNTYPED_JAVASCRIPT_RULE_ID: 49,
        UNDECLARED_IMAGES_RULE_ID: 54,
        CROSS_PACKAGE_DUPLICATES_RULE_ID: 65,
        UNREFERENCED_SCRIPT_RULE_ID: 66,
        CONFLICTING_FRONTEND_CONFIGS_RULE_ID: 67,
        NEXTJS_ROUTER_TOPOLOGY_RULE_ID: 68,
        LEGACY_STYLESHEETS_RULE_ID: 69,
        NEXTJS_ROUTE_BOUNDARIES_RULE_ID: 70,
        UNREFERENCED_PUBLIC_ASSETS_RULE_ID: 71,
        RuleId("repository/artifacts/terraform-examples"): 40,
        RuleId("repository/artifacts/schema-derived-config-examples"): 44,
        RuleId("repository/artifacts/unmanaged-lint-baselines"): 64,
        _BESPOKE_VERIFIERS_RULE_ID: 45,
        RuleId("repository/artifacts/operational-script-tests"): 46,
        _SCRIPT_TEST_DIRECTORIES_RULE_ID: 55,
        _TERRAFORM_TEST_FILES_RULE_ID: 47,
        MAKEFILE_GROWTH_RULE_ID: 48,
        RuleId("repository/documentation/placement"): 50,
        PULL_REQUEST_TEMPLATE_SECTIONS_RULE_ID: 52,
    }
)
_UPSTREAM_BY_CLASSIFICATION: Mapping[RuleClassification, tuple[str, ...]] = MappingProxyType(
    {
        RuleClassification.SCHEMA: ("repository manifest parser",),
        RuleClassification.OBJECTIVE: (
            "Import Linter",
            "dependency-cruiser",
            "native package dependency graphs",
        ),
        RuleClassification.JUDGMENT: ("organization architecture review",),
        RuleClassification.OPERATIONAL: (
            "Terraform plan",
            "deployment control planes",
        ),
    }
)

_RULE_EVIDENCE: Mapping[RuleId, Literal["declared", "verified", "external"]] = MappingProxyType(
    {
        **{
            rule.rule_id: (
                "verified" if str(rule.rule_id).startswith("repository/") else "declared"
            )
            for rule in RULES
        },
        UNTYPED_JAVASCRIPT_RULE_ID: "declared",
    }
)

_RULE_UPSTREAM: Mapping[RuleId, tuple[str, ...]] = MappingProxyType(
    {
        UNREFERENCED_SCRIPT_RULE_ID: ("Git tracked-tree inventory", "tracked reference graph"),
        UNREFERENCED_PUBLIC_ASSETS_RULE_ID: (
            "Git tracked-tree inventory",
            "tracked public asset reference graph",
        ),
        CONFLICTING_FRONTEND_CONFIGS_RULE_ID: (
            "Git tracked-tree inventory",
            "package.json manifest declarations",
        ),
        NEXTJS_ROUTER_TOPOLOGY_RULE_ID: (
            "Git tracked-tree inventory",
            "Next.js App Router file-system routing",
        ),
        NEXTJS_ROUTE_BOUNDARIES_RULE_ID: (
            "Git tracked-tree inventory",
            "Next.js App Router error and loading conventions",
        ),
        UNDECLARED_IMAGES_RULE_ID: ("Git tracked-tree inventory", "repository image declarations"),
        MODULE_CLUSTER_RULE_ID: (
            "Git tracked-tree inventory",
            "Terraform module composition guidance",
        ),
        MODULE_LAYOUT_RULE_ID: (
            "Terraform module directory loading",
            "Code Standards declaration ownership",
        ),
    }
)

RULE_GOVERNANCE = tuple(
    RuleGovernance(
        rule_id=rule.rule_id,
        maturity=(
            RuleMaturity.WARNING if rule.severity == "warning" else RuleMaturity.STABLE_ERROR
        ),
        classification=_RULE_CLASSIFICATION[rule.rule_id],
        evidence=_RULE_EVIDENCE[rule.rule_id],
        upstream=_RULE_UPSTREAM.get(
            rule.rule_id, _UPSTREAM_BY_CLASSIFICATION[_RULE_CLASSIFICATION[rule.rule_id]]
        ),
        precedence=_RULE_PRECEDENCE[rule.rule_id],
    )
    for rule in RULES
)

POLICY_SPEC = PolicySpec(
    schema_version=2,
    policy_id=PolicyId("sarj"),
    policy_version=60,
    profile_id=PROFILE_ID,
    title="Sarj repository standard",
    component_kinds=tuple(kind.value for kind in ComponentKind),
    edge_kinds=tuple(sorted(EDGE_KINDS)),
    path_templates=PATH_TEMPLATES,
    rule_governance=RULE_GOVERNANCE,
)


def _repository_artifact_diagnostics(
    snapshot: RepositorySnapshot,
) -> tuple[Diagnostic, ...]:
    components = ComponentIndex(snapshot.manifest.components)
    tracked_files = {item.path: item.substantive for item in snapshot.inspection.tracked_files}
    package_test_roots = _owned_package_roots(snapshot, components, tracked_files)
    standalone_package_roots = frozenset(
        _parent_path(project.path)
        for project in snapshot.inspection.packages
        if _has_standalone_package_evidence(project, _parent_path(project.path), tracked_files)
    )
    artifact_roots = _ArtifactRoots(
        package_test_roots,
        _owned_python_import_roots(snapshot, package_test_roots),
        standalone_package_roots,
        frozenset(snapshot.inspection.terraform_modules),
    )
    diagnostics: list[Diagnostic] = []
    for tracked in snapshot.inspection.tracked_files:
        diagnostics.extend(
            _tracked_artifact_diagnostics(
                snapshot,
                tracked.path,
                components,
                artifact_roots,
            )
        )
    return tuple(
        sorted(diagnostics, key=lambda item: (item.path, item.rule_id, item.manifest_anchor))
    )


def _terraform_test_file_diagnostics(
    snapshot: RepositorySnapshot, *, rule: Rule
) -> tuple[Diagnostic, ...]:
    components = ComponentIndex(snapshot.manifest.components)
    roots = snapshot.manifest.terraform_test_roots
    return tuple(
        _repository_diagnostic(
            rule_id=rule.rule_id,
            component=components.nearest(tracked.path),
            subject_kind="tracked-terraform-test-file",
            observed=tracked.path,
            expected="no Terraform test file outside a declared terraform_tests root",
            message="tracked native Terraform test file is outside every declared test root",
            path=tracked.path,
            remediation=Remediation(
                summary="Move the invariant to a shared check, or declare the Terraform root.",
                steps=(
                    (
                        "Express a needed invariant structurally or in the shared "
                        "rendered-plan, provider or runtime checks, then delete the file."
                    ),
                    (
                        "If the tests run in CI and are the only coverage, declare their "
                        "root and reason in terraform_tests.roots."
                    ),
                ),
                validation=("Rerun repo-standards.",),
            ),
            baselineable=False,
        )
        for tracked in snapshot.inspection.tracked_files
        if is_terraform_test_path(tracked.path)
        and not is_declared_terraform_test(tracked.path, roots)
    )


def _script_test_directory_diagnostics(
    snapshot: RepositorySnapshot, *, rule: Rule
) -> tuple[Diagnostic, ...]:
    components = ComponentIndex(snapshot.manifest.components)
    diagnostics: list[Diagnostic] = []
    for tracked in snapshot.inspection.tracked_files:
        directory, _sep, name = tracked.path.casefold().rpartition("/")
        if "scripts/" not in directory:
            continue
        stem, dot, ext = name.rpartition(".")
        if (
            not dot
            or not stem
            or ext not in _EXECUTABLE_SCRIPT_EXTENSIONS
            or not any(
                parent == "scripts" and child in _PACKAGE_TEST_DIRECTORY_NAMES
                for parent, child in pairwise(directory.split("/"))
            )
        ):
            continue
        component = components.nearest(tracked.path)
        diagnostics.append(
            Diagnostic(
                rule_id=rule.rule_id,
                rule_version=rule.version,
                severity=rule.severity,
                evidence_level="verified",
                component_id=component.component_id if component else ComponentId("repository"),
                subject_kind="tracked-script-test-directory-source",
                observed=tracked.path,
                observed_value={"path": tracked.path, "object_id": tracked.object_id},
                expected="no new or changed source in a scripts test directory",
                message="source is prohibited by the enabled script test-directory policy",
                path=tracked.path,
                manifest_anchor=f"tracked_files.{tracked.path}",
                remediation=Remediation(
                    summary="Use native checks or the durable contract's owning test suite.",
                    steps=(
                        "Identify the wrong outcome and whether existing checks reject it.",
                        "A one-off change alone does not require a unit test.",
                        "Move distinct durable coverage to its owning package or shared suite.",
                    ),
                    validation=(
                        "Run the owning checks and rerun repo-standards on the selected Git tree.",
                    ),
                ),
                baselineable=False,
            )
        )
    return tuple(sorted(diagnostics, key=lambda item: item.path))


def _cross_package_duplicate_diagnostics(
    snapshot: RepositorySnapshot, *, rule: Rule
) -> tuple[Diagnostic, ...]:
    roots = frozenset(_parent_path(project.path) for project in snapshot.inspection.packages)
    copies: dict[str, dict[str, str]] = {}
    for tracked in sorted(snapshot.inspection.tracked_files, key=lambda item: item.path):
        if not _is_cross_package_duplicate_candidate(tracked.path.casefold().rpartition("/")[2]):
            continue
        root = tracked.path
        while root and root not in roots:
            root = root.rpartition("/")[0]
        if root in roots:
            copies.setdefault(tracked.object_id, {}).setdefault(root, tracked.path)
    components = ComponentIndex(snapshot.manifest.components)
    diagnostics: list[Diagnostic] = []
    for object_id, paths in copies.items():
        if len(paths) <= 1:
            continue
        first_copies = sorted(paths.values())
        path = first_copies[0]
        component = components.nearest(path)
        diagnostics.append(
            Diagnostic(
                rule_id=rule.rule_id,
                rule_version=rule.version,
                severity=rule.severity,
                evidence_level="verified",
                component_id=component.component_id if component else ComponentId("repository"),
                subject_kind="tracked-cross-package-duplicate",
                observed=", ".join(first_copies),
                observed_value={"object_id": object_id},
                expected="one shared implementation imported by each package",
                message="identical file content is tracked under several package roots",
                path=path,
                manifest_anchor=f"tracked_files.{path}",
                remediation=Remediation(
                    summary="Share one implementation instead of tracking copies.",
                    steps=(
                        (
                            "Move the file to a shared package or module and import it from "
                            "each package."
                        ),
                        (
                            "Delete duplicated tests once the shared copy's suite rejects the "
                            "same wrong outcomes."
                        ),
                        "Retain required copies with an existing exact fingerprint exception.",
                    ),
                    validation=("Run each affected package's checks and rerun repo-standards.",),
                ),
            )
        )
    return tuple(sorted(diagnostics, key=lambda item: item.path))


def _is_cross_package_duplicate_candidate(name: str) -> bool:
    stem, dot, ext = name.rpartition(".")
    if not dot or not stem or ext not in _CROSS_PACKAGE_DUPLICATE_EXTENSIONS:
        return False
    return name != "__init__.py" and ".config." not in name and not name.endswith(".d.ts")


def _tracked_artifact_diagnostics(
    snapshot: RepositorySnapshot,
    path: str,
    components: ComponentIndex,
    artifact_roots: _ArtifactRoots,
) -> list[Diagnostic]:
    diagnostics: list[Diagnostic] = []
    lower_path = path.casefold()
    basename = lower_path.rpartition("/")[2]
    if lower_path.endswith(_TFVARS_EXAMPLE_SUFFIXES):
        diagnostics.append(
            _repository_diagnostic(
                rule_id=RuleId("repository/artifacts/terraform-examples"),
                component=components.nearest(path),
                subject_kind="tracked-terraform-example",
                observed=path,
                expected="no tracked .tfvars example, sample, or template filename",
                message="tracked Terraform example variable file is prohibited",
                path=path,
                remediation=Remediation(
                    summary=("Remove the example file and keep one authoritative input contract."),
                    steps=(
                        "Delete the tracked .tfvars example, sample, or template file.",
                        "Describe inputs and validation in variables.tf.",
                    ),
                    validation=("Inspect the selected Git tree and rerun repo-standards.",),
                ),
            )
        )
    is_derived_env_artifact = basename in _DERIVED_ENV_BASENAMES or (
        (basename == ".env" or basename.startswith(".env."))
        and basename.endswith((*_ENV_EXAMPLE_SUFFIXES, *_ENV_SCHEMA_SUFFIXES))
    )
    if basename in _DERIVED_BACKEND_BASENAMES or is_derived_env_artifact:
        diagnostics.append(
            _repository_diagnostic(
                rule_id=RuleId("repository/artifacts/schema-derived-config-examples"),
                component=components.nearest(path),
                subject_kind="tracked-schema-derived-config-example",
                observed=path,
                expected="no tracked schema-derived configuration example basename",
                message="tracked configuration example basename requires review",
                path=path,
                remediation=Remediation(
                    summary="Generate configuration guidance from source settings.",
                    steps=(
                        "Review whether this artifact duplicates authoritative settings.",
                        (
                            "Generate developer-facing configuration directly from Terraform "
                            "declarations, Zod settings, Pydantic settings, or the "
                            "deployment schema."
                        ),
                        "Retain required artifacts with an existing exact fingerprint exception.",
                    ),
                    validation=("Inspect the selected Git tree and rerun repo-standards.",),
                ),
            )
        )
    if _is_unmanaged_lint_baseline(basename):
        diagnostics.extend(
            _unmanaged_lint_baseline_diagnostics(path, basename, components.nearest(path))
        )
    is_retired_verifier = basename in _RETIRED_IAC_VERIFIER_NAMES
    is_verifier_candidate = not is_retired_verifier and _is_verifier_script(basename)
    is_script_test_candidate = _is_script_test(basename)
    if is_retired_verifier or is_verifier_candidate or is_script_test_candidate:
        diagnostics.extend(
            _verifier_or_script_test_diagnostics(
                path,
                components.nearest(path),
                artifact_roots,
                is_retired_verifier=is_retired_verifier,
                is_verifier_candidate=is_verifier_candidate,
                is_script_test_candidate=is_script_test_candidate,
            )
        )
    if lower_path.endswith(".md") and not _markdown_path_is_owned(
        path,
        package_roots=artifact_roots,
        component=components.nearest(path),
        terraform_modules=artifact_roots.terraform,
        documentation_entrypoints=(
            snapshot.manifest.documentation.entrypoints
            if snapshot.manifest.documentation is not None
            else ()
        ),
    ):
        diagnostics.append(
            _repository_diagnostic(
                rule_id=RuleId("repository/documentation/placement"),
                component=components.nearest(path),
                subject_kind="tracked-markdown",
                observed=path,
                expected="a root, durable docs, package, generated, GitHub, or agent path",
                message="tracked Markdown is outside an approved owned location",
                path=path,
                remediation=Remediation(
                    summary=(
                        "Move durable guidance to an owned documentation surface or remove it."
                    ),
                    steps=(
                        (
                            "Review required relative references in the owning SKILL.md "
                            "before moving them."
                        ),
                        "Move durable guidance beneath docs, architecture, or adr.",
                        ("Delete transient plans, handoffs, summaries, and implementation notes."),
                    ),
                    validation=("Inspect the selected Git tree and rerun repo-standards.",),
                ),
            )
        )
    return diagnostics


def _verifier_or_script_test_diagnostics(  # ruff: ignore[too-many-parameters] - explicit candidate flags
    path: str,
    component: Component | None,
    artifact_roots: _ArtifactRoots,
    *,
    is_retired_verifier: bool,
    is_verifier_candidate: bool,
    is_script_test_candidate: bool,
) -> list[Diagnostic]:
    if is_retired_verifier:
        is_bespoke_verifier = True
        is_operational_script_test = False
    else:
        package_test_roots = artifact_roots.packages
        standalone_package_roots = artifact_roots.standalone
        is_terraform_path = _is_terraform_artifact_path(path, artifact_roots.terraform)
        is_github_automation_path = _is_github_automation_path(path)
        is_operational_path = is_terraform_path or _is_operational_path(
            path,
            component=component,
            terraform_modules=artifact_roots.terraform,
        )
        is_owned_verifier = _is_owned_verifier_path(path, component, package_test_roots)
        is_owned_tool_source = path.startswith("tools/") and is_owned_verifier
        is_bespoke_verifier = is_verifier_candidate and (
            is_terraform_path
            or is_github_automation_path
            or (is_operational_path and not is_owned_tool_source)
            or not is_owned_verifier
        )
        is_operational_script_test = (
            is_script_test_candidate
            and is_operational_path
            and (
                is_terraform_path
                or is_github_automation_path
                or not _is_owned_nonoperational_test(
                    path, component, package_test_roots, standalone_package_roots
                )
            )
        ) or (is_script_test_candidate and path.casefold().startswith(".github/scripts/"))
    if is_bespoke_verifier:
        return [
            _repository_diagnostic(
                rule_id=_BESPOKE_VERIFIERS_RULE_ID,
                component=component,
                subject_kind="tracked-bespoke-iac-verifier",
                observed=path,
                expected="no retired, operational, or unowned verifier artifact",
                message="tracked retired, operational, or unowned verifier is prohibited",
                path=path,
                remediation=Remediation(
                    summary="Keep one-off rehearsals outside Git; preserve distinct contracts.",
                    steps=(
                        (
                            "For recurring verification, name the regression existing gates "
                            "miss, its owned harness, runtime budget, and failure action."
                        ),
                        (
                            "Demonstrate that retained native checks or the owned harness "
                            "reject each distinct wrong outcome."
                        ),
                        (
                            "Remove the redundant helper, invocations, and unused dependencies; "
                            "moving or renaming it is not remediation."
                        ),
                    ),
                    validation=(
                        "Run focused checks for the retained contracts and rerun repo-standards.",
                    ),
                ),
            )
        ]
    if is_operational_script_test:
        return [
            _repository_diagnostic(
                rule_id=RuleId("repository/artifacts/operational-script-tests"),
                component=component,
                subject_kind="tracked-operational-script-test",
                observed=path,
                expected="review operational script tests for redundant contracts",
                message="tracked script test is in an operational tree; review its contract",
                path=path,
                remediation=Remediation(
                    summary="Review the asserted contract and existing coverage.",
                    steps=(
                        (
                            "Retain tests that reject distinct behavior or safety regressions "
                            "in an owned harness with a bounded execution cost."
                        ),
                        (
                            "Delete the test and its invocations only after demonstrating "
                            "equivalent existing coverage; moving or renaming does not "
                            "resolve duplication."
                        ),
                        "Keep one-off IaC rehearsals and their reports outside Git.",
                    ),
                    validation=(
                        "Run focused tests for retained contracts and rerun repo-standards.",
                    ),
                ),
            )
        ]
    return []


def _is_unmanaged_lint_baseline(basename: str) -> bool:
    return basename == "lint-exempt.json" or (
        basename.endswith(("-baseline.json", "-baseline-bootstrap.json", "-baseline.txt"))
        and not basename.startswith(".")
        and "coverage" not in basename
        and basename not in _MANAGED_BASELINE_BASENAMES
    )


def _unmanaged_lint_baseline_diagnostics(
    path: str, basename: str, component: Component | None
) -> list[Diagnostic]:
    if not _is_unmanaged_lint_baseline(basename):
        return []
    return [
        _repository_diagnostic(
            rule_id=RuleId("repository/artifacts/unmanaged-lint-baselines"),
            component=component,
            subject_kind="tracked-unmanaged-lint-baseline",
            observed=path,
            expected="no consumer-owned lint baseline beside the Standards-managed ledgers",
            message="tracked lint baseline is not a Standards-managed ledger",
            path=path,
            remediation=Remediation(
                summary="Move the debt into the Standards-managed baseline or fix it.",
                steps=(
                    (
                        "Fix the recorded findings, or record them with the owning Standards "
                        "baseline command."
                    ),
                    "Delete the consumer-owned ledger and the script that reads it.",
                ),
                validation=("Run the owning lint checks and rerun repo-standards.",),
            ),
        )
    ]


def _parent_path(path: str) -> str:
    return path.rpartition("/")[0]


def _markdown_path_is_owned(
    path: str,
    *,
    package_roots: _ArtifactRoots,
    component: Component | None,
    terraform_modules: Collection[str],
    documentation_entrypoints: tuple[str, ...],
) -> bool:
    pure_path = PurePosixPath(path)
    parts = pure_path.parts
    is_root_document = len(parts) == 1 and (
        pure_path.name in _PACKAGE_DOCUMENT_NAMES or path in documentation_entrypoints
    )
    is_workflow_document = parts[:2] == (".github", "workflows")
    is_github_action_document = parts[:2] == (".github", "actions")
    is_durable_tree = parts[0] in _DOCUMENTATION_ROOTS or (
        parts[0] == ".github" and not is_workflow_document
    )
    is_agent_contract = pure_path.name in _AGENT_CONTRACT_NAMES or any(
        parts[: len(root)] == root for root in _AGENT_CONTRACT_ROOTS
    )
    if is_workflow_document or (
        not is_github_action_document
        and _is_operational_path(path, component=component, terraform_modules=terraform_modules)
    ):
        return False
    if (
        is_root_document
        or is_durable_tree
        or is_agent_contract
        or _owned_package_relative_parts(path, package_roots.python_imports)
    ):
        return True
    parent = _parent_path(path)
    if _is_owned_package_document(path, package_roots.packages):
        return True
    if component is None:
        return False
    if component.kind == "generated-client":
        return True
    return (
        component.kind in _NON_OPERATIONAL_COMPONENT_KINDS
        and parent == component.path
        and pure_path.name in _PACKAGE_DOCUMENT_NAMES
    )


def _owned_package_roots(
    snapshot: RepositorySnapshot, components: ComponentIndex, tracked_files: dict[str, bool]
) -> frozenset[str]:
    roots: set[str] = set()
    for project in snapshot.inspection.packages:
        root = _owned_package_root(snapshot, project, tracked_files, components)
        if root is not None:
            roots.add(root)
    return frozenset(roots)


def _owned_package_root(
    snapshot: RepositorySnapshot,
    project: PackageEvidence,
    tracked_files: dict[str, bool],
    components: ComponentIndex,
) -> str | None:
    root = _parent_path(project.path)
    if not project.name:
        return None
    component = components.nearest(root)
    if (
        component is not None
        and component.path == root
        and component.kind in _NON_OPERATIONAL_COMPONENT_KINDS
    ):
        return root
    containing_workspaces = tuple(
        workspace
        for workspace in snapshot.inspection.workspaces
        if workspace.ecosystem == project.ecosystem
        and workspace.path != project.path
        and _workspace_contains(workspace, project.path)
    )
    workspace_owned = any(
        _workspace_includes(workspace, project.path) for workspace in containing_workspaces
    )
    colocated_workspace_owned = any(
        workspace.ecosystem == project.ecosystem
        and _parent_path(workspace.path) == root
        and bool(workspace.member_patterns)
        for workspace in snapshot.inspection.workspaces
    )
    conventional_evidence = (
        not root
        or workspace_owned
        or colocated_workspace_owned
        or (
            not containing_workspaces
            and _has_standalone_package_evidence(project, root, tracked_files)
        )
    )
    conventionally_owned = conventional_evidence and (
        colocated_workspace_owned
        or not _is_operational_path(
            root, component=component, terraform_modules=snapshot.inspection.terraform_modules
        )
    )
    return root if conventionally_owned else None


def _has_standalone_package_evidence(
    project: PackageEvidence, root: str, tracked_files: dict[str, bool]
) -> bool:
    if not project.name:
        return False
    names = (
        {
            "bun.lock",
            "bun.lockb",
            "npm-shrinkwrap.json",
            "package-lock.json",
            "pnpm-lock.yaml",
            "yarn.lock",
        }
        if project.ecosystem == "npm"
        else {"Pipfile.lock", "pdm.lock", "poetry.lock", "uv.lock"}
    )
    prefix = f"{root}/" if root else ""
    if any(_is_substantive_tracked_path(f"{prefix}{name}", tracked_files) for name in names):
        return True
    if project.ecosystem == "npm":
        entrypoints = {
            "index.cjs",
            "index.js",
            "index.mjs",
            "index.ts",
            "src/index.cjs",
            "src/index.js",
            "src/index.mjs",
            "src/index.ts",
        }
    else:
        entrypoints = {
            "__main__.py",
            "app.py",
            "cli.py",
            "main.py",
            "server.py",
        }
    return any(
        _is_substantive_tracked_path(f"{prefix}{entrypoint}", tracked_files)
        for entrypoint in entrypoints
    )


def _owned_python_import_roots(
    snapshot: RepositorySnapshot, package_roots: frozenset[str]
) -> frozenset[str]:
    tracked_paths = frozenset(item.path for item in snapshot.inspection.tracked_files)
    roots: set[str] = set()
    for project in snapshot.inspection.packages:
        root = _parent_path(project.path)
        if project.ecosystem != "python" or root not in package_roots or not project.name:
            continue
        import_name = _python_import_name(project.name)
        if import_name is None:
            continue
        import_root = f"{root}/{import_name}" if root else import_name
        if f"{import_root}/__init__.py" in tracked_paths:
            roots.add(import_root)
    return frozenset(roots)


def _python_import_name(project_name: str) -> str | None:
    normalized = re.sub(r"[-.]+", "_", project_name).casefold()
    return normalized if re.fullmatch(r"[a-z0-9_]+", normalized) else None


def _is_substantive_tracked_path(path: str, tracked_files: Mapping[str, bool]) -> bool:
    return tracked_files.get(path, False)


def _workspace_contains(workspace: WorkspaceEvidence, project_path: str) -> bool:
    workspace_root = PurePosixPath(workspace.path).parent
    project_directory = PurePosixPath(project_path).parent
    try:
        relative = project_directory.relative_to(workspace_root)
    except ValueError:
        return False
    return bool(relative.parts)


def _workspace_includes(workspace: WorkspaceEvidence, project_path: str) -> bool:
    workspace_root = PurePosixPath(workspace.path).parent
    project_directory = PurePosixPath(project_path).parent
    try:
        relative = project_directory.relative_to(workspace_root)
    except ValueError:
        return False
    return any(
        workspace_pattern_matches(relative, pattern) for pattern in workspace.member_patterns
    ) and not any(
        workspace_pattern_matches(relative, pattern) for pattern in workspace.exclude_patterns
    )


def _is_owned_package_document(path: str, package_roots: frozenset[str]) -> bool:
    parts = _owned_package_relative_parts(path, frozenset(root for root in package_roots if root))
    if not parts:
        return False
    basename = parts[-1]
    stem = basename.removesuffix(".md")
    is_document_name = basename in _PACKAGE_DOCUMENT_NAMES or stem in {"RELEASES", "USAGE"}
    is_readme_variant = stem == "README" or stem.startswith(("README-", "README_", "README."))
    is_source_tree = parts[0].casefold() == "src"
    is_docs_tree = any(part.casefold() in {"doc", "docs"} for part in parts[:-1])
    return is_document_name or is_readme_variant or is_source_tree or is_docs_tree


def _is_owned_verifier_path(
    path: str,
    component: Component | None,
    package_roots: frozenset[str],
) -> bool:
    component_owned = (
        component is not None
        and component.kind in _NON_OPERATIONAL_COMPONENT_KINDS
        and (path == component.path or path.startswith(f"{component.path}/"))
    )
    return component_owned or _is_owned_package_code_path(path, package_roots)


def _is_owned_package_code_path(path: str, package_roots: frozenset[str]) -> bool:
    owned_directories = _PACKAGE_TEST_DIRECTORY_NAMES | {"bin", "scripts", "src"}
    parts = _owned_package_relative_parts(path, package_roots)
    return bool(parts) and parts[0].casefold() in owned_directories


def _is_owned_nonoperational_test(
    path: str,
    component: Component | None,
    package_roots: frozenset[str],
    standalone_package_roots: frozenset[str],
) -> bool:
    return (
        component is not None
        and component.kind == "tool"
        and PurePosixPath(component.path).parts[:1] == ("tools",)
        and component.path in package_roots
        and _is_owned_package_test(path, package_roots)
    ) or _is_owned_declared_package_test(path, component, standalone_package_roots)


def _is_owned_declared_package_test(
    path: str,
    component: Component | None,
    standalone_package_roots: frozenset[str],
) -> bool:
    return (
        component is not None
        and component.kind in _NON_OPERATIONAL_COMPONENT_KINDS
        and component.path in standalone_package_roots
        and component.path.partition("/")[0].casefold() not in _CONVENTIONAL_OPERATIONAL_ROOTS
        and _is_owned_package_test(path, frozenset({component.path}))
        and not _is_operational_path(
            PurePosixPath(path).relative_to(component.path).as_posix(),
            component=None,
            terraform_modules=(),
        )
    )


def _is_owned_package_test(path: str, package_roots: frozenset[str]) -> bool:
    parts = _owned_package_relative_parts(path, package_roots)
    return any(part.casefold() in _PACKAGE_TEST_DIRECTORY_NAMES for part in parts[:-1])


def _owned_package_relative_parts(path: str, package_roots: frozenset[str]) -> tuple[str, ...]:
    if not package_roots:
        return ()
    if not path or path == ".":
        parts: tuple[str, ...] = ()
    elif "//" in path or "/./" in path or path.startswith("./") or path.endswith(("/", "/.")):
        parts = PurePosixPath(path).parts
    else:
        parts = tuple(path.split("/"))
    for boundary in range(len(parts), -1, -1):
        if "/".join(parts[:boundary]) in package_roots:
            return parts[boundary:]
    return ()


def _is_script_test(basename: str) -> bool:
    stem, separator, extension = basename.rpartition(".")
    if not separator or extension not in _EXECUTABLE_SCRIPT_EXTENSIONS:
        return False
    return (
        stem in {"test", "spec"}
        or stem.startswith(("test-", "test_", "spec-", "spec_"))
        or stem.endswith((".test", ".spec"))
        or (extension == "py" and stem.endswith("_test"))
    )


def _is_verifier_script(basename: str) -> bool:
    _stem, separator, extension = basename.rpartition(".")
    return (
        bool(separator)
        and extension in _EXECUTABLE_SCRIPT_EXTENSIONS
        and basename.startswith("verify")
    )


def _is_operational_path(
    path: str,
    *,
    component: Component | None,
    terraform_modules: Collection[str],
) -> bool:
    if _is_terraform_path(path, terraform_modules) or _is_github_automation_path(path):
        return True
    parts = () if not path or path == "." else tuple(path.casefold().split("/"))
    if bool(parts) and parts[0] in _CONVENTIONAL_OPERATIONAL_ROOTS:
        return True
    if any(part in _NESTED_OPERATIONAL_DIRECTORY_NAMES for part in parts[1:-1]):
        return True
    if component is not None:
        return component.kind not in _NON_OPERATIONAL_COMPONENT_KINDS
    return False


def _is_terraform_artifact_path(path: str, terraform_modules: Collection[str]) -> bool:
    return "" in terraform_modules or _is_terraform_path(path, terraform_modules)


def _is_terraform_path(path: str, terraform_modules: Collection[str]) -> bool:
    while path:
        if path in terraform_modules:
            return True
        path = path.rpartition("/")[0]
    return False


def _is_github_automation_path(path: str) -> bool:
    lower = path.casefold()
    return lower in {".github/actions", ".github/workflows"} or lower.startswith(
        (".github/actions/", ".github/workflows/")
    )


_RULES_BY_ID: Final[Mapping[RuleId, Rule]] = {item.rule_id: item for item in RULES}


def _rule(rule_id: RuleId) -> Rule:
    return _RULES_BY_ID[rule_id]


def _repository_diagnostic(  # ruff: ignore[too-many-parameters] - fields are explicit
    *,
    rule_id: RuleId,
    component: Component | None,
    subject_kind: str,
    observed: str,
    expected: str,
    message: str,
    path: str,
    remediation: Remediation,
    baselineable: bool = True,
) -> Diagnostic:
    rule = _RULES_BY_ID[rule_id]
    component_id = component.component_id if component is not None else ComponentId("repository")
    return Diagnostic(
        rule_id=rule.rule_id,
        rule_version=rule.version,
        severity=rule.severity,
        evidence_level="verified",
        component_id=component_id,
        subject_kind=subject_kind,
        observed=observed,
        expected=expected,
        message=message,
        path=path,
        manifest_anchor=f"tracked_files.{path}",
        remediation=remediation,
        baselineable=baselineable,
    )


def _documentation_diagnostics(
    snapshot: RepositorySnapshot, enabled: frozenset[RuleId]
) -> tuple[Diagnostic, ...]:
    diagnostics = (
        added_markdown_diagnostics(snapshot, rule=_rule(ADDED_MARKDOWN_RULE_ID))
        if ADDED_MARKDOWN_RULE_ID in enabled
        else ()
    )
    if MARKDOWN_ONLY_RULE_ID in enabled and not diagnostics:
        diagnostics += markdown_only_diagnostics(snapshot, rule=_rule(MARKDOWN_ONLY_RULE_ID))
    if MARKDOWN_WORD_GROWTH_RULE_ID in enabled:
        diagnostics += markdown_word_growth_diagnostics(
            snapshot, rule=_rule(MARKDOWN_WORD_GROWTH_RULE_ID)
        )
    if GENERATED_DOCUMENTATION_RULE_ID in enabled:
        diagnostics += generated_documentation_diagnostics(
            snapshot, rule=_rule(GENERATED_DOCUMENTATION_RULE_ID)
        )
    if LOCAL_LINKS_RULE_ID in enabled:
        diagnostics += local_link_diagnostics(snapshot, rule=_rule(LOCAL_LINKS_RULE_ID))
    if MAKE_TARGETS_RULE_ID in enabled:
        diagnostics += make_target_diagnostics(snapshot, rule=_rule(MAKE_TARGETS_RULE_ID))
    return diagnostics


class SarjPolicy:
    policy_id: ClassVar[PolicyId] = PolicyId("sarj")
    policy_version: ClassVar[int] = POLICY_SPEC.policy_version
    profile_id: ClassVar[ProfileId] = PROFILE_ID
    default_rule_ids: ClassVar[tuple[str, ...]] = (
        "repository/artifacts/untyped-javascript",
        "repository/artifacts/bespoke-iac-verifiers",
    )
    required_rule_ids: ClassVar[tuple[str, ...]] = (
        _BESPOKE_VERIFIERS_RULE_ID,
        _SCRIPT_TEST_DIRECTORIES_RULE_ID,
        _TERRAFORM_TEST_FILES_RULE_ID,
    )
    exception_free_rule_ids: ClassVar[frozenset[RuleId]] = frozenset({_BESPOKE_VERIFIERS_RULE_ID})

    @staticmethod
    def spec() -> PolicySpec:
        return POLICY_SPEC

    @staticmethod
    def rules() -> tuple[Rule, ...]:
        return RULES

    @staticmethod
    def evaluate_repository(
        snapshot: RepositorySnapshot, *, enabled_rule_ids: frozenset[RuleId] | None = None
    ) -> tuple[Diagnostic, ...]:
        enabled = (
            frozenset(rule.rule_id for rule in RULES)
            if enabled_rule_ids is None
            else enabled_rule_ids
        )
        separate_rules = {
            ADDED_MARKDOWN_RULE_ID,
            MARKDOWN_ONLY_RULE_ID,
            MARKDOWN_WORD_GROWTH_RULE_ID,
            GENERATED_DOCUMENTATION_RULE_ID,
            LOCAL_LINKS_RULE_ID,
            MAKE_TARGETS_RULE_ID,
            MIGRATION_CONSOLIDATION_RULE_ID,
            PULL_REQUEST_TEMPLATE_SECTIONS_RULE_ID,
            UNTYPED_JAVASCRIPT_RULE_ID,
            UNDECLARED_IMAGES_RULE_ID,
            LOCAL_RESIDUE_RULE_ID,
            MODULE_CLUSTER_RULE_ID,
            MODULE_LAYOUT_RULE_ID,
            MAKEFILE_GROWTH_RULE_ID,
            _SCRIPT_TEST_DIRECTORIES_RULE_ID,
            _TERRAFORM_TEST_FILES_RULE_ID,
            CROSS_PACKAGE_DUPLICATES_RULE_ID,
            UNREFERENCED_SCRIPT_RULE_ID,
            CONFLICTING_FRONTEND_CONFIGS_RULE_ID,
            NEXTJS_ROUTER_TOPOLOGY_RULE_ID,
            LEGACY_STYLESHEETS_RULE_ID,
            NEXTJS_ROUTE_BOUNDARIES_RULE_ID,
            UNREFERENCED_PUBLIC_ASSETS_RULE_ID,
        }
        diagnostics = _repository_artifact_diagnostics(snapshot) if enabled - separate_rules else ()
        diagnostics += _documentation_diagnostics(snapshot, enabled)
        for rule_id, evaluate in (
            (MIGRATION_CONSOLIDATION_RULE_ID, migration_diagnostics),
            (PULL_REQUEST_TEMPLATE_SECTIONS_RULE_ID, pull_request_template_diagnostics),
            (UNTYPED_JAVASCRIPT_RULE_ID, javascript_diagnostics),
            (UNDECLARED_IMAGES_RULE_ID, image_diagnostics),
            (LOCAL_RESIDUE_RULE_ID, local_residue_diagnostics),
            (MODULE_CLUSTER_RULE_ID, module_cluster_diagnostics),
            (MODULE_LAYOUT_RULE_ID, module_layout_diagnostics),
            (_SCRIPT_TEST_DIRECTORIES_RULE_ID, _script_test_directory_diagnostics),
            (_TERRAFORM_TEST_FILES_RULE_ID, _terraform_test_file_diagnostics),
            (CROSS_PACKAGE_DUPLICATES_RULE_ID, _cross_package_duplicate_diagnostics),
            (UNREFERENCED_SCRIPT_RULE_ID, unreferenced_script_diagnostics),
            (CONFLICTING_FRONTEND_CONFIGS_RULE_ID, conflicting_frontend_configs_diagnostics),
            (NEXTJS_ROUTER_TOPOLOGY_RULE_ID, nextjs_router_topology_diagnostics),
            (LEGACY_STYLESHEETS_RULE_ID, legacy_stylesheets_diagnostics),
            (NEXTJS_ROUTE_BOUNDARIES_RULE_ID, nextjs_route_boundaries_diagnostics),
            (UNREFERENCED_PUBLIC_ASSETS_RULE_ID, unreferenced_public_assets_diagnostics),
        ):
            if rule_id in enabled:
                diagnostics += evaluate(snapshot, rule=_rule(rule_id))
        if MAKEFILE_GROWTH_RULE_ID in enabled and snapshot.makefile_comparison is not None:
            diagnostics += makefile_diagnostics(snapshot, rule=_rule(MAKEFILE_GROWTH_RULE_ID))
        strict_paths = {
            item.path for item in diagnostics if item.rule_id == _SCRIPT_TEST_DIRECTORIES_RULE_ID
        }
        overlap_rules = {
            "repository/artifacts/operational-script-tests",
            "repository/artifacts/bespoke-iac-verifiers",
        }
        return tuple(
            item
            for item in diagnostics
            if item.rule_id in enabled
            and (item.path not in strict_paths or item.rule_id not in overlap_rules)
        )
