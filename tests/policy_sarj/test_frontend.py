from __future__ import annotations

from dataclasses import replace
import json
import shutil
import subprocess
from typing import TYPE_CHECKING

import pytest

from repo_standards.core.models import (
    GitObjectId,
    InputProvenance,
    Manifest,
    PackageEvidence,
    PublicAssetReferenceEvidence,
    RepositoryId,
    RepositoryInspection,
    RepositorySnapshot,
    RuleId,
    TrackedFileEvidence,
    TrackedText,
)
from repo_standards.policy_sarj import SarjPolicy
from repo_standards.policy_sarj.frontend import (
    CONFLICTING_FRONTEND_CONFIGS_RULE_ID,
    LEGACY_STYLESHEETS_RULE_ID,
    NEXTJS_ROUTE_BOUNDARIES_RULE_ID,
    NEXTJS_ROUTER_TOPOLOGY_RULE_ID,
    UNREFERENCED_PUBLIC_ASSETS_RULE_ID,
    is_public_asset_candidate,
)
from repo_standards.repository import RepositoryAnalysisRequest, analyze_repository


if TYPE_CHECKING:
    from pathlib import Path

    from repo_standards.core.models import Diagnostic


def _snapshot(
    *paths: str,
    texts: tuple[TrackedText, ...] = (),
    public_assets: PublicAssetReferenceEvidence | None = None,
) -> RepositorySnapshot:
    tracked = tuple(
        TrackedFileEvidence(path=path, object_id=f"{index + 1:040x}")
        for index, path in enumerate(paths)
    )
    packages = tuple(
        PackageEvidence("npm", path, "pkg", private=True, workspace_root=False)
        for path in paths
        if path.rpartition("/")[2] == "package.json"
    )
    return RepositorySnapshot(
        manifest=Manifest(repository_id=RepositoryId("example-repository"), components=()),
        baseline=None,
        inspection=RepositoryInspection(
            source_revision="a" * 40,
            tree_digest="b" * 40,
            tracked_file_count=len(tracked),
            packages=packages,
            workflow_paths=(),
            cloudbuild_paths=(),
            dockerfile_paths=(),
            terraform_modules=(),
            issues=(),
            tracked_files=tracked,
        ),
        provenance=InputProvenance(
            mode="git-tree",
            source_revision="a" * 40,
            tree_digest="b" * 40,
            manifest_path=".repo-standards/repository.toml",
            manifest_object_id=GitObjectId("c" * 40),
            manifest_digest="d" * 64,
        ),
        tracked_texts=texts,
        public_asset_references=public_assets,
    )


def _evaluate(snapshot: RepositorySnapshot, rule_id: RuleId) -> tuple[Diagnostic, ...]:
    return SarjPolicy.evaluate_repository(snapshot, enabled_rule_ids=frozenset({rule_id}))


@pytest.mark.parametrize(
    ("paths", "expected_subject"),
    [
        pytest.param(
            ("package.json", "package-lock.json", "yarn.lock"),
            "conflicting-lockfiles",
            id="competing-lockfiles",
        ),
        pytest.param(
            ("apps/web/eslint.config.mjs", "apps/web/.eslintrc.json"),
            "conflicting-frontend-tool-config",
            id="eslint-flat-and-legacy",
        ),
        pytest.param(
            ("apps/web/vite.config.ts", "apps/web/vite.config.mjs"),
            "conflicting-frontend-tool-config",
            id="duplicate-vite-config",
        ),
        pytest.param(
            ("apps/web/next.config.ts", "apps/web/next.config.mjs"),
            "conflicting-frontend-tool-config",
            id="duplicate-next-config",
        ),
        pytest.param(
            ("apps/web/postcss.config.json", "apps/web/postcss.config.mjs"),
            "conflicting-frontend-tool-config",
            id="duplicate-postcss-config",
        ),
        pytest.param(
            ("apps/web/tailwind.config.ts", "apps/web/tailwind.config.js"),
            "conflicting-frontend-tool-config",
            id="duplicate-tailwind-config",
        ),
    ],
)
def test_conflicting_frontend_configs_flags_competing_files(
    paths: tuple[str, ...], expected_subject: str
) -> None:
    findings = _evaluate(_snapshot(*paths), CONFLICTING_FRONTEND_CONFIGS_RULE_ID)
    assert len(findings) == 1
    assert findings[0].subject_kind == expected_subject
    assert findings[0].severity == "error"


def test_conflicting_frontend_configs_allows_single_config_and_open_next() -> None:
    paths = (
        "apps/web/package.json",
        "apps/web/yarn.lock",
        "apps/web/next.config.ts",
        "apps/web/open-next.config.ts",
        "apps/web/postcss.config.json",
        "apps/web/eslint.config.mts",
        "apps/other/pnpm-lock.yaml",
    )
    assert _evaluate(_snapshot(*paths), CONFLICTING_FRONTEND_CONFIGS_RULE_ID) == ()


@pytest.mark.parametrize(
    "deps",
    [
        pytest.param({"dependencies": {"tailwindcss": "^4.1.0"}}, id="tailwindcss-caret-4"),
        pytest.param({"devDependencies": {"tailwindcss": "4.0.0"}}, id="tailwindcss-exact-4"),
        pytest.param(
            {"devDependencies": {"@tailwindcss/postcss": "^4.0.0"}},
            id="tailwindcss-postcss-v4",
        ),
        pytest.param(
            {"devDependencies": {"@tailwindcss/vite": "^4.0.0"}}, id="tailwindcss-vite-v4"
        ),
    ],
)
def test_conflicting_frontend_configs_flags_obsolete_tailwind_v4_config(
    deps: dict[str, dict[str, str]],
) -> None:
    snapshot = _snapshot(
        "apps/web/package.json",
        "apps/web/tailwind.config.ts",
        texts=(TrackedText("apps/web/package.json", json.dumps(deps)),),
    )
    findings = _evaluate(snapshot, CONFLICTING_FRONTEND_CONFIGS_RULE_ID)
    assert len(findings) == 1
    assert findings[0].subject_kind == "obsolete-tailwind-v4-config"
    assert findings[0].path == "apps/web/tailwind.config.ts"


def test_conflicting_frontend_configs_allows_tailwind_v3_config() -> None:
    snapshot = _snapshot(
        "apps/web/package.json",
        "apps/web/tailwind.config.ts",
        texts=(
            TrackedText(
                "apps/web/package.json", json.dumps({"dependencies": {"tailwindcss": "^3.4.17"}})
            ),
        ),
    )
    assert _evaluate(snapshot, CONFLICTING_FRONTEND_CONFIGS_RULE_ID) == ()


def test_nextjs_router_topology_flags_page_route_collision_and_pages_drift() -> None:
    pkg = TrackedText("apps/web/package.json", json.dumps({"dependencies": {"next": "15.1.0"}}))
    snapshot = _snapshot(
        "apps/web/package.json",
        "apps/web/src/app/layout.tsx",
        "apps/web/src/app/items/page.tsx",
        "apps/web/src/app/items/route.ts",
        "apps/web/src/app/items/page.test.tsx",
        "apps/web/src/pages/legacy.tsx",
        "apps/web/src/pages/api/health.ts",
        texts=(pkg,),
    )
    findings = _evaluate(snapshot, NEXTJS_ROUTER_TOPOLOGY_RULE_ID)
    assert [(item.subject_kind, item.path) for item in findings] == [
        ("nextjs-page-route-collision", "apps/web/src/app/items/page.tsx"),
        ("nextjs-legacy-pages-router", "apps/web/src/pages/legacy.tsx"),
    ]


def test_nextjs_router_topology_skips_non_nextjs_packages_and_colocated_tests() -> None:
    non_next = TrackedText(
        "apps/site/package.json", json.dumps({"dependencies": {"astro": "^5.0.0"}})
    )
    next_pkg = TrackedText(
        "apps/web/package.json", json.dumps({"dependencies": {"next": "^15.0.0"}})
    )
    snapshot = _snapshot(
        "apps/site/package.json",
        "apps/site/src/app/items/page.tsx",
        "apps/site/src/app/items/route.ts",
        "apps/web/package.json",
        "apps/web/src/app/layout.tsx",
        "apps/web/src/app/dashboard/page.tsx",
        "apps/web/src/app/dashboard/page.test.tsx",
        "apps/web/src/app/api/items/route.ts",
        texts=(non_next, next_pkg),
    )
    assert _evaluate(snapshot, NEXTJS_ROUTER_TOPOLOGY_RULE_ID) == ()


@pytest.mark.parametrize(
    "path",
    [
        "src/styles/app.scss",
        "src/styles/theme.SASS",
        "src/styles/grid.less",
        "src/styles/legacy.styl",
        "src/styles/tokens.pcss",
    ],
)
def test_legacy_stylesheets_flags_preprocessor_extensions(path: str) -> None:
    findings = _evaluate(_snapshot(path), LEGACY_STYLESHEETS_RULE_ID)
    assert len(findings) == 1
    assert findings[0].severity == "warning"
    assert findings[0].path == path


@pytest.mark.parametrize("path", ["src/styles/globals.css", "src/components/button.module.css"])
def test_legacy_stylesheets_allows_native_css(path: str) -> None:
    assert _evaluate(_snapshot(path), LEGACY_STYLESHEETS_RULE_ID) == ()


def test_nextjs_route_boundaries_checks_root_and_top_level_segments() -> None:
    pkg = TrackedText("apps/web/package.json", json.dumps({"dependencies": {"next": "15.1.0"}}))
    snapshot = _snapshot(
        "apps/web/package.json",
        "apps/web/src/app/layout.tsx",
        "apps/web/src/app/dashboard/page.tsx",
        "apps/web/src/app/settings/page.tsx",
        "apps/web/src/app/settings/loading.tsx",
        "apps/web/src/app/settings/error.tsx",
        "apps/web/src/app/_internal/page.tsx",
        "apps/web/src/app/api/route.ts",
        texts=(pkg,),
    )
    findings = _evaluate(snapshot, NEXTJS_ROUTE_BOUNDARIES_RULE_ID)
    assert [(item.subject_kind, item.path) for item in findings] == [
        ("nextjs-missing-segment-error", "apps/web/src/app/dashboard/page.tsx"),
        ("nextjs-missing-segment-loading", "apps/web/src/app/dashboard/page.tsx"),
        ("nextjs-missing-root-error-boundary", "apps/web/src/app/layout.tsx"),
        ("nextjs-missing-root-not-found-boundary", "apps/web/src/app/layout.tsx"),
    ]
    assert all(item.severity == "warning" for item in findings)


@pytest.mark.parametrize(
    ("path", "candidate"),
    [
        ("apps/web/public/logo.png", True),
        ("apps/web/public/integrations/salla.png", True),
        ("apps/web/public/favicon.ico", False),
        ("apps/web/public/favicon-16x16.png", False),
        ("apps/web/public/robots.txt", False),
        ("apps/web/public/sitemap-0.xml", False),
        ("apps/web/public/manifest.json", False),
        ("apps/web/public/site.webmanifest", False),
        ("apps/web/public/_headers", False),
        ("apps/web/public/_redirects", False),
        ("apps/web/public/.well-known/apple-app-site-association", False),
        ("apps/web/public/apple-touch-icon.png", False),
        ("apps/web/public/og-image.png", False),
        ("apps/web/public/sw.js", False),
        ("apps/web/public/mockServiceWorker.js", False),
        ("apps/web/src/logo.png", False),
    ],
)
def test_public_asset_candidate_exclusions(path: str, *, candidate: bool) -> None:
    assert is_public_asset_candidate(path) is candidate


def test_unreferenced_public_assets_respects_literal_and_dynamic_prefix_refs() -> None:
    candidates = (
        "apps/web/public/logo.png",
        "apps/web/public/unused.png",
        "apps/web/public/icons/check.svg",
        "apps/web/public/icons/cross.svg",
    )
    referrers = (
        TrackedText("apps/web/src/header.tsx", 'export const src = "/logo.png";'),
        TrackedText("apps/web/src/icon.tsx", "export const icon = `/icons/${name}.svg`;"),
        TrackedText(
            ".repo-standards/repository.toml",
            '[[images.artifacts]]\npath = "apps/web/public/unused.png"\n',
        ),
    )
    snapshot = _snapshot(
        *candidates,
        *(item.path for item in referrers),
        public_assets=PublicAssetReferenceEvidence(candidates, referrers),
    )
    findings = _evaluate(snapshot, UNREFERENCED_PUBLIC_ASSETS_RULE_ID)
    assert [(item.path, item.severity) for item in findings] == [
        ("apps/web/public/unused.png", "warning")
    ]


def _git(root: Path, *arguments: str) -> str:
    executable = shutil.which("git")
    assert executable is not None
    result = subprocess.run(
        [executable, "-C", str(root), *arguments],
        check=True,
        capture_output=True,
        timeout=10,
        env={"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "LC_ALL": "C"},
    )
    return result.stdout.decode().strip()


def _write_frontend_fixture(root: Path) -> None:
    (root / ".repo-standards").mkdir()
    (root / ".repo-standards/repository.toml").write_text(
        'repository_id = "fe-fixture"\ncomponents = []\n', encoding="utf-8"
    )
    (root / "package.json").write_text(
        json.dumps({"dependencies": {"next": "^15.0.0", "tailwindcss": "^4.0.0"}}),
        encoding="utf-8",
    )
    (root / "tailwind.config.ts").write_text("export default {};\n", encoding="utf-8")
    (root / "src/app").mkdir(parents=True)
    (root / "src/app/layout.tsx").write_text(
        "export default function Layout() {}\n", encoding="utf-8"
    )
    (root / "src/app/page.tsx").write_text("export default function Page() {}\n", encoding="utf-8")
    (root / "src/app/route.ts").write_text("export async function GET() {}\n", encoding="utf-8")
    (root / "src/theme.scss").write_text("body { color: red; }\n", encoding="utf-8")
    (root / "public").mkdir()
    (root / "public/dead.png").write_bytes(b"\x89PNG\r\n\x1a\n")
    (root / "public/live.svg").write_text("<svg/>\n", encoding="utf-8")
    (root / "src/logo.tsx").write_text('export const LOGO = "/live.svg";\n', encoding="utf-8")
    _git(root, "init", "--quiet")
    _git(root, "add", ".")
    _git(
        root,
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "--quiet",
        "-m",
        "fixture",
    )


def test_frontend_rules_integrate_with_git_tree_analysis(tmp_path: Path) -> None:
    _write_frontend_fixture(tmp_path)
    report = analyze_repository(
        RepositoryAnalysisRequest(
            root=tmp_path,
            enabled_rule_ids=(
                str(CONFLICTING_FRONTEND_CONFIGS_RULE_ID),
                str(NEXTJS_ROUTER_TOPOLOGY_RULE_ID),
                str(LEGACY_STYLESHEETS_RULE_ID),
                str(NEXTJS_ROUTE_BOUNDARIES_RULE_ID),
                str(UNREFERENCED_PUBLIC_ASSETS_RULE_ID),
            ),
        )
    )
    assert report.completion == "complete"
    assert {(item.rule_id, item.path) for item in report.diagnostics} == {
        (CONFLICTING_FRONTEND_CONFIGS_RULE_ID, "tailwind.config.ts"),
        (NEXTJS_ROUTER_TOPOLOGY_RULE_ID, "src/app/page.tsx"),
        (LEGACY_STYLESHEETS_RULE_ID, "src/theme.scss"),
        (NEXTJS_ROUTE_BOUNDARIES_RULE_ID, "src/app/layout.tsx"),
        (UNREFERENCED_PUBLIC_ASSETS_RULE_ID, "public/dead.png"),
    }
    disabled = analyze_repository(
        replace(RepositoryAnalysisRequest(root=tmp_path), enabled_rule_ids=())
    )
    assert disabled.completion == "complete"
    assert disabled.diagnostics == ()
