from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from pathlib import PurePosixPath
import posixpath
import re
from typing import TYPE_CHECKING, ClassVar

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from repo_standards.core.canonical import ComponentIndex
from repo_standards.core.models import (
    ComponentId,
    Diagnostic,
    Remediation,
    RuleId,
    SourceLocation,
)
from repo_standards.core.pull_request_size import is_test_path

from .scripts import is_script_referrer


if TYPE_CHECKING:
    from collections.abc import Mapping

    from repo_standards.core.models import RepositorySnapshot, RuleDefinition, TrackedText


@dataclass(frozen=True, slots=True)
class _ToolConfigFamily:
    tool: str
    basenames: frozenset[str]


@dataclass(frozen=True, slots=True)
class _AppRouterScan:
    diagnostics: list[Diagnostic]
    has_app_router: bool


CONFLICTING_FRONTEND_CONFIGS_RULE_ID = RuleId("repository/artifacts/conflicting-frontend-configs")
NEXTJS_ROUTER_TOPOLOGY_RULE_ID = RuleId("repository/frontend/nextjs-router-topology")
LEGACY_STYLESHEETS_RULE_ID = RuleId("repository/artifacts/legacy-stylesheets")
NEXTJS_ROUTE_BOUNDARIES_RULE_ID = RuleId("repository/frontend/nextjs-route-boundaries")
UNREFERENCED_PUBLIC_ASSETS_RULE_ID = RuleId("repository/artifacts/unreferenced-public-assets")

_LOCKFILE_BASENAMES = frozenset(
    {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb"}
)
_REFERRER_EXCLUDED_LOCKFILES = _LOCKFILE_BASENAMES | frozenset(
    {"uv.lock", "poetry.lock", "cargo.lock", "gemfile.lock", "composer.lock", "podfile.lock"}
)
_BINARY_REFERRER_SUFFIXES = frozenset(
    {
        ".avif",
        ".bin",
        ".bmp",
        ".db",
        ".dll",
        ".dylib",
        ".eot",
        ".exe",
        ".gif",
        ".gz",
        ".ico",
        ".jar",
        ".jpeg",
        ".jpg",
        ".mov",
        ".mp3",
        ".mp4",
        ".ogg",
        ".otf",
        ".parquet",
        ".pb",
        ".pdf",
        ".png",
        ".pyc",
        ".pyo",
        ".so",
        ".sqlite",
        ".sqlite3",
        ".tar",
        ".tgz",
        ".tif",
        ".tiff",
        ".ttf",
        ".wasm",
        ".wav",
        ".webm",
        ".webp",
        ".woff",
        ".woff2",
        ".zip",
    }
)
_JS_CONFIG_EXTENSIONS = ("js", "mjs", "cjs", "ts", "mts", "cts")
_ESLINT_FLAT_BASENAMES = frozenset(f"eslint.config.{ext}" for ext in _JS_CONFIG_EXTENSIONS)
_ESLINT_LEGACY_BASENAMES = frozenset(
    {
        ".eslintrc",
        ".eslintrc.js",
        ".eslintrc.cjs",
        ".eslintrc.yaml",
        ".eslintrc.yml",
        ".eslintrc.json",
    }
)
_TOOL_CONFIG_FAMILIES: tuple[_ToolConfigFamily, ...] = (
    _ToolConfigFamily("vite", frozenset(f"vite.config.{ext}" for ext in _JS_CONFIG_EXTENSIONS)),
    _ToolConfigFamily("next", frozenset(f"next.config.{ext}" for ext in _JS_CONFIG_EXTENSIONS)),
    _ToolConfigFamily(
        "postcss",
        frozenset(
            (*(f"postcss.config.{ext}" for ext in _JS_CONFIG_EXTENSIONS), "postcss.config.json")
        ),
    ),
    _ToolConfigFamily(
        "tailwind", frozenset(f"tailwind.config.{ext}" for ext in _JS_CONFIG_EXTENSIONS)
    ),
)
_TAILWIND_CONFIG_BASENAMES = frozenset(f"tailwind.config.{ext}" for ext in _JS_CONFIG_EXTENSIONS)
_TAILWIND_V4_SPEC = re.compile(r"^\s*(?:\^|~|>=|=)?4(?:\.|$|\s)")

_NEXTJS_CODE_EXTENSIONS = ("ts", "tsx", "js", "jsx")
_NEXTJS_PAGE_NAMES = frozenset(f"page.{ext}" for ext in _NEXTJS_CODE_EXTENSIONS)
_NEXTJS_ROUTE_NAMES = frozenset(f"route.{ext}" for ext in _NEXTJS_CODE_EXTENSIONS)
_NEXTJS_LAYOUT_NAMES = frozenset(f"layout.{ext}" for ext in _NEXTJS_CODE_EXTENSIONS)
_NEXTJS_ERROR_NAMES = frozenset(f"error.{ext}" for ext in _NEXTJS_CODE_EXTENSIONS)
_NEXTJS_NOT_FOUND_NAMES = frozenset(f"not-found.{ext}" for ext in _NEXTJS_CODE_EXTENSIONS)
_NEXTJS_LOADING_NAMES = frozenset(f"loading.{ext}" for ext in _NEXTJS_CODE_EXTENSIONS)
_NEXTJS_PAGES_EXTENSIONS = frozenset(f".{ext}" for ext in _NEXTJS_CODE_EXTENSIONS)

_LEGACY_STYLESHEET_SUFFIXES = (".scss", ".sass", ".less", ".styl", ".pcss")

_PUBLIC_EXCLUDED_EXACT = frozenset(
    {
        "robots.txt",
        "site.webmanifest",
        "_headers",
        "_redirects",
        "sw.js",
        "mockserviceworker.js",
    }
)
_PUBLIC_EXCLUDED_PREFIXES = ("favicon", "apple-touch-icon", "og-", "manifest.")
_FIXTURE_DIRS = frozenset(
    {
        "fixture",
        "fixtures",
        "testdata",
        "__fixtures__",
        "__snapshots__",
        "golden",
        "goldens",
        "node_modules",
    }
)


def is_public_asset_candidate(path: str) -> bool:
    if (
        public_relative := _public_relative_path(path)
    ) is None or public_relative.casefold().startswith(".well-known/"):
        return False
    parts = {part.casefold() for part in PurePosixPath(path).parts[:-1]}
    basename = PurePosixPath(public_relative).name.casefold()
    if (
        not parts.isdisjoint(_FIXTURE_DIRS)
        or basename in _PUBLIC_EXCLUDED_EXACT
        or basename.startswith(_PUBLIC_EXCLUDED_PREFIXES)
    ):
        return False
    return not (basename.startswith("sitemap") and basename.endswith(".xml"))


def is_public_asset_referrer(path: str) -> bool:
    if not is_script_referrer(path):
        return False
    pure = PurePosixPath(path)
    return (
        pure.name.casefold() not in _REFERRER_EXCLUDED_LOCKFILES
        and pure.suffix.casefold() not in _BINARY_REFERRER_SUFFIXES
    )


def _matching_paths(by_name: Mapping[str, str], names: frozenset[str]) -> list[str]:
    return [path for name, path in sorted(by_name.items()) if name in names]


def _directory_index(paths: tuple[str, ...]) -> dict[str, list[str]]:
    by_directory: dict[str, list[str]] = defaultdict(list)
    for path in paths:
        by_directory[posixpath.dirname(path)].append(path)
    return by_directory


def _directory_name_map(paths: list[str]) -> dict[str, str]:
    return {posixpath.basename(path).casefold(): path for path in sorted(paths)}


def conflicting_frontend_configs_diagnostics(
    snapshot: RepositorySnapshot, *, rule: RuleDefinition
) -> tuple[Diagnostic, ...]:
    components = ComponentIndex(snapshot.manifest.components)
    by_directory = _directory_index(tuple(item.path for item in snapshot.inspection.tracked_files))
    package_deps = _package_dependencies_by_root(snapshot.tracked_texts)
    diagnostics: list[Diagnostic] = []

    for directory in sorted(by_directory):
        by_name = _directory_name_map(by_directory[directory])
        dir_label = directory or "."
        diagnostics.extend(
            _directory_config_conflicts(
                dir_label=dir_label,
                by_name=by_name,
                deps=package_deps.get(directory),
                rule=rule,
                components=components,
            )
        )

    return tuple(sorted(diagnostics, key=lambda item: (item.path, item.manifest_anchor)))


def _directory_config_conflicts(
    *,
    dir_label: str,
    by_name: Mapping[str, str],
    deps: Mapping[str, str] | None,
    rule: RuleDefinition,
    components: ComponentIndex,
) -> list[Diagnostic]:
    diagnostics: list[Diagnostic] = []
    lockfiles = _matching_paths(by_name, _LOCKFILE_BASENAMES)
    if len(lockfiles) > 1:
        diagnostics.append(
            _diagnostic(
                rule=rule,
                components=components,
                path=lockfiles[0],
                anchor=f"tracked_files.{dir_label}:lockfiles",
                subject_kind="conflicting-lockfiles",
                observed=", ".join(lockfiles),
                expected="at most one package-manager lockfile per directory",
                message=(
                    "Multiple competing JavaScript package-manager lockfiles are tracked in "
                    "the same directory."
                ),
                summary="Keep a single authoritative package-manager lockfile.",
                steps=(
                    "Remove stale lockfiles from other package managers in this directory.",
                    "Regenerate the single remaining lockfile with the owning package manager.",
                ),
            )
        )

    eslint_flat = _matching_paths(by_name, _ESLINT_FLAT_BASENAMES)
    eslint_legacy = _matching_paths(by_name, _ESLINT_LEGACY_BASENAMES)
    if (eslint_flat and eslint_legacy) or len(eslint_flat) > 1 or len(eslint_legacy) > 1:
        conflicting_eslint = sorted((*eslint_flat, *eslint_legacy))
        diagnostics.append(
            _diagnostic(
                rule=rule,
                components=components,
                path=conflicting_eslint[0],
                anchor=f"tracked_files.{dir_label}:eslint-config",
                subject_kind="conflicting-frontend-tool-config",
                observed=", ".join(conflicting_eslint),
                expected="one ESLint configuration format per directory",
                message=("Competing ESLint configuration files are tracked in the same directory."),
                summary="Keep a single ESLint configuration per package root.",
                steps=(
                    (
                        "Migrate remaining rules into one ESLint configuration and remove the "
                        "competing file."
                    ),
                ),
            )
        )

    diagnostics.extend(
        _tool_config_conflicts(
            dir_label=dir_label, by_name=by_name, rule=rule, components=components
        )
    )
    if deps is not None and _uses_tailwind_v4(deps):
        diagnostics.extend(
            _obsolete_tailwind_v4_diagnostics(
                tailwind_configs=_matching_paths(by_name, _TAILWIND_CONFIG_BASENAMES),
                rule=rule,
                components=components,
            )
        )
    return diagnostics


def _tool_config_conflicts(
    *,
    dir_label: str,
    by_name: Mapping[str, str],
    rule: RuleDefinition,
    components: ComponentIndex,
) -> list[Diagnostic]:
    diagnostics: list[Diagnostic] = []
    for family in _TOOL_CONFIG_FAMILIES:
        matched = _matching_paths(by_name, family.basenames)
        if len(matched) > 1:
            diagnostics.append(
                _diagnostic(
                    rule=rule,
                    components=components,
                    path=matched[0],
                    anchor=f"tracked_files.{dir_label}:{family.tool}-config",
                    subject_kind="conflicting-frontend-tool-config",
                    observed=", ".join(matched),
                    expected=f"at most one {family.tool} configuration file per directory",
                    message=(
                        f"Multiple {family.tool} configuration files are tracked in the same "
                        "directory."
                    ),
                    summary=f"Keep one authoritative {family.tool} configuration per package root.",
                    steps=(
                        (
                            f"Consolidate settings into one {family.tool} config file and remove "
                            "duplicates."
                        ),
                    ),
                )
            )
    return diagnostics


def _obsolete_tailwind_v4_diagnostics(
    *,
    tailwind_configs: list[str],
    rule: RuleDefinition,
    components: ComponentIndex,
) -> list[Diagnostic]:
    return [
        _diagnostic(
            rule=rule,
            components=components,
            path=config_path,
            anchor=f"tracked_files.{config_path}:obsolete-tailwind-v4-config",
            subject_kind="obsolete-tailwind-v4-config",
            observed=config_path,
            expected="CSS-first @theme configuration for Tailwind CSS v4",
            message=(
                "Tailwind CSS v4 package tracks a legacy tailwind.config.* file that "
                "is ignored unless explicitly loaded with @config."
            ),
            summary="Remove obsolete tailwind.config.* or migrate tokens to @theme.",
            steps=(
                "Move any active theme or plugin settings into CSS @theme / @plugin.",
                "Delete the leftover tailwind.config.* file.",
            ),
        )
        for config_path in tailwind_configs
    ]


def nextjs_router_topology_diagnostics(
    snapshot: RepositorySnapshot, *, rule: RuleDefinition
) -> tuple[Diagnostic, ...]:
    components = ComponentIndex(snapshot.manifest.components)
    nextjs_roots = _nextjs_package_roots(snapshot.tracked_texts)
    if not nextjs_roots:
        return ()

    tracked_paths = tuple(item.path for item in snapshot.inspection.tracked_files)
    by_directory = _directory_index(tracked_paths)

    diagnostics: list[Diagnostic] = []
    for pkg_root in sorted(nextjs_roots):
        scan = _app_router_collision_diagnostics(
            pkg_root=pkg_root,
            tracked_paths=tracked_paths,
            by_directory=by_directory,
            rule=rule,
            components=components,
        )
        diagnostics.extend(scan.diagnostics)
        if scan.has_app_router:
            diagnostics.extend(
                _legacy_pages_router_diagnostics(
                    pkg_root=pkg_root,
                    tracked_paths=tracked_paths,
                    rule=rule,
                    components=components,
                )
            )
    return tuple(sorted(diagnostics, key=lambda item: (item.path, item.manifest_anchor)))


def _app_router_collision_diagnostics(
    *,
    pkg_root: str,
    tracked_paths: tuple[str, ...],
    by_directory: Mapping[str, list[str]],
    rule: RuleDefinition,
    components: ComponentIndex,
) -> _AppRouterScan:
    diagnostics: list[Diagnostic] = []
    has_app_router = False
    for app_root in _app_router_roots(pkg_root, tracked_paths):
        for directory in _subtree_directories(by_directory, app_root):
            names = _directory_name_map(by_directory[directory])
            pages = _matching_paths(names, _NEXTJS_PAGE_NAMES)
            routes = _matching_paths(names, _NEXTJS_ROUTE_NAMES)
            if pages or not _NEXTJS_LAYOUT_NAMES.isdisjoint(names):
                has_app_router = True
            if pages and routes:
                colliding = sorted((*pages, *routes))
                diagnostics.append(
                    _diagnostic(
                        rule=rule,
                        components=components,
                        path=colliding[0],
                        anchor=f"tracked_files.{directory}:page-route-collision",
                        subject_kind="nextjs-page-route-collision",
                        observed=", ".join(colliding),
                        expected="either a page or a route handler in one App Router segment",
                        message=(
                            "Next.js App Router segment contains both page.* and route.* "
                            "files, which is a guaranteed build collision."
                        ),
                        summary="Separate the page and route handler into distinct segments.",
                        steps=(
                            (
                                "Move the API route handler under an explicit route segment (for "
                                "example /api/...) or remove the conflicting file."
                            ),
                        ),
                    )
                )
    return _AppRouterScan(diagnostics=diagnostics, has_app_router=has_app_router)


def _subtree_directories(by_directory: Mapping[str, list[str]], root: str) -> list[str]:
    prefix = f"{root}/"
    return [
        directory
        for directory in sorted(by_directory)
        if directory == root or directory.startswith(prefix)
    ]


def _legacy_pages_router_diagnostics(
    *,
    pkg_root: str,
    tracked_paths: tuple[str, ...],
    rule: RuleDefinition,
    components: ComponentIndex,
) -> list[Diagnostic]:
    diagnostics: list[Diagnostic] = []
    for pages_root in _pages_router_roots(pkg_root):
        pages_prefix = f"{pages_root}/"
        api_prefix = f"{pages_root}/api/"
        for path in sorted(tracked_paths):
            if (
                not path.startswith(pages_prefix)
                or path.startswith(api_prefix)
                or PurePosixPath(path).suffix.casefold() not in _NEXTJS_PAGES_EXTENSIONS
                or is_test_path(path)
            ):
                continue
            diagnostics.append(
                _diagnostic(
                    rule=rule,
                    components=components,
                    path=path,
                    anchor=f"tracked_files.{path}:legacy-pages-router",
                    subject_kind="nextjs-legacy-pages-router",
                    observed=path,
                    expected="App Router routes without parallel legacy pages/ drift",
                    message=(
                        "Next.js App Router package also tracks a legacy Pages Router route file."
                    ),
                    summary="Migrate the legacy pages/ route to the App Router.",
                    steps=(
                        (
                            "Move the route under app/ or src/app/ and remove the legacy "
                            "pages/ file."
                        ),
                    ),
                )
            )
    return diagnostics


def legacy_stylesheets_diagnostics(
    snapshot: RepositorySnapshot, *, rule: RuleDefinition
) -> tuple[Diagnostic, ...]:
    components = ComponentIndex(snapshot.manifest.components)
    diagnostics = [
        _diagnostic(
            rule=rule,
            components=components,
            path=item.path,
            anchor=f"tracked_files.{item.path}",
            subject_kind="tracked-legacy-stylesheet",
            observed=item.path,
            expected="native CSS or Tailwind v4 styles instead of legacy CSS preprocessors",
            message="Tracked file uses a legacy CSS preprocessor extension.",
            summary="Migrate legacy preprocessor styles to native CSS or Tailwind tokens.",
            steps=(
                (
                    "Replace preprocessor features with native CSS custom properties, nesting, "
                    "or Tailwind v4 utilities."
                ),
                (
                    "Retain an intentional legacy stylesheet with a baseline entry or dated "
                    "exception."
                ),
            ),
        )
        for item in sorted(snapshot.inspection.tracked_files, key=lambda entry: entry.path)
        if item.path.casefold().endswith(_LEGACY_STYLESHEET_SUFFIXES)
    ]
    return tuple(diagnostics)


def nextjs_route_boundaries_diagnostics(
    snapshot: RepositorySnapshot, *, rule: RuleDefinition
) -> tuple[Diagnostic, ...]:
    components = ComponentIndex(snapshot.manifest.components)
    nextjs_roots = _nextjs_package_roots(snapshot.tracked_texts)
    if not nextjs_roots:
        return ()

    tracked_paths = tuple(item.path for item in snapshot.inspection.tracked_files)
    by_directory: dict[str, list[str]] = defaultdict(list)
    for path in tracked_paths:
        by_directory[posixpath.dirname(path)].append(path)

    diagnostics: list[Diagnostic] = []
    for pkg_root in sorted(nextjs_roots):
        for app_root in _app_router_roots(pkg_root, tracked_paths):
            diagnostics.extend(
                _app_root_boundary_diagnostics(
                    app_root=app_root,
                    by_directory=by_directory,
                    rule=rule,
                    components=components,
                )
            )
    return tuple(sorted(diagnostics, key=lambda item: (item.path, item.manifest_anchor)))


def _app_root_boundary_diagnostics(
    *,
    app_root: str,
    by_directory: Mapping[str, list[str]],
    rule: RuleDefinition,
    components: ComponentIndex,
) -> list[Diagnostic]:
    root_names = _directory_name_map(by_directory.get(app_root, []))
    root_layouts = _matching_paths(root_names, _NEXTJS_LAYOUT_NAMES)
    if not root_layouts:
        return []
    diagnostics = _root_boundary_diagnostics(
        app_root=app_root,
        root_layout=root_layouts[0],
        root_names=root_names,
        rule=rule,
        components=components,
    )
    for directory in _top_level_route_segments(by_directory, app_root):
        diagnostics.extend(
            _segment_boundary_diagnostics(
                directory=directory,
                segment_names=_directory_name_map(by_directory[directory]),
                rule=rule,
                components=components,
            )
        )
    return diagnostics


def _root_boundary_diagnostics(
    *,
    app_root: str,
    root_layout: str,
    root_names: Mapping[str, str],
    rule: RuleDefinition,
    components: ComponentIndex,
) -> list[Diagnostic]:
    diagnostics: list[Diagnostic] = []
    if _NEXTJS_ERROR_NAMES.isdisjoint(root_names):
        diagnostics.append(
            _diagnostic(
                rule=rule,
                components=components,
                path=root_layout,
                anchor=f"nextjs_route_boundaries.{app_root}:root-error",
                subject_kind="nextjs-missing-root-error-boundary",
                observed=app_root,
                expected=f"{app_root}/error.tsx alongside root layout",
                message="Next.js App Router root is missing an error boundary (error.tsx).",
                summary="Add a root error.tsx boundary alongside the root layout.",
                steps=(f"Add {app_root}/error.tsx to catch unexpected rendering errors.",),
            )
        )
    if _NEXTJS_NOT_FOUND_NAMES.isdisjoint(root_names):
        diagnostics.append(
            _diagnostic(
                rule=rule,
                components=components,
                path=root_layout,
                anchor=f"nextjs_route_boundaries.{app_root}:root-not-found",
                subject_kind="nextjs-missing-root-not-found-boundary",
                observed=app_root,
                expected=f"{app_root}/not-found.tsx alongside root layout",
                message="Next.js App Router root is missing a not-found boundary (not-found.tsx).",
                summary="Add a root not-found.tsx boundary alongside the root layout.",
                steps=(f"Add {app_root}/not-found.tsx for branded 404 recovery inside the app.",),
            )
        )
    return diagnostics


def _top_level_route_segments(by_directory: Mapping[str, list[str]], app_root: str) -> list[str]:
    prefix = f"{app_root}/"
    return [
        directory
        for directory in sorted(by_directory)
        if directory.startswith(prefix)
        and "/" not in directory.removeprefix(prefix)
        and not directory.removeprefix(prefix).startswith("_")
    ]


def _segment_boundary_diagnostics(
    *,
    directory: str,
    segment_names: Mapping[str, str],
    rule: RuleDefinition,
    components: ComponentIndex,
) -> list[Diagnostic]:
    pages = _matching_paths(segment_names, _NEXTJS_PAGE_NAMES)
    if not pages:
        return []
    segment_page = pages[0]
    diagnostics: list[Diagnostic] = []
    if _NEXTJS_LOADING_NAMES.isdisjoint(segment_names):
        diagnostics.append(
            _diagnostic(
                rule=rule,
                components=components,
                path=segment_page,
                anchor=f"nextjs_route_boundaries.{directory}:loading",
                subject_kind="nextjs-missing-segment-loading",
                observed=directory,
                expected=f"{directory}/loading.tsx for top-level route segment",
                message="Top-level Next.js App Router segment is missing a loading.tsx boundary.",
                summary="Add a loading.tsx skeleton for this top-level route segment.",
                steps=(
                    (f"Add {directory}/loading.tsx without duplicating its sibling layout shell."),
                ),
            )
        )
    if _NEXTJS_ERROR_NAMES.isdisjoint(segment_names):
        diagnostics.append(
            _diagnostic(
                rule=rule,
                components=components,
                path=segment_page,
                anchor=f"nextjs_route_boundaries.{directory}:error",
                subject_kind="nextjs-missing-segment-error",
                observed=directory,
                expected=f"{directory}/error.tsx for top-level route segment",
                message="Top-level Next.js App Router segment is missing an error.tsx boundary.",
                summary="Add a segment error.tsx boundary to isolate route failures.",
                steps=(
                    (f"Add {directory}/error.tsx reusing the application's shared error boundary."),
                ),
            )
        )
    return diagnostics


def unreferenced_public_assets_diagnostics(
    snapshot: RepositorySnapshot, *, rule: RuleDefinition
) -> tuple[Diagnostic, ...]:
    evidence = snapshot.public_asset_references
    if evidence is None:
        return ()

    policy_manifests = {
        ".sarj-standards.toml",
        ".repo-standards/repository.toml",
        snapshot.provenance.manifest_path,
    }
    referrers = tuple(
        item
        for item in evidence.referrers
        if is_public_asset_referrer(item.path) and item.path not in policy_manifests
    )

    candidates = sorted(set(evidence.candidates))
    if not candidates:
        return ()

    dynamic_prefix_patterns = _dynamic_prefix_patterns(candidates)
    referenced_prefixes: set[str] = set()
    for prefix, pattern in dynamic_prefix_patterns.items():
        if any(pattern.search(referrer.content) for referrer in referrers):
            referenced_prefixes.add(prefix)

    components = ComponentIndex(snapshot.manifest.components)
    diagnostics: list[Diagnostic] = []
    for path in candidates:
        public_relative = _public_relative_path(path)
        if (
            public_relative is None
            or _has_referenced_prefix(public_relative, referenced_prefixes)
            or _is_asset_referenced(path, public_relative, referrers)
        ):
            continue
        diagnostics.append(
            _diagnostic(
                rule=rule,
                components=components,
                path=path,
                anchor=f"tracked_files.{path}",
                subject_kind="unreferenced-public-asset",
                observed=path,
                expected="a tracked reference to the public asset or a dynamic directory prefix",
                message="Tracked public asset has no reference in tracked source or configuration.",
                summary="Remove the unused public asset or reference it explicitly.",
                steps=(
                    "Verify whether the asset is served dynamically or externally.",
                    "Delete dead public files, or record a dated exception if externally fetched.",
                ),
            )
        )
    return tuple(diagnostics)


def _diagnostic(  # ruff: ignore[too-many-parameters] - explicit diagnostic fields
    *,
    rule: RuleDefinition,
    components: ComponentIndex,
    path: str,
    anchor: str,
    subject_kind: str,
    observed: str,
    expected: str,
    message: str,
    summary: str,
    steps: tuple[str, ...],
) -> Diagnostic:
    component = components.nearest(path)
    return Diagnostic(
        rule_id=rule.rule_id,
        rule_version=rule.version,
        severity=rule.severity,
        evidence_level="verified",
        component_id=component.component_id if component else ComponentId("repository"),
        subject_kind=subject_kind,
        observed=observed,
        expected=expected,
        message=message,
        path=path,
        manifest_anchor=anchor,
        location=SourceLocation(path, line=1),
        remediation=Remediation(
            summary=summary,
            steps=steps,
            validation=("Rerun repo-standards on the selected Git tree or staged index.",),
        ),
    )


class _PackageJsonManifest(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(extra="ignore")

    dependencies: dict[str, str] | None = None
    dev_dependencies: dict[str, str] | None = Field(default=None, alias="devDependencies")
    peer_dependencies: dict[str, str] | None = Field(default=None, alias="peerDependencies")


def _parse_package_manifest(content: str) -> _PackageJsonManifest | None:
    try:
        return _PackageJsonManifest.model_validate_json(content)
    except ValidationError:
        return None


def _package_dependencies_by_root(
    tracked_texts: tuple[TrackedText, ...],
) -> dict[str, dict[str, str]]:
    result: dict[str, dict[str, str]] = {}
    for item in tracked_texts:
        if posixpath.basename(item.path) != "package.json":
            continue
        manifest = _parse_package_manifest(item.content)
        if manifest is None:
            continue
        merged: dict[str, str] = {}
        for section in (
            manifest.dependencies,
            manifest.dev_dependencies,
            manifest.peer_dependencies,
        ):
            if section is not None:
                merged.update(section)
        result[posixpath.dirname(item.path)] = merged
    return result


def _uses_tailwind_v4(dependencies: Mapping[str, str]) -> bool:
    if "@tailwindcss/postcss" in dependencies or "@tailwindcss/vite" in dependencies:
        return True
    spec = dependencies.get("tailwindcss")
    return spec is not None and _TAILWIND_V4_SPEC.match(spec) is not None


def _nextjs_package_roots(tracked_texts: tuple[TrackedText, ...]) -> frozenset[str]:
    roots: set[str] = set()
    for item in tracked_texts:
        if posixpath.basename(item.path) != "package.json":
            continue
        manifest = _parse_package_manifest(item.content)
        if manifest is None:
            continue
        if (manifest.dependencies is not None and "next" in manifest.dependencies) or (
            manifest.dev_dependencies is not None and "next" in manifest.dev_dependencies
        ):
            roots.add(posixpath.dirname(item.path))
    return frozenset(roots)


def _app_router_roots(pkg_root: str, tracked_paths: tuple[str, ...]) -> tuple[str, ...]:
    prefix = f"{pkg_root}/" if pkg_root else ""
    candidates = (f"{prefix}app", f"{prefix}src/app")
    return tuple(
        candidate
        for candidate in candidates
        if any(path.startswith(f"{candidate}/") for path in tracked_paths)
    )


def _pages_router_roots(pkg_root: str) -> tuple[str, ...]:
    prefix = f"{pkg_root}/" if pkg_root else ""
    return (f"{prefix}pages", f"{prefix}src/pages")


def _public_relative_path(path: str) -> str | None:
    parts = PurePosixPath(path).parts
    if len(parts) < 2:  # ruff: ignore[magic-value-comparison] - directory plus file
        return None
    public_indices = [index for index, part in enumerate(parts[:-1]) if part.casefold() == "public"]
    if not public_indices:
        return None
    return "/".join(parts[public_indices[-1] + 1 :])


def _dynamic_prefix_patterns(candidates: list[str]) -> dict[str, re.Pattern[str]]:
    prefixes: set[str] = set()
    for path in candidates:
        public_relative = _public_relative_path(path)
        if public_relative is None or "/" not in public_relative:
            continue
        parts = PurePosixPath(public_relative).parts[:-1]
        prefixes.update("/".join(parts[:index]) for index in range(1, len(parts) + 1))
    return {
        prefix: re.compile(rf"""["'`][^"'`\r\n]*/?{re.escape(prefix)}/(?:["'`]|\$\{{)""")
        for prefix in sorted(prefixes)
    }


def _has_referenced_prefix(public_relative: str, referenced_prefixes: set[str]) -> bool:
    if "/" not in public_relative or not referenced_prefixes:
        return False
    parts = PurePosixPath(public_relative).parts[:-1]
    return any("/".join(parts[:index]) in referenced_prefixes for index in range(1, len(parts) + 1))


def _is_asset_referenced(
    candidate_path: str, public_relative: str, referrers: tuple[TrackedText, ...]
) -> bool:
    escaped_relative = re.escape(public_relative)
    exact_pattern = re.compile(rf"(?<![\w.-]){escaped_relative}(?![\w.-])")
    encoded_relative = public_relative.replace(" ", "%20")
    encoded_pattern = (
        re.compile(rf"(?<![\w.-]){re.escape(encoded_relative)}(?![\w.-])")
        if encoded_relative != public_relative
        else None
    )
    for referrer in referrers:
        if referrer.path == candidate_path:
            continue
        content = referrer.content
        if (public_relative in content and exact_pattern.search(content)) or (
            encoded_pattern is not None
            and encoded_relative in content
            and encoded_pattern.search(content)
        ):
            return True
    return False
