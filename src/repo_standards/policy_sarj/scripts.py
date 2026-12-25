from __future__ import annotations

import ast
from collections import defaultdict
from dataclasses import replace
from itertools import chain
from pathlib import PurePosixPath
import posixpath
import re
from typing import TYPE_CHECKING

from repo_standards.core.canonical import ComponentIndex
from repo_standards.core.models import ComponentId, Diagnostic, Remediation, RuleId
from repo_standards.core.pull_request_size import is_test_path


if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator

    from repo_standards.core.models import RepositorySnapshot, RuleDefinition, TrackedText


UNREFERENCED_SCRIPT_RULE_ID = RuleId("repository/artifacts/unreferenced-script")
_SCRIPT_DIRS = frozenset({"scripts", "bin", "tools", "hack"})
_SCRIPT_SUFFIXES = frozenset({".py", ".sh", ".bash", ".ts", ".mts", ".js", ".mjs", ".sql"})
_SCRIPT_PATH = re.compile("|".join(map(re.escape, sorted(_SCRIPT_SUFFIXES))), re.IGNORECASE)
_JS_SUFFIXES = (".ts", ".mts", ".js", ".mjs")
_FIXTURE_DIRS = frozenset(
    {
        "fixture",
        "fixtures",
        "testdata",
        "__fixtures__",
        "__snapshots__",
        "golden",
        "goldens",
    }
)
_INVENTORIES = frozenset(
    {
        "knip.json",
        "knip.jsonc",
        ".knip.json",
        ".knip.jsonc",
        ".secrets.baseline",
        "lint-exempt.json",
        ".gitignore",
        ".gitattributes",
        ".dockerignore",
        ".npmignore",
    }
)
_LEDGER = re.compile(r"(?:^|[-._])(?:baseline|baseline-bootstrap|suppressions?)(?:[._-]|$)")
_LEDGER_SUFFIXES = frozenset({".json", ".jsonc", ".txt", ".yaml", ".yml", ".toml", ".baseline"})
_TEST_STEM = re.compile(r"^(?:test|spec)[_.-]|[_.-](?:test|spec)$")
_PATH_TOKEN = re.compile(r"(?<![\w./@+-])[\w./@+-]*[\w+-](?![\w/@+-])")
_QUOTED_PATH = re.compile(r"""(["'`])([^"'\x60\r\n]+)\1""")
_GITHUB_WORKSPACE = re.compile(
    r"\$(?:\{\{\s*github\.workspace\s*\}\}|\{GITHUB_WORKSPACE\}|GITHUB_WORKSPACE)/"
)
_PROJECT_CWD = re.compile(r"\$(?:\{PROJECT_CWD\}|PROJECT_CWD)/")
_SHELL_PATH_ROOT = re.compile(r"\$(?:\{[A-Za-z_]\w*\}|[A-Za-z_]\w*)/")
_MODULE_DIR = re.compile(r"\$\{path\.module\}/")
_TOML_TABLE = re.compile(r"""^\s*\[\[?\s*['"]?([\w-]+)['"]?\s*[.\]]""")
_SCRIPT_DIR = re.compile(
    r"""\$\(\s*dirname\s+(?:--\s+)?["']?(?:\$0|\$\{BASH_SOURCE\[0\]\})["']?\s*\)/"""
)
_SCRIPT_DIR_ASSIGNMENT = re.compile(
    r"(?m)^\s*(\w+)=[^\n]*\bdirname\s+[^\n]*(?:\$0|\$\{BASH_SOURCE\[0\]\})"
)
_WORKFLOW_DIRECTORY = re.compile(r"(?m)^\s+working-directory:\s*['\"]?([\w./-]+)")
_HOOK_ROOT = re.compile(r"(?m)^[ \t-]+root:\s*['\"]?([\w./-]+?)/?['\"]?\s*$")
_HOOK_CONFIGS = frozenset({"lefthook.yml", "lefthook.yaml", ".lefthook.yml", ".lefthook.yaml"})
_RECIPE_PREFIX = re.compile(r"(?m)^\t[@+-]+")
_CHECKOUT = re.compile(r"(?m)^([ ]*)- uses: actions/checkout@[^\n]+\n((?:\1[ ]+[^\n]*\n)*)")
_CHECKOUT_PATH = re.compile(r"(?m)^\s+path:\s*['\"]?([\w./-]+)")
_CHECKOUT_REPO = re.compile(r"(?m)^\s+repository:")
_WORKFLOW_ON = re.compile(r"""^['"]?on['"]?\s*:""")
_TRIGGER_PATHS = re.compile(r"^([ ]*)['\"]?paths(?:-ignore)?['\"]?\s*:")
_MODULE_RUN = re.compile(r"(?<!\S)-m\s+['\"]?([\w.]+)(?![\w./-])")
_JS_IMPORT = re.compile(
    r"""\b(?:from\s+|require\s*\(\s*|import\s*(?:\(\s*)?)["'](\.{1,2}/[^"'\s]+)["']"""
)
_COPY = re.compile(r"(?im)^\s*COPY[ \t]+([^\s]+)[ \t]+([^\s]+)[ \t]*$")
_WORKDIR = re.compile(r"(?im)^\s*WORKDIR[ \t]+(/[^\s]+)[ \t]*$")


def is_script_candidate(path: str) -> bool:
    file = PurePosixPath(path)
    directories = {part.casefold() for part in file.parts[:-1]}
    return (
        file.suffix.casefold() in _SCRIPT_SUFFIXES
        and file.name != "__init__.py"
        and not file.name.endswith(".d.ts")
        and not directories.isdisjoint(_SCRIPT_DIRS)
        and directories.isdisjoint(_FIXTURE_DIRS)
        and not is_test_path(path)
    )


def is_script_referrer(path: str) -> bool:
    name = posixpath.basename(path).casefold()
    return name not in _INVENTORIES and (
        posixpath.splitext(name)[1] not in _LEDGER_SUFFIXES or _LEDGER.search(name) is None
    )


def unreferenced_script_diagnostics(
    snapshot: RepositorySnapshot, *, rule: RuleDefinition
) -> tuple[Diagnostic, ...]:
    evidence = snapshot.script_references
    if evidence is None:
        return ()
    roots = {
        posixpath.dirname(item.path)
        for item in (*snapshot.inspection.packages, *snapshot.inspection.workspaces)
    }
    roots.update(
        posixpath.dirname(item.path)
        for item in snapshot.inspection.tracked_files
        if posixpath.basename(item.path) in {"Makefile", "component.toml"}
    )
    candidates = set(evidence.candidates)
    policy_manifests = {
        ".sarj-standards.toml",
        ".repo-standards/repository.toml",
        snapshot.provenance.manifest_path,
    }
    edges = _reference_graph(evidence.referrers, candidates, roots, policy_manifests)
    reachable = _reachable_scripts(edges, candidates)

    components = ComponentIndex(snapshot.manifest.components)
    return tuple(
        Diagnostic(
            rule_id=rule.rule_id,
            rule_version=rule.version,
            severity=rule.severity,
            evidence_level="verified",
            component_id=component.component_id if component else ComponentId("repository"),
            subject_kind="tracked-script",
            observed=path,
            expected="a reference reachable from a tracked file outside the script candidates",
            message="Tracked script has no caller outside the unreferenced script set.",
            path=path,
            manifest_anchor=f"tracked_files.{path}",
            remediation=Remediation(
                summary="Record the script's caller or remove the unused script.",
                steps=("Link a manual entry point from its runbook or record a dated exception.",),
                validation=(),
            ),
        )
        for path in sorted(candidates - reachable)
        for component in (components.nearest(path),)
    )


def _reference_graph(
    referrers: Iterable[TrackedText],
    candidates: set[str],
    roots: set[str],
    policy_manifests: set[str],
) -> dict[str, set[str]]:
    names = _candidate_names(candidates, roots)
    modules = _module_paths(candidates, roots)
    edges: dict[str, set[str]] = {}
    for item in referrers:
        if not is_script_referrer(item.path):
            continue
        referrer = item
        if item.path in policy_manifests:
            referrer = replace(item, content=_without_suppressions(item.content))
        targets = _references(
            referrer, candidates=candidates, roots=roots, names=names, modules=modules
        )
        targets.discard(item.path)
        if is_test_path(item.path):
            stem = _test_stem(item.path)
            targets = {path for path in targets if _stem(path) != stem}
        if targets:
            edges[item.path] = targets
    return edges


def _candidate_names(candidates: set[str], roots: set[str]) -> dict[str, set[str]]:
    names: dict[str, set[str]] = defaultdict(set)
    for path in candidates:
        file = PurePosixPath(path)
        names[file.name].add(path)
        for parent in file.parents:
            if parent.as_posix() in roots:
                names[file.relative_to(parent).as_posix()].add(path)
    return names


def _reachable_scripts(edges: dict[str, set[str]], candidates: set[str]) -> set[str]:
    reachable: set[str] = set()
    pending = [target for path in edges.keys() - candidates for target in edges[path]]
    while pending:
        path = pending.pop()
        if path in reachable:
            continue
        reachable.add(path)
        pending.extend(edges.get(path, set()) - reachable)
    return reachable


def _stem(path: str) -> str:
    return re.sub(r"[-_.]", "", PurePosixPath(path).stem.casefold())


def _test_stem(path: str) -> str:
    return re.sub(r"[-_.]", "", _TEST_STEM.sub("", PurePosixPath(path).stem.casefold()))


def _references(
    referrer: TrackedText,
    *,
    candidates: set[str],
    roots: set[str],
    names: dict[str, set[str]],
    modules: dict[str, set[str]],
) -> set[str]:
    file = PurePosixPath(referrer.path)
    if file.name.startswith(("Makefile", "GNUmakefile")) or file.suffix == ".mk":
        referrer = replace(referrer, content=_RECIPE_PREFIX.sub("\t", referrer.content))
    content = referrer.content
    parents = tuple(parent.as_posix() for parent in file.parents)
    reference_lines = (
        _workflow_reference_lines(content)
        if _is_workflow(referrer.path, file.suffix)
        else content.splitlines()
    )
    lines = tuple(line for line in reference_lines if "." in line or "-m" in line)
    targets = _literal_references(referrer, lines, roots, candidates, names)
    for line in lines:
        for match in _MODULE_RUN.finditer(line):
            targets.update(_unique_module(match[1], parents[0], modules))
    if file.suffix in {*_JS_SUFFIXES, ".tsx", ".jsx", ".cts", ".cjs"}:
        targets.update(_javascript_imports(lines, parents[0], candidates))
    if file.suffix == ".py" and modules and "import" in content:
        targets.update(_python_imports(content, parents, candidates, modules))
    return targets


def _is_workflow(path: str, suffix: str) -> bool:
    return path.startswith(".github/workflows/") and suffix in {".yaml", ".yml"}


def _literal_references(
    referrer: TrackedText,
    lines: Iterable[str],
    roots: set[str],
    candidates: set[str],
    names: dict[str, set[str]],
) -> set[str]:
    content = referrer.content
    file = PurePosixPath(referrer.path)
    anchors = _anchors(referrer, roots)
    docker = _docker_copies(content) if "dockerfile" in file.name.casefold() else ()
    checkout_paths = _checkout_paths(content) if _is_workflow(referrer.path, file.suffix) else ()
    variables = (
        tuple(match[1] for match in _SCRIPT_DIR_ASSIGNMENT.finditer(content))
        if file.suffix in {".sh", ".bash", ""}
        else ()
    )
    targets: set[str] = set()
    for line in lines:
        if not _SCRIPT_PATH.search(line):
            continue
        for token in _path_tokens(line, variables, checkout_paths):
            if posixpath.basename(token) in names:
                targets.update(_path_matches(token, candidates, anchors, docker, names))
    return targets


def _anchors(referrer: TrackedText, roots: set[str]) -> tuple[str, ...]:
    content = referrer.content
    file = PurePosixPath(referrer.path)
    parents = tuple(parent.as_posix() for parent in file.parents)
    anchors = (parents[0], *(parent for parent in parents[1:] if parent in roots), ".")
    if _is_workflow(referrer.path, file.suffix):
        anchors += tuple(match[1] for match in _WORKFLOW_DIRECTORY.finditer(content))
    if file.name in _HOOK_CONFIGS:
        anchors += tuple(
            posixpath.normpath(posixpath.join(parents[0], match[1]))
            for match in _HOOK_ROOT.finditer(content)
        )
    return anchors


def _javascript_imports(
    lines: Iterable[str], directory: str, candidates: set[str]
) -> Iterator[str]:
    for match in chain.from_iterable(map(_JS_IMPORT.finditer, lines)):
        path = posixpath.normpath(posixpath.join(directory, match[1]))
        if path in candidates:
            yield path
            continue
        stem = path.removesuffix(".js").removesuffix(".mjs")
        stems = (stem,) if stem != path else (path, f"{path}/index")
        matches = {item + suffix for item in stems for suffix in _JS_SUFFIXES} & candidates
        if len(matches) == 1:
            yield from matches


def _path_tokens(
    line: str, variables: tuple[str, ...], checkout_paths: tuple[str, ...]
) -> Iterator[str]:
    expanded = _SCRIPT_DIR.sub("./", _MODULE_DIR.sub("./", line))
    expanded = _PROJECT_CWD.sub("./", _GITHUB_WORKSPACE.sub("/", expanded))
    for variable in variables:
        expanded = expanded.replace(f"${{{variable}}}/", "./").replace(f"${variable}/", "./")
    expanded = _SHELL_PATH_ROOT.sub("", expanded)
    for checkout in checkout_paths:
        expanded = expanded.replace(f"../{checkout}/", "/")
    for token in chain(
        (match[0] for match in _PATH_TOKEN.finditer(expanded)),
        (match[2] for match in _QUOTED_PATH.finditer(expanded)),
    ):
        if "." not in token:
            continue
        yield token
        parts = token.split("/")
        if len(parts) > 1 and all(
            posixpath.splitext(part)[1] in _SCRIPT_SUFFIXES for part in parts
        ):
            yield from parts


def _without_suppressions(content: str) -> str:
    lines: list[str] = []
    suppression = False
    for line in content.splitlines():
        if table := _TOML_TABLE.match(line):
            suppression = table[1] in {"baseline", "exceptions", "exclude"}
        if not suppression:
            lines.append(line)
    return "\n".join(lines)


def _workflow_reference_lines(content: str) -> Iterator[str]:
    in_trigger = False
    trigger_indent: int | None = None
    for line in content.splitlines():
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        top_level = not indent and not line.startswith("#")
        if top_level:
            in_trigger = _WORKFLOW_ON.match(line) is not None
            trigger_indent = None
        if top_level and in_trigger:
            continue
        if trigger_indent is not None and (
            indent > trigger_indent or (indent == trigger_indent and line.lstrip().startswith("-"))
        ):
            continue
        trigger = _TRIGGER_PATHS.match(line) if in_trigger else None
        trigger_indent = len(trigger[1]) if trigger else None
        if trigger is None:
            yield line


def _path_matches(
    token: str,
    candidates: set[str],
    anchors: tuple[str, ...],
    docker: tuple[tuple[str, str], ...],
    names: dict[str, set[str]],
) -> Iterable[str]:
    for target, source in docker:
        if token == target or token.startswith(target + "/"):
            return _path_matches(
                posixpath.normpath(source + token[len(target) :]), candidates, anchors, (), names
            )
    if token.startswith("/"):
        path = token.lstrip("/")
        return (path,) if path in candidates else ()
    for anchor in anchors:
        if (path := posixpath.normpath(posixpath.join(anchor, token))) in candidates:
            return (path,)
    matches = names.get(token.removeprefix("./"), set())
    return matches if len(matches) == 1 else ()


def _docker_copies(content: str) -> tuple[tuple[str, str], ...]:
    workdir = _WORKDIR.search(content)
    root = workdir[1] if workdir else "/"
    copies: list[tuple[str, str]] = []
    for match in _COPY.finditer(content):
        source, target = match[1], match[2]
        if not source.startswith(("-", "[", '"', "'")):
            copies.append((posixpath.normpath(posixpath.join(root, target)), source.rstrip("/")))
    return tuple(copies)


def _checkout_paths(content: str) -> tuple[str, ...]:
    return tuple(
        path[1]
        for step in _CHECKOUT.finditer(content)
        if _CHECKOUT_REPO.search(step[2]) is None
        for path in _CHECKOUT_PATH.finditer(step[2])
    )


def _module_paths(candidates: set[str], roots: set[str]) -> dict[str, set[str]]:
    modules: dict[str, set[str]] = defaultdict(set)
    for path in candidates:
        if not path.endswith(".py"):
            continue
        parts = PurePosixPath(path).with_suffix("").parts
        for index in range(len(parts)):
            root = "/".join(parts[:index])
            if (
                0 < index < len(parts) - 1
                and root not in roots
                and parts[index - 1] not in _SCRIPT_DIRS | {"src", "python"}
            ):
                continue
            suffix = parts[index:]
            if all(part.isidentifier() for part in suffix):
                modules[".".join(suffix)].add(path)
    return modules


def _unique_module(name: str, directory: str, modules: dict[str, set[str]]) -> Iterable[str]:
    matches = modules.get(name, set())
    local = {path for path in matches if posixpath.dirname(path) == directory}
    return local or (matches if len(matches) == 1 else ())


def _python_imports(
    content: str, parents: tuple[str, ...], candidates: set[str], modules: dict[str, set[str]]
) -> Iterator[str]:
    try:
        tree = ast.parse(content)
    except SyntaxError, ValueError:
        return
    for node in ast.walk(tree):
        match node:
            case ast.Import(names=aliases):
                for alias in aliases:
                    yield from _unique_module(alias.name, parents[0], modules)
            case ast.ImportFrom():
                yield from _python_from_import(node, parents, candidates, modules)
            case _:
                pass


def _python_from_import(
    node: ast.ImportFrom,
    parents: tuple[str, ...],
    candidates: set[str],
    modules: dict[str, set[str]],
) -> Iterator[str]:
    if node.level > len(parents):
        return
    package = node.module or ""
    names = (package, *(f"{package}.{alias.name}".lstrip(".") for alias in node.names))
    if not node.level:
        for name in filter(None, names):
            yield from _unique_module(name, parents[0], modules)
        return
    directory = parents[node.level - 1]
    for name in filter(None, names):
        path = posixpath.join(directory, name.replace(".", "/") + ".py")
        if path in candidates:
            yield path
