"""Optional local source evidence and curated package-health snapshots."""
import ast
import json
import os
import re
import subprocess
from pathlib import Path

from tree_sitter import Language, Parser
from tree_sitter_javascript import language as javascript_language

NPM_SPECIFIER = re.compile(r"(?:@[a-zA-Z0-9_][\w.-]*/)?[a-zA-Z0-9_][\w.-]*(?:/[\w.-]+)*", re.ASCII)


def repository_sbom(directory):
    directory = directory.resolve(strict=True)
    if not directory.is_dir():
        raise ValueError("Repository must be a local directory")
    result = subprocess.run(["syft", f"dir:{directory}", "-o", "cyclonedx-json"],
                            check=True, capture_output=True, timeout=180,
                            env={**os.environ, "SYFT_CHECK_FOR_APP_UPDATE": "false"})
    return json.loads(result.stdout)


def source_files(directory, extensions):
    root = directory.resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Source must be a local directory")
    for folder, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if not d.startswith(".") and d not in
                         {"venv", "node_modules", "build", "dist", "__pycache__"})
        for name in sorted(files):
            path = Path(folder) / name
            if path.suffix not in extensions or path.is_symlink() or not path.is_file():
                continue
            try:
                with path.open("rb") as stream:
                    source = stream.read(1_000_001)
            except OSError:
                continue
            if len(source) <= 1_000_000:
                yield str(path.relative_to(root)), source


def add_import(evidence, package, path, line, specifier):
    occurrences = evidence.setdefault(package, [])
    if len(occurrences) < 10:
        occurrences.append({"file": path, "line": line, "import": specifier})


def python_imports(directory):
    evidence = {}
    for path, source in source_files(directory, {".py"}):
        try:
            tree = ast.parse(source)
        except (SyntaxError, ValueError, RecursionError):
            continue
        for node in ast.walk(tree):
            modules = [alias.name for alias in node.names] if isinstance(node, ast.Import) else []
            if isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                modules.append(node.module)
            for module in modules:
                add_import(evidence, module.split(".")[0], path, node.lineno, module)
    return evidence


def javascript_imports(directory):
    evidence = {}
    parser = Parser(Language(javascript_language()))
    for path, source in source_files(directory, {".js", ".jsx", ".mjs", ".cjs"}):
        root = parser.parse(source).root_node
        if root.has_error:
            continue
        pending = [root]
        while pending:
            node = pending.pop()
            pending.extend(reversed(node.named_children))
            literal = None
            if node.type in {"import_statement", "export_statement"}:
                literal = node.child_by_field_name("source")
            elif node.type == "call_expression":
                function = node.child_by_field_name("function")
                arguments = node.child_by_field_name("arguments")
                if function and arguments and function.text in {b"import", b"require"}:
                    literal = next((arg for arg in arguments.named_children if arg.type != "comment"), None)
            if literal is None or literal.type != "string":
                continue
            specifier = literal.text[1:-1].decode("utf-8", errors="replace")
            if NPM_SPECIFIER.fullmatch(specifier):
                package = "/".join(specifier.split("/", 2)[:2]) if specifier.startswith("@") else specifier.split("/")[0]
                add_import(evidence, package.lower(), path, literal.start_point.row + 1, specifier)
    return evidence
