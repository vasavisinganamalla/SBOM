"""Optional local source evidence and curated package-health snapshots."""
import ast
import json
import os
import subprocess
from pathlib import Path


def repository_sbom(directory):
    directory = directory.resolve(strict=True)
    if not directory.is_dir():
        raise ValueError("Repository must be a local directory")
    result = subprocess.run(["syft", f"dir:{directory}", "-o", "cyclonedx-json"],
                            check=True, capture_output=True, timeout=180,
                            env={**os.environ, "SYFT_CHECK_FOR_APP_UPDATE": "false"})
    return json.loads(result.stdout)


def python_imports(directory):
    evidence = {}
    root = directory.resolve(strict=True)
    for folder, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if not d.startswith(".") and d not in
                         {"venv", "node_modules", "build", "dist", "__pycache__"})
        for name in sorted(files):
            path = Path(folder) / name
            if not name.endswith(".py") or path.is_symlink() or path.stat().st_size > 1_000_000:
                continue
            try:
                tree = ast.parse(path.read_bytes())
            except (SyntaxError, ValueError):
                continue
            for node in ast.walk(tree):
                modules = [a.name for a in node.names] if isinstance(node, ast.Import) else []
                if isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                    modules.append(node.module)
                for module in modules:
                    occurrences = evidence.setdefault(module.split(".")[0], [])
                    if len(occurrences) < 10:
                        occurrences.append({"file": str(path.relative_to(root)), "line": node.lineno,
                                            "import": module})
    return evidence
