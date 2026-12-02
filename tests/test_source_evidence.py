import json
from zipfile import ZipFile

from sbom_sentinel.analysis import analyze
from sbom_sentinel.context import javascript_imports


def test_javascript_imports_use_syntax_and_preserve_package_scope(tmp_path):
    (tmp_path / "app.mjs").write_text(
        "import value from '@scope/pkg/subpath';\n"
        "export { test } from '@scope/pkg';\n"
        "const value2 = require('other');\n"
        "const value3 = import('lazy');\n"
        "// require('comment')\n"
        "const fake = \"import('fake')\";\n"
        "import('./local.js');\n"
    )
    deps = tmp_path / "node_modules"
    deps.mkdir()
    (deps / "ignored.js").write_text("import 'ignored';")
    result = javascript_imports(tmp_path)
    assert set(result) == {"@scope/pkg", "other", "lazy"}
    assert result["@scope/pkg"][0] == {"file": "app.mjs", "line": 1, "import": "@scope/pkg/subpath"}
    assert len(result["@scope/pkg"]) == 2


def test_analysis_marks_npm_import_as_potential_evidence(tmp_path):
    with ZipFile(tmp_path / "npm.zip", "w") as archive:
        archive.writestr("test.json", json.dumps({
            "id": "TEST-NPM", "affected": [{
                "package": {"ecosystem": "npm", "name": "test-package"}, "versions": ["1.0.0"],
            }],
        }))
    document = {
        "bomFormat": "CycloneDX", "components": [
            {"name": "test-package", "purl": "pkg:npm/test-package@1.0.0"},
        ],
    }
    (tmp_path / "index.js").write_text("import 'test-package';")
    finding, = analyze(document, tmp_path, source=tmp_path)["investigation_queue"]
    assert finding["reachability"] == {
        "status": "potentially_reachable", "confidence": None,
        "evidence": [{"file": "index.js", "line": 1, "import": "test-package"}],
    }
    sbom_only, = analyze(document, tmp_path)["investigation_queue"]
    assert sbom_only["reachability"]["status"] == "unknown"


def test_curated_python_and_javascript_symbols_include_only_direct_calls(tmp_path):
    from sbom_sentinel.reachability import javascript_calls, python_calls

    (tmp_path / "app.py").write_text(
        "from sample.parser import parse as parse_input\n"
        "parse_input()\n"
        "def inner():\n    parse_input()\n"
    )
    (tmp_path / "rebound.py").write_text("from sample.parser import parse\nparse = print\nparse()\n")
    (tmp_path / "app.js").write_text(
        "import { parse as parseInput } from '@scope/parser';\n"
        "import * as namespace from '@scope/parser';\n"
        "parseInput();\n"
        "namespace.parse();\n"
        "function inner() { parseInput(); }\n"
    )
    python = python_calls(tmp_path, {"sample.parser.parse"})
    javascript = javascript_calls(tmp_path, {"@scope/parser#parse"})
    assert [(site["file"], site["line"]) for site in python["sample.parser.parse"]] == [("app.py", 2)]
    assert [site["line"] for site in javascript["@scope/parser#parse"]] == [3, 4]


def test_advisory_alias_connects_symbol_evidence_to_finding(tmp_path):
    with ZipFile(tmp_path / "PyPI.zip", "w") as archive:
        archive.writestr("test.json", json.dumps({
            "id": "TEST-PYTHON", "aliases": ["CVE-2000-0001"], "affected": [{
                "package": {"ecosystem": "PyPI", "name": "sample"}, "versions": ["1.0"],
            }],
        }))
    document = {"bomFormat": "CycloneDX", "components": [{"name": "sample", "purl": "pkg:pypi/sample@1.0"}]}
    health = {"pkg:pypi/sample@1.0": {"advisory_symbols": {"CVE-2000-0001": ["sample.parser.parse"]}}}
    (tmp_path / "app.py").write_text("from sample.parser import parse\nparse()\n")
    finding, = analyze(document, tmp_path, health=health, source=tmp_path)["investigation_queue"]
    assert finding["reachability"]["status"] == "potentially_reachable"
    assert finding["reachability"]["symbol_evidence"] == [
        {"file": "app.py", "line": 2, "symbol": "sample.parser.parse", "language": "Python"},
    ]
