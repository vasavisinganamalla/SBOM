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
