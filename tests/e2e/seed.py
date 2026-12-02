"""Create a small synthetic advisory feed for browser tests only."""
import json
import sys
from pathlib import Path
from zipfile import ZipFile

destination = Path(sys.argv[1])
destination.mkdir(parents=True, exist_ok=True)
cve = "CVE-2000-0001"
with ZipFile(destination / "PyPI.zip", "w") as archive:
    archive.writestr("test.json", json.dumps({
        "id": "TEST-E2E", "aliases": [cve], "affected": [{
            "package": {"name": "urllib3", "ecosystem": "PyPI"}, "versions": ["1.24.1"],
        }],
    }))

(destination / "nvd-fixture.json").write_text(json.dumps({"vulnerabilities": [{"cve": {
    "id": cve, "lastModified": "2025-01-01T00:00:00.000",
    "metrics": {"cvssMetricV31": [{"type": "Primary", "source": "nvd@nist.gov", "cvssData": {
        "baseScore": 9.8, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    }}]},
}}]}))
