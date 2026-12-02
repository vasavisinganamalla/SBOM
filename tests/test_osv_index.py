import json
from zipfile import ZipFile

from sbom_sentinel.intelligence import match
from sbom_sentinel.osv_index import build_index


def write_snapshot(path, hit):
    with ZipFile(path, "w") as archive:
        for advisory, name in ((hit, "example.package"), ("UNRELATED", "other")):
            archive.writestr(f"{advisory}.json", json.dumps({
                "id": advisory, "affected": [{
                    "package": {"ecosystem": "PyPI", "name": name}, "versions": ["1.0"],
                }],
            }))


def test_index_reads_only_matching_members_and_falls_back_after_refresh(tmp_path, monkeypatch):
    path = tmp_path / "PyPI.zip"
    write_snapshot(path, "FIRST")
    assert build_index(tmp_path) == {"PyPI": 2}
    inventory = [{"ecosystem": "PyPI", "package": "Example_Package", "version": "1.0", "ref": "example"}]
    read = ZipFile.read
    visited = []

    def tracked(archive, member, *args, **kwargs):
        visited.append(member)
        return read(archive, member, *args, **kwargs)

    monkeypatch.setattr(ZipFile, "read", tracked)
    findings, coverage = match(tmp_path, inventory)
    assert [finding["advisory_id"] for finding in findings] == ["FIRST"]
    assert visited == ["FIRST.json"]
    assert len(coverage["PyPI.zip"]["snapshot_sha256"]) == 64

    new_path = tmp_path / "new.zip"
    write_snapshot(new_path, "SECOND")
    new_path.replace(path)
    findings, coverage = match(tmp_path, inventory)
    assert [finding["advisory_id"] for finding in findings] == ["SECOND"]
    assert "snapshot_sha256" not in coverage["PyPI.zip"]
