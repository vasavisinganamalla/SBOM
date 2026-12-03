"""Compare generator inventories against independently supplied package evidence."""
import json
import os
import subprocess
from pathlib import Path
from tempfile import TemporaryFile

from packaging.utils import canonicalize_name

from .ingestion import MAX_UPLOAD, ingest


def inventory(document):
    _, components, _ = ingest(document)
    known = {}
    unresolved = 0
    for entry in components:
        if not all(entry[field] for field in ("ecosystem", "package", "version")):
            unresolved += 1
            continue
        ecosystem = entry["ecosystem"]
        name = canonicalize_name(entry["package"]) if ecosystem == "PyPI" else entry["package"].lower()
        known.setdefault((ecosystem, name, entry["version"]), set()).update(entry["dependency_locations"])
    return known, unresolved


def compare(syft=None, trivy=None, evidence=None):
    inputs = {name: inventory(document) for name, document in
              (("syft", syft), ("trivy", trivy), ("evidence", evidence)) if document is not None}
    names = [name for name in ("syft", "trivy") if name in inputs]
    if not names:
        raise ValueError("Supply at least one generated SBOM")
    verified = inputs.get("evidence", ({}, 0))[0]
    generated = set().union(*(inputs[name][0] for name in names))
    rows = []
    for ecosystem, package, version in sorted(generated | set(verified)):
        key = ecosystem, package, version
        providers = [name for name in names if key in inputs[name][0]]
        if key in verified:
            status = "confirmed" if providers else "evidence_only"
        elif len(providers) == 2:
            status = "generator_agreement"
        else:
            status = "needs_review"
        rows.append({"ecosystem": ecosystem, "package": package, "version": version,
                     "generators": providers, "status": status, "evidence_locations": sorted(verified.get(key, []))})
    summary = {name: {"resolved": len(packages), "unresolved": unresolved}
               for name, (packages, unresolved) in inputs.items()}
    if evidence is not None:
        for name in names:
            keys = inputs[name][0].keys()
            summary[name]["evidence_matched"] = len(keys & verified.keys())
            summary[name]["evidence_missed"] = len(verified.keys() - keys)
    return {"status": "compared" if len(names) == 2 else "partial", "summary": summary, "packages": rows}


def read_document(path):
    with Path(path).open("rb") as stream:
        data = stream.read(MAX_UPLOAD + 1)
    if len(data) > MAX_UPLOAD:
        raise ValueError("SBOM documents must be under 20 MiB")
    return json.loads(data)


def generate(repository, generator):
    directory = repository.resolve(strict=True)
    if not directory.is_dir():
        raise ValueError("Choose a local project directory")
    command = (["syft", f"dir:{directory}", "-o", "cyclonedx-json"] if generator == "syft"
               else ["trivy", "fs", "--format", "cyclonedx", "--offline-scan",
                     "--skip-db-update", "--skip-java-db-update", str(directory)])
    environment = {**os.environ, "SYFT_CHECK_FOR_APP_UPDATE": "false"}
    with TemporaryFile() as output:
        subprocess.run(command, check=True, stdout=output, stderr=subprocess.DEVNULL,
                       timeout=180, env=environment)
        output.seek(0)
        data = output.read(MAX_UPLOAD + 1)
    if len(data) > MAX_UPLOAD:
        raise ValueError("Generated SBOM is larger than 20 MiB")
    return json.loads(data)


def compare_project(repository, evidence=None):
    generated = {}
    errors = {}
    for name in ("syft", "trivy"):
        try:
            document = generate(repository, name)
            inventory(document)
            generated[name] = document
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError,
                subprocess.SubprocessError) as error:
            errors[name] = str(error)
    if not generated:
        raise ValueError("Neither generator produced an SBOM: " + "; ".join(errors.values()))
    return {**compare(**generated, evidence=evidence), "tool_errors": errors}
