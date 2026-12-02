"""Read publisher snapshots and match supported ecosystem versions offline."""
import csv
import gzip
import io
import json
import os
import shutil
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from urllib.request import urlopen
from zipfile import ZipFile

from cvss import CVSS2, CVSS3, CVSS4
from packaging.utils import canonicalize_name
from packaging.version import Version
from semver import Version as SemVer

FEEDS = {
    "npm.zip": "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip",
    "PyPI.zip": "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip",
    "kev.json": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "epss.csv.gz": "https://epss.cyentia.com/epss_scores-current.csv.gz",
}


def sync(directory):
    directory.mkdir(parents=True, exist_ok=True)
    for name, url in FEEDS.items():
        with tempfile.TemporaryDirectory(dir=directory) as temp:
            target = Path(temp) / name
            with urlopen(url, timeout=90) as response, target.open("wb") as output:
                shutil.copyfileobj(response, output)
            if name.endswith(".zip"):
                with ZipFile(target) as archive:
                    if not archive.namelist():
                        raise ValueError(f"Empty snapshot for {name}")
            elif name == "kev.json":
                json.loads(target.read_bytes())["vulnerabilities"]
            else:
                with gzip.open(target, "rt") as stream:
                    if not stream.readline().startswith("#"):
                        raise ValueError("Invalid EPSS snapshot header")
            os.replace(target, directory / name)


def package_key(ecosystem, name):
    return canonicalize_name(name) if ecosystem == "PyPI" else name.lower()


def affected_version(ecosystem, version, affected):
    listed = version in affected.get("versions", [])
    for interval in affected.get("ranges", []):
        kind = interval.get("type")
        if kind == "SEMVER":
            parse = SemVer.parse
        elif kind == "ECOSYSTEM" and ecosystem in {"PyPI", "npm"}:
            parse = Version if ecosystem == "PyPI" else SemVer.parse
        else:
            continue
        try:
            current = parse(version)
            active = False
            for event in interval["events"]:
                boundary, value = next(iter(event.items()))
                if boundary == "introduced":
                    active = value == "0" or current >= parse(value)
                elif boundary in {"fixed", "last_affected", "limit"}:
                    end = parse(value)
                    if active and (current < end or (boundary == "last_affected" and current == end)):
                        return True, value if boundary == "fixed" else None
                    active = False
            if active:
                return True, None
        except ValueError:
            continue
    return listed, None


def cvss_score(entries):
    scores = []
    for entry in entries:
        parser = {"CVSS_V2": CVSS2, "CVSS_V3": CVSS3, "CVSS_V4": CVSS4}.get(entry.get("type"))
        if parser:
            try:
                scores.append(float(parser(entry["score"]).scores()[0]))
            except ValueError:
                continue
    return max(scores, default=None)


def match(directory, inventory):
    wanted = {}
    for row in inventory:
        if row["ecosystem"] and row["version"]:
            key = row["ecosystem"], package_key(row["ecosystem"], row["package"])
            wanted.setdefault(key, []).append(row)
    coverage = {name: {"source": url, "snapshot_downloaded_at":
                      datetime.fromtimestamp((directory / name).stat().st_mtime, UTC).isoformat()}
                for name, url in FEEDS.items() if (directory / name).is_file()}
    candidates = {}
    for ecosystem in ("npm", "PyPI"):
        file = directory / f"{ecosystem}.zip"
        if file.name not in coverage or not any(key[0] == ecosystem for key in wanted):
            continue
        with ZipFile(file) as archive:
            for name in archive.namelist():
                if not name.endswith(".json"):
                    continue
                advisory = json.loads(archive.read(name))
                if advisory.get("withdrawn"):
                    continue
                aliases = sorted(set([advisory["id"], *advisory.get("aliases", [])]))
                for affected in advisory.get("affected", []):
                    package = affected.get("package", {})
                    if package.get("ecosystem") != ecosystem or not package.get("name"):
                        continue
                    for row in wanted.get((ecosystem, package_key(ecosystem, package["name"])), []):
                        matched, fixed = affected_version(ecosystem, row["version"], affected)
                        if not matched:
                            continue
                        records = candidates.setdefault(row["ref"], [])
                        shared = [record for record in records if set(record["aliases"]) & set(aliases)]
                        record = {"component": row, "aliases": aliases, "fixed_versions": [fixed] if fixed else [],
                                  "cvss": cvss_score(advisory.get("severity", []) + affected.get("severity", [])),
                                  "evidence": [{**coverage[file.name], "provider": "OSV", "id": advisory["id"],
                                                "updated_at": advisory.get("modified"),
                                                "url": "https://osv.dev/vulnerability/" + advisory["id"]}]}
                        for previous in shared:
                            for field in ("aliases", "fixed_versions"):
                                record[field] = sorted(set(record[field] + previous[field]))
                            record["evidence"].extend(previous["evidence"])
                            record["cvss"] = max((x for x in (record["cvss"], previous["cvss"])
                                                  if x is not None), default=None)
                            records.remove(previous)
                        records.append(record)
    kev = {}
    if "kev.json" in coverage:
        payload = json.loads((directory / "kev.json").read_bytes())
        kev = {row["cveID"]: row for row in payload["vulnerabilities"]}
        coverage["kev.json"]["updated_at"] = payload.get("dateReleased")
    epss = {}
    if "epss.csv.gz" in coverage:
        with gzip.open(directory / "epss.csv.gz", "rb") as raw:
            with io.TextIOWrapper(raw, encoding="utf-8") as stream:
                header = stream.readline().strip()
                if header.startswith("#"):
                    coverage["epss.csv.gz"]["publisher_metadata"] = header
                epss = {row["cve"]: (float(row["epss"]), float(row["percentile"]))
                        for row in csv.DictReader(stream)}
    findings = []
    for records in candidates.values():
        for record in records:
            cves = [alias for alias in record["aliases"] if alias.startswith("CVE-")]
            exploited = sorted(set(cves) & kev.keys())
            likelihood = max((epss[cve] for cve in cves if cve in epss), default=(None, None))
            for cve in exploited:
                record["evidence"].append({**coverage["kev.json"], "provider": "CISA KEV",
                                           "id": cve, "date_added": kev[cve].get("dateAdded")})
            if likelihood[0] is not None:
                record["evidence"].append({**coverage["epss.csv.gz"], "provider": "FIRST EPSS",
                                           "ids": [cve for cve in cves if epss.get(cve) == likelihood]})
            findings.append({**record, "advisory_id": (cves or record["aliases"])[0],
                             "known_exploited": bool(exploited) if cves and "kev.json" in coverage else None,
                             "epss": likelihood[0], "epss_percentile": likelihood[1]})
    return findings, coverage
