"""Index package names to members of immutable local OSV ZIP snapshots."""
import json
import os
import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from hashlib import file_digest
from zipfile import ZipFile

from packaging.utils import canonicalize_name

FILENAME = "osv-index.sqlite"
ECOSYSTEMS = ("npm", "PyPI")


def package_key(ecosystem, name):
    return canonicalize_name(name) if ecosystem == "PyPI" else name.lower()


def fingerprint(stream):
    stat = os.fstat(stream.fileno())
    return f"{stat.st_dev}:{stat.st_ino}:{stat.st_size}:{stat.st_mtime_ns}:{stat.st_ctime_ns}"


def build_index(directory):
    counts = {}
    files = [(ecosystem, directory / f"{ecosystem}.zip") for ecosystem in ECOSYSTEMS]
    if not any(path.is_file() for _, path in files):
        raise ValueError("Local OSV ZIP snapshots are required before indexing")
    with closing(sqlite3.connect(directory / FILENAME, timeout=30)) as index:
        index.executescript("""
            CREATE TABLE IF NOT EXISTS snapshots (
                ecosystem TEXT PRIMARY KEY, fingerprint TEXT NOT NULL,
                sha256 TEXT NOT NULL, indexed_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS members (
                ecosystem TEXT NOT NULL, package TEXT NOT NULL, member TEXT NOT NULL,
                position INTEGER NOT NULL, PRIMARY KEY (ecosystem, package, member)
            ) WITHOUT ROWID;
        """)
        for ecosystem, path in files:
            if not path.is_file():
                continue
            with path.open("rb") as snapshot, index:
                started = fingerprint(snapshot)
                checksum = file_digest(snapshot, "sha256").hexdigest()
                index.execute("DELETE FROM members WHERE ecosystem=?", (ecosystem,))
                count = 0
                with ZipFile(snapshot) as archive:
                    for position, member in enumerate(archive.namelist()):
                        if not member.endswith(".json"):
                            continue
                        advisory = json.loads(archive.read(member))
                        if advisory.get("withdrawn"):
                            continue
                        packages = set()
                        for affected in advisory.get("affected", []):
                            pkg = affected.get("package", {})
                            if pkg.get("ecosystem") == ecosystem and pkg.get("name"):
                                packages.add(package_key(ecosystem, pkg["name"]))
                        index.executemany("INSERT OR IGNORE INTO members VALUES (?, ?, ?, ?)",
                                          [(ecosystem, package, member, position) for package in packages])
                        count += len(packages)
                if started != fingerprint(snapshot):
                    raise ValueError(f"{path.name} changed while indexing")
                index.execute("INSERT OR REPLACE INTO snapshots VALUES (?, ?, ?, ?)",
                              (ecosystem, started, checksum, datetime.now(UTC).isoformat()))
                counts[ecosystem] = count
    return counts


def indexed_members(directory, ecosystem, snapshot, packages):
    path = directory / FILENAME
    if not path.is_file():
        return None, {}
    try:
        with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as index:
            index.execute("BEGIN")
            row = index.execute("SELECT sha256, indexed_at FROM snapshots WHERE ecosystem=? AND fingerprint=?",
                                (ecosystem, fingerprint(snapshot))).fetchone()
            if row is None:
                return None, {}
            members = {}
            for package in packages:
                for member, position in index.execute("""
                    SELECT member, position FROM members WHERE ecosystem=? AND package=?
                """, (ecosystem, package)):
                    members[member] = position
            return sorted(members, key=members.__getitem__), {
                "snapshot_sha256": row[0], "snapshot_indexed_at": row[1],
            }
    except sqlite3.DatabaseError:
        # The ZIP remains the source of truth if the optional index is damaged.
        return None, {}
