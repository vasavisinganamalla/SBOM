"""Collect maintenance signals from an explicitly selected local Git checkout."""
import os
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

from packageurl import PackageURL


def snapshot(repository, purl, observed_at=None):
    package = PackageURL.from_string(purl)
    if package.type not in {"npm", "pypi"} or not package.version:
        raise ValueError("Supply the versioned npm or PyPI package URL from the SBOM")
    root = repository.resolve(strict=True)
    observed_at = observed_at or datetime.now(UTC)
    cutoff = int((observed_at - timedelta(days=90)).timestamp())
    upper = int(observed_at.timestamp())
    environment = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    environment.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_NO_LAZY_FETCH="1")

    def git(*arguments):
        try:
            return subprocess.run(
                ["git", "--no-pager", "-C", str(root), *arguments],
                env=environment, check=True, capture_output=True, timeout=30, text=True,
                encoding="utf-8", errors="replace",
            ).stdout.strip()
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
            raise ValueError("Could not read local Git history") from error

    if root != Path(git("rev-parse", "--show-toplevel")).resolve():
        raise ValueError("Supply the root of a local Git checkout")
    revision = git("rev-parse", "--verify", "HEAD^{commit}")
    shallow = git("rev-parse", "--is-shallow-repository") == "true"
    history = git("log", "--no-show-signature", "--no-notes", "--format=%ct%x09%ae", revision, "--")
    contributors = set()
    recent = 0
    latest = None
    for line in history.splitlines():
        timestamp, _, email = line.partition("\t")
        committed = int(timestamp)
        if committed > upper:
            continue
        latest = committed if latest is None else max(latest, committed)
        if email:
            contributors.add(email.casefold())
        recent += committed >= cutoff

    return {package.to_string(): {
        "contributors": None if shallow else len(contributors),
        "commits_last_90_days": None if shallow else recent,
        "days_since_last_commit": None if latest is None or shallow else (upper - latest) // 86400,
        "evidence": {
            "provider": "local Git",
            "snapshot_collected_at": observed_at.isoformat(),
            "revision": revision,
            "shallow_history": shallow,
        },
    }}
