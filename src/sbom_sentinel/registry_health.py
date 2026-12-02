"""Collect explicitly requested public package-health metadata for offline use."""
import json
import re
from datetime import UTC, datetime, timedelta
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import HTTPRedirectHandler, Request, build_opener

from packageurl import PackageURL

from .package_health import snapshot as git_snapshot

MAX_PAYLOAD = 32 * 1024 * 1024
GITHUB_REPOSITORY = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_][A-Za-z0-9_.-]*")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def read_json(url):
    request = Request(url, headers={"Accept": "application/json", "User-Agent": "SBOM-Sentinel"})
    with build_opener(NoRedirect()).open(request, timeout=20) as response:
        payload = response.read(MAX_PAYLOAD + 1)
    if len(payload) > MAX_PAYLOAD:
        raise ValueError("Public metadata response exceeds 32 MiB")
    data = json.loads(payload)
    if not isinstance(data, dict):
        raise ValueError("Expected a JSON metadata object")
    return data


def as_datetime(value):
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)


def release_dates(provider, payload):
    if provider == "npm":
        entries = payload.get("time", {})
        return {version: as_datetime(value) for version, value in entries.items()
                if version not in {"created", "modified", "unpublished"}}
    releases = payload.get("releases", {})
    return {version: min((date for file in files
                          if (date := as_datetime(file.get("upload_time_iso_8601"))) is not None), default=None)
            for version, files in releases.items()}


def snapshot_registry(purl, github=None, local_repository=None, observed_at=None):
    package = PackageURL.from_string(purl)
    if package.type not in {"npm", "pypi"} or not package.version:
        raise ValueError("Supply a versioned npm or PyPI PURL")
    if github and not GITHUB_REPOSITORY.fullmatch(github):
        raise ValueError("Supply the GitHub repository as owner/name")
    now = observed_at or datetime.now(UTC)
    name = "/".join(part for part in (package.namespace, package.name) if part)
    encoded_name = quote(name, safe="")
    provider = "npm" if package.type == "npm" else "PyPI"
    registry_url = (f"https://registry.npmjs.org/{encoded_name}" if provider == "npm"
                    else f"https://pypi.org/pypi/{encoded_name}/json")
    registry = read_json(registry_url)
    releases = release_dates(provider, registry)
    dates = [date for date in releases.values() if date is not None and date <= now]
    evidence = [{"provider": provider, "source": registry_url, "snapshot_collected_at": now.isoformat()}]
    record = {
        "registry_version_present": package.version in releases,
        "days_since_last_release": (now - max(dates)).days if dates else None,
        "releases_last_year": sum(date >= now - timedelta(days=365) for date in dates) if dates else None,
        "evidence": evidence,
    }
    key = package.to_string()
    if local_repository:
        git = git_snapshot(local_repository, key, now)[key]
        evidence.append(git.pop("evidence"))
        record.update(git)
    if github:
        github_url = f"https://api.github.com/repos/{github}"
        repository = read_json(github_url)
        record["repository_archived"] = repository.get("archived")
        record["github_repository"] = github
        evidence.append({"provider": "GitHub", "source": github_url, "snapshot_collected_at": now.isoformat(),
                         "updated_at": repository.get("updated_at")})
        scorecard_url = f"https://api.scorecard.dev/projects/github.com/{github}"
        try:
            scorecard = read_json(scorecard_url)
        except HTTPError as error:
            if error.code != 404:
                raise
            record["scorecard_status"] = "No public Scorecard result"
        else:
            record["scorecard_score"] = scorecard.get("score")
            evidence.append({"provider": "OpenSSF Scorecard", "source": scorecard_url,
                             "snapshot_collected_at": now.isoformat(), "updated_at": scorecard.get("date")})
    return {key: record}
