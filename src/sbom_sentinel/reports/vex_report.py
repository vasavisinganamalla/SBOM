"""Create exploratory OpenVEX statements with conservative impact status."""
from datetime import UTC, datetime
from uuid import UUID

from packageurl import PackageURL


def investigation_vex(report, product_purl=None):
    scan_uuid = UUID(report["scan_id"])
    if product_purl is None:
        product_id = f"urn:uuid:{scan_uuid}"
    else:
        product = PackageURL.from_string(product_purl)
        if not product.version:
            raise ValueError("The OpenVEX product PURL needs a version")
        product_id = product.to_string()

    grouped = {}
    for finding in report["investigation_queue"]:
        purl = finding["component"]["purl"]
        if purl:
            advisory = grouped.setdefault(finding["advisory_id"], {"aliases": set(), "purls": set()})
            advisory["aliases"].update(finding["aliases"])
            advisory["purls"].add(purl)

    if not grouped:
        raise ValueError("OpenVEX export requires at least one finding with a package URL")
    timestamp = datetime.fromisoformat(report["created_at"]).replace(tzinfo=UTC).isoformat()
    statements = [
        {
            "vulnerability": {"name": advisory_id, "aliases": sorted(data["aliases"] - {advisory_id})},
            "products": [{"@id": product_id, "subcomponents": [{"@id": purl} for purl in sorted(data["purls"])]}],
            "status": "under_investigation",
        }
        for advisory_id, data in sorted(grouped.items())
    ]
    return {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": f"https://github.com/vasavisinganamalla/SBOM#openvex-{scan_uuid}",
        "author": "SBOM Sentinel", "timestamp": timestamp, "version": 1,
        "statements": statements,
    }
