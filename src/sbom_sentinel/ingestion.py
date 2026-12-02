"""Normalize CycloneDX and SPDX 2.x JSON dependency inventories."""
from collections import deque
from dataclasses import asdict, dataclass

import networkx as nx
from packageurl import PackageURL

from .project_upload import LOCATION_PROPERTY

MAX_UPLOAD = 20 * 1024 * 1024
MAX_PATH_COUNT = 2**53 - 1


@dataclass
class Component:
    ref: str
    name: str
    version: str | None
    purl: str | None
    ecosystem: str | None
    package: str | None


def component(ref, name, version, purl):
    if not isinstance(ref, str) or not ref or not isinstance(name, str) or not name:
        raise ValueError("Each component needs a name and identifier")
    if purl:
        parsed = PackageURL.from_string(purl)
        if version and parsed.version and version != parsed.version:
            raise ValueError(f"Inconsistent versions for {name}")
        ecosystem = {"npm": "npm", "pypi": "PyPI"}.get(parsed.type)
        package = "/".join(filter(None, (parsed.namespace, parsed.name)))
        return Component(ref, name, version or parsed.version, parsed.to_string(), ecosystem, package)
    return Component(ref, name, version, None, None, None)


def shortest_dependency_routes(graph, roots):
    """Count shortest routes from the nearest declared roots, including in cyclic graphs."""
    distance = dict.fromkeys(roots, 0)
    counts = dict.fromkeys(roots, 1)
    parent = {}
    pending = deque(roots)
    while pending:
        ref = pending.popleft()
        next_depth = distance[ref] + 1
        for child in graph.successors(ref):
            if child not in distance:
                distance[child] = next_depth
                parent[child] = ref
                counts[child] = 0
                pending.append(child)
            if distance[child] == next_depth:
                counts[child] = min(MAX_PATH_COUNT + 1, counts[child] + counts[ref])
    return distance, counts, parent


def ingest(document):
    if not isinstance(document, dict):
        raise ValueError("SBOM must be a JSON object")
    edges = []
    components = []
    roots = []
    root_names = {}
    locations = {}
    if document.get("bomFormat") == "CycloneDX":
        root = document.get("metadata", {}).get("component", {})
        if root.get("bom-ref"):
            roots.append(root["bom-ref"])
            root_names[root["bom-ref"]] = root.get("name", root["bom-ref"])
        pending = list(document.get("components", []))
        while pending:
            item = pending.pop()
            record = component(item.get("bom-ref") or item.get("purl") or item.get("name"),
                               item.get("name"), item.get("version"), item.get("purl"))
            components.append(record)
            locations[record.ref] = [prop["value"] for prop in item.get("properties", [])
                                     if prop.get("name") == LOCATION_PROPERTY and isinstance(prop.get("value"), str)]
            pending.extend(item.get("components", []))
        for item in document.get("dependencies", []):
            edges.extend((item["ref"], child) for child in item.get("dependsOn", []))
        format_ = "CycloneDX"
    elif str(document.get("spdxVersion", "")).startswith("SPDX-2."):
        roots.extend(document.get("documentDescribes", []))
        for item in document.get("packages", []):
            purl = next((x["referenceLocator"] for x in item.get("externalRefs", [])
                         if x.get("referenceType") == "purl"), None)
            components.append(component(item.get("SPDXID"), item.get("name"),
                                        item.get("versionInfo"), purl))
        for item in document.get("relationships", []):
            left, right, relation = (item[k] for k in ("spdxElementId", "relatedSpdxElement", "relationshipType"))
            if relation == "DEPENDS_ON":
                edges.append((left, right))
            elif relation in {"DEPENDENCY_OF", "RUNTIME_DEPENDENCY_OF", "DEV_DEPENDENCY_OF",
                              "OPTIONAL_DEPENDENCY_OF", "BUILD_DEPENDENCY_OF"}:
                edges.append((right, left))
            elif relation == "DESCRIBES" and left == document.get("SPDXID"):
                roots.append(right)
            elif relation == "DESCRIBED_BY" and right == document.get("SPDXID"):
                roots.append(left)
        format_ = "SPDX"
    else:
        raise ValueError("Expected CycloneDX or SPDX 2.x JSON")
    by_ref = {item.ref: item for item in components}
    if len(by_ref) != len(components):
        raise ValueError("Duplicate component identifiers")
    known = set(by_ref) | set(root_names)
    roots = sorted(set(roots) & known)
    graph = nx.DiGraph()
    graph.add_nodes_from(sorted(known))
    graph.add_edges_from(sorted({(a, b) for a, b in edges if a in known and b in known}))
    distance, counts, parent = shortest_dependency_routes(graph, roots)
    names = {**root_names, **{item.ref: item.name for item in components}}
    inventory = []
    for item in sorted(components, key=lambda c: c.ref):
        depth = distance.get(item.ref)
        path = [] if depth is None else [item.ref]
        while path and path[-1] in parent:
            path.append(parent[path[-1]])
        inventory.append({**asdict(item), "dependency_depth": depth, "is_direct_dependency":
                          None if depth is None else depth == 1,
                          "dependency_locations": locations.get(item.ref, []),
                          "dependency_path_count": min(counts[item.ref], MAX_PATH_COUNT) if path else None,
                          "dependency_path_count_capped": counts[item.ref] > MAX_PATH_COUNT if path else None,
                          "dependency_path": [names[ref] for ref in reversed(path)]})
    return format_, inventory, {"nodes": [{"id": ref, "name": names[ref], "root": ref in roots}
                                          for ref in graph.nodes],
                                "edges": [{"source": a, "target": b} for a, b in graph.edges]}
