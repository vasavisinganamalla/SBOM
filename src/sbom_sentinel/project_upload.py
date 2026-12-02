"""Convert uploaded dependency files into a scan inventory without running project code."""
import json
import re
from io import BytesIO
from pathlib import PurePosixPath
from zipfile import ZipFile, is_zipfile

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from packageurl import PackageURL

LOCATION_PROPERTY = "sentinel:dependency-location"
PROJECT_ROOT = "sentinel-project"
MAX_MANIFEST = 5 * 1024 * 1024
MAX_MANIFESTS = 32
REQUIREMENTS = re.compile(r"requirements(?:-[A-Za-z0-9_.-]+)?\.txt", re.IGNORECASE)


def manifest_kind(name):
    if name == "package-lock.json":
        return "npm"
    if REQUIREMENTS.fullmatch(name):
        return "pypi"
    return None


def read_manifests(raw, filename):
    if not is_zipfile(BytesIO(raw)):
        kind = manifest_kind(PurePosixPath(filename).name)
        if not kind:
            raise ValueError("Upload a project ZIP, package-lock.json, pinned requirements.txt, or a JSON SBOM")
        if len(raw) > MAX_MANIFEST:
            raise ValueError("Dependency manifest exceeds 5 MiB")
        return [(filename, kind, raw)]
    manifests = []
    with ZipFile(BytesIO(raw)) as archive:
        entries = archive.infolist()
        if len(entries) > 10000:
            raise ValueError("The ZIP has too many entries. Leave out installed dependencies and build output")
        for entry in entries:
            path = PurePosixPath(entry.filename)
            if path.is_absolute() or ".." in path.parts or "\\" in entry.filename:
                raise ValueError("The ZIP contains an invalid path")
            if entry.is_dir() or set(path.parts) & {"node_modules", ".git", ".venv", "venv", "__MACOSX"}:
                continue
            kind = manifest_kind(path.name)
            if kind:
                manifests.append((entry, kind))
        if len(manifests) > MAX_MANIFESTS or sum(entry.file_size for entry, _ in manifests) > MAX_MANIFEST:
            raise ValueError("Dependency manifests exceed the scan limit of 32 files or 5 MiB combined")
        if len({entry.filename for entry, _ in manifests}) != len(manifests):
            raise ValueError("The ZIP contains duplicate dependency manifest paths")
        return [(entry.filename, kind, archive.read(entry)) for entry, kind in manifests]


def node(path, name, version, ecosystem, location):
    namespace, separator, package = name.rpartition("/")
    purl = PackageURL(type=ecosystem, namespace=namespace if separator else None, name=package,
                      version=version).to_string()
    return {"type": "library", "bom-ref": path, "name": name, "version": version, "purl": purl,
            "properties": [{"name": LOCATION_PROPERTY, "value": location}]}


def requirements(path, source):
    items = []
    for number, line in enumerate(source.decode("utf-8-sig").splitlines(), 1):
        declaration = line.split("#", 1)[0].strip()
        if not declaration or declaration.startswith("-"):
            continue
        try:
            requirement = Requirement(declaration)
        except ValueError:
            continue
        pins = list(requirement.specifier)
        if requirement.marker or requirement.url or len(pins) != 1:
            continue
        spec = pins[0]
        if spec.operator == "==" and "*" not in spec.version:
            items.append(node(f"{path}:{number}", canonicalize_name(requirement.name), spec.version, "pypi",
                              f"{path}:{number}"))
    return items, {PROJECT_ROOT: [item["bom-ref"] for item in items]}


def dependency_names(entry):
    names = set()
    for field in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        values = entry.get(field)
        if isinstance(values, dict):
            names.update(values)
    return names


def npm(path, source):
    lock = json.loads(source)
    if not isinstance(lock, dict) or lock.get("lockfileVersion") not in (2, 3) or not isinstance(lock.get("packages"), dict):
        raise ValueError(f"{path} needs an npm package-lock.json with lockfile version 2 or 3")
    packages = lock["packages"]
    items = []
    refs = {}
    for key, entry in packages.items():
        if len(key) > 1024 or not isinstance(entry, dict) or not isinstance(entry.get("version"), str):
            continue
        location = "/" + key
        if "/node_modules/" not in location or entry.get("link"):
            continue
        name = entry.get("name") or location.rsplit("/node_modules/", 1)[1]
        if not isinstance(name, str) or not name:
            continue
        reference = f"{path}:{key}"
        pointer = key.replace("~", "~0").replace("/", "~1")
        items.append(node(reference, name, entry["version"], "npm", f"{path}#/packages/{pointer}"))
        refs[key] = reference
    edges = {PROJECT_ROOT: []}
    for key in ["", *refs]:
        entry = packages.get(key)
        if not isinstance(entry, dict):
            continue
        children = edges.setdefault(refs.get(key, PROJECT_ROOT), [])
        for name in sorted(dependency_names(entry)):
            # Node resolves an installed package from the current package and then its ancestors.
            parent = PurePosixPath(key)
            for folder in (parent, *parent.parents):
                if folder.name == "node_modules":
                    continue
                target = str(folder / "node_modules" / name)
                if target in refs:
                    children.append(refs[target])
                    break
    return items, edges


def project_document(raw, filename):
    name = PurePosixPath(filename.replace("\\", "/")).name or "project"
    if name.lower().endswith(".json") and not manifest_kind(name):
        document = json.loads(raw)
        if not isinstance(document, dict) or not (document.get("bomFormat") or document.get("spdxVersion")):
            raise ValueError("JSON file is not an SBOM. For npm projects, choose package-lock.json")
        return name.rsplit(".", 1)[0], document
    components = []
    dependencies = {PROJECT_ROOT: []}
    for path, kind, data in read_manifests(raw, name):
        items, edges = npm(path, data) if kind == "npm" else requirements(path, data)
        components.extend(items)
        if len(components) > 12000:
            raise ValueError("Project has more than 12,000 resolved dependencies")
        for parent, children in edges.items():
            dependencies.setdefault(parent, []).extend(children)
    if not components:
        raise ValueError("No resolved dependencies found. Include package-lock.json or exact name==version pins in requirements.txt")
    title = name.rsplit(".", 1)[0]
    return title, {"bomFormat": "CycloneDX", "specVersion": "1.5",
                   "metadata": {"component": {"name": title, "bom-ref": PROJECT_ROOT}},
                   "components": components, "dependencies": [{"ref": parent, "dependsOn": children}
                                                               for parent, children in dependencies.items()]}
