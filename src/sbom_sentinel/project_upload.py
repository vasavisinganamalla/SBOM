"""Convert uploaded dependency files into a scan inventory without running project code."""
import json
import re
from io import BytesIO
from pathlib import PurePosixPath
from zipfile import ZipFile, is_zipfile

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from packageurl import PackageURL
from semver import Version
from yaml import MappingNode, SafeLoader, ScalarNode, YAMLError, compose_all

from .source_scan import SOURCE_EXTENSIONS, inspect_source

LOCATION_PROPERTY = "sentinel:dependency-location"
PROJECT_ROOT = "sentinel-project"
MAX_MANIFEST = 5 * 1024 * 1024
MAX_MANIFESTS = 32
MAX_SOURCE_BYTES = 20 * 1024 * 1024
MAX_SOURCE_FILES = 1000
MAX_PROJECT_ARCHIVE = 100 * 1024 * 1024
SKIP_DIRS = {"node_modules", ".git", ".venv", "venv", "__MACOSX", "dist", "build", "__pycache__"}
REQUIREMENTS = re.compile(r"requirements(?:-[A-Za-z0-9_.-]+)?\.txt", re.IGNORECASE)


def manifest_kind(name):
    if name == "package-lock.json":
        return "npm"
    if name == "pnpm-lock.yaml":
        return "pnpm"
    if REQUIREMENTS.fullmatch(name):
        return "pypi"
    return None


def read_manifests(raw, filename):
    stream = BytesIO(raw) if isinstance(raw, bytes) else raw
    if not is_zipfile(stream):
        kind = input_kind(PurePosixPath(filename))
        if not kind:
            raise ValueError("Upload a project ZIP, Python or JavaScript source file, dependency manifest, or JSON SBOM")
        stream.seek(0)
        data = stream.read(MAX_MANIFEST + 1)
        if len(data) > MAX_MANIFEST:
            raise ValueError("Dependency manifest exceeds 5 MiB")
        return [(filename, kind, data)]
    manifests = []
    sources = []
    with ZipFile(stream) as archive:
        entries = archive.infolist()
        if len(entries) > 10000:
            raise ValueError("The ZIP has too many entries. Leave out installed dependencies and build output")
        for entry in entries:
            path = PurePosixPath(entry.filename)
            if path.is_absolute() or ".." in path.parts or "\\" in entry.filename:
                raise ValueError("The ZIP contains an invalid path")
            if entry.is_dir() or set(path.parts) & SKIP_DIRS:
                continue
            kind = input_kind(path)
            if kind:
                (sources if kind == "source" else manifests).append((entry, kind))
        if len(manifests) > MAX_MANIFESTS or sum(entry.file_size for entry, _ in manifests) > MAX_MANIFEST:
            raise ValueError("Dependency manifests exceed the scan limit of 32 files or 5 MiB combined")
        if len(sources) > MAX_SOURCE_FILES or sum(entry.file_size for entry, _ in sources) > MAX_SOURCE_BYTES:
            raise ValueError("Source scan limit is 1,000 files or 20 MiB of source. Upload a smaller folder")
        selected = manifests + sources
        if len({entry.filename for entry, _ in selected}) != len(selected):
            raise ValueError("The ZIP contains duplicate dependency manifest paths")
        return [(entry.filename, kind, archive.read(entry)) for entry, kind in selected]


def input_kind(path):
    return manifest_kind(path.name) or ("source" if path.suffix.lower() in SOURCE_EXTENSIONS else None)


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


def yaml_fields(value):
    return {key.value: (key, child) for key, child in value.value if isinstance(key, ScalarNode)} if (
        isinstance(value, MappingNode)
    ) else {}


def yaml_field(value, name):
    return yaml_fields(value).get(name, (None, None))[1]


def pnpm(path, source):
    items = []
    edges = {PROJECT_ROOT: []}
    try:
        for document in compose_all(source, Loader=SafeLoader):
            version = yaml_field(document, "lockfileVersion")
            if not isinstance(version, ScalarNode) or version.value not in {"9", "9.0"}:
                raise ValueError(f"{path} needs pnpm lockfile version 9")
            entries = yaml_fields(yaml_field(document, "packages")) | yaml_fields(yaml_field(document, "snapshots"))
            refs = {}
            for key, (key_node, _) in entries.items():
                name, _, resolved = key.split("(", 1)[0].rpartition("@")
                if not name or not Version.is_valid(resolved):
                    continue
                line = key_node.start_mark.line + 1
                reference = f"{path}:{line}:{key}"
                items.append(node(reference, name, resolved, "npm", f"{path}:{line}"))
                refs[key] = reference

            def link(parent, entry):
                children = edges.setdefault(parent, [])
                for field in ("dependencies", "devDependencies", "optionalDependencies",
                              "configDependencies", "packageManagerDependencies"):
                    for name, (_, dependency) in yaml_fields(yaml_field(entry, field)).items():
                        version_node = yaml_field(dependency, "version") if isinstance(dependency, MappingNode) else dependency
                        if isinstance(version_node, ScalarNode):
                            raw = version_node.value.removeprefix("npm:")
                            target = refs.get(f"{name}@{raw}") or refs.get(raw)
                            if target:
                                children.append(target)

            for _, importer in yaml_fields(yaml_field(document, "importers")).values():
                link(PROJECT_ROOT, importer)
            for key, reference in refs.items():
                link(reference, entries[key][1])
    except YAMLError as error:
        raise ValueError(f"{path} is not valid pnpm lockfile YAML") from error
    return items, edges


def project_document(raw, filename):
    name = PurePosixPath(filename.replace("\\", "/")).name or "project"
    if name.lower().endswith(".json") and not manifest_kind(name):
        document = json.loads(raw)
        if not isinstance(document, dict) or not (document.get("bomFormat") or document.get("spdxVersion")):
            raise ValueError("This JSON file is not an SBOM. Choose package-lock.json or pnpm-lock.yaml for a Node project")
        document.pop("_sentinel_source_scan", None)
        return name.rsplit(".", 1)[0], document
    components = []
    dependencies = {PROJECT_ROOT: []}
    manifests = read_manifests(raw, name)
    parsers = {"npm": npm, "pnpm": pnpm, "pypi": requirements}
    source_scan = {"files_scanned": 0, "parse_errors": [], "findings": []}
    for path, kind, data in manifests:
        if kind == "source":
            try:
                source_scan["findings"].extend(inspect_source(path, data))
                if len(source_scan["findings"]) > 5000:
                    raise OverflowError("Source scan produced more than 5,000 findings. Choose a smaller folder")
                source_scan["files_scanned"] += 1
            except (SyntaxError, UnicodeError, RecursionError, ValueError):
                source_scan["parse_errors"].append(path)
            continue
        items, edges = parsers[kind](path, data)
        components.extend(items)
        if len(components) > 12000:
            raise ValueError("Project has more than 12,000 resolved dependencies")
        for parent, children in edges.items():
            dependencies.setdefault(parent, []).extend(children)
    has_source = any(kind == "source" for _, kind, _ in manifests)
    if not manifests:
        raise ValueError("No supported source or dependency files found. Include Python or JavaScript files, a lockfile, or requirements.txt")
    if not components and not has_source:
        paths = ", ".join(path for path, _, _ in manifests[:3])
        raise ValueError(f"No resolved versions in {paths}. Python requirements need exact pins such as requests==2.32.3; "
                         "entries such as -e . and version ranges do not specify installed versions")
    title = name.rsplit(".", 1)[0]
    return title, {"bomFormat": "CycloneDX", "specVersion": "1.5",
                   "metadata": {"component": {"name": title, "bom-ref": PROJECT_ROOT}},
                   "components": components, "_sentinel_source_scan": source_scan, "dependencies": [{"ref": parent, "dependsOn": children}
                                                               for parent, children in dependencies.items()]}
