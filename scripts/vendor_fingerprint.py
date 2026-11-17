#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Fingerprint the vendor files that decide how each adapted module behaves.

converg's rules for a module come from the vendor code and the lab captures of
one collection version. This tool finds, for every action converg adapts, the
vendor files that action runs: the module, the action plugin it runs through,
and every collection file those import, read with `ast` and never imported. It
hashes each file after removing what cannot change behavior, so a release that
only edits documentation keeps its fingerprint.

Each action's files fall into four levels:

- resource: the module file, its own routing entries, an action plugin of its
  own, and for network resource modules the argspec, config, facts and
  rm_templates files of its resource.
- shared: every other file of the same collection that the action reaches.
- other_resources: files of other resources that the collection's facts
  registry imports. They run at import time but do not decide this module's
  rules, so they are reported and do not block an equivalence.
- external: files of other collections, such as ansible.netcommon.

Commands (each takes --path DIR, repeatable, to name the collection roots):

  measure   print the fingerprint of every adapted action as JSON
  compare   judge each adapted action against the lab_captures versions
  record    add the installed versions to the table and the file fixture; a
            version with lab_captures evidence is never changed, unless
            --replace COLLECTION=VERSION asks to record a new evidence basis
            for it, which keeps the old record
  diff      print each distinct changed file once, for a reviewer

compare states, strongest first: measured (the installed version is a lab
version and matches it), equivalent (the resource and shared files equal a lab
version's), reviewed (every differing file at the resource, shared and external
levels is linked to the lab version by final records in the reviewed-changes
ledger), changed (at least one differing file has no such record; it is named).
A collection with no lab version is judged against all its table versions, and
--against-table judges every collection that way. compare exits 1 when any
action is changed.

Python files are hashed after `ast` parsing, so comments and formatting drop
out. Docstrings and the module-level DOCUMENTATION, EXAMPLES and RETURN strings
are removed. Every other node stays, including each string and regular
expression. Routing in meta/runtime.yml is hashed by parsed content, one entry
per routing key the action consults, so a new redirect for an unrelated module
leaves the action alone.

Limits: ansible-core and third-party Python libraries are not fingerprinted.
Connection, cliconf and terminal plugins are chosen by inventory at run time,
not by import, so they are outside the closure. A computed import cannot be
followed; it is listed with its file and line.
"""
from __future__ import annotations

import argparse
import ast
import copy
import difflib
import hashlib
import io
import json
import os
import re
import sys
import textwrap
import tokenize
from dataclasses import dataclass, field
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
OWN_TREE = REPO_ROOT / ".collections"
OWN_LINK = OWN_TREE / "ansible_collections" / "converg" / "verify"
TABLE = REPO_ROOT / "plugins" / "plugin_utils" / "vendor_fingerprints.json"
FILES = REPO_ROOT / "tests" / "unit" / "fixtures" / "vendor_fingerprints" / "files.json"
LEDGER = REPO_ROOT / "plugins" / "plugin_utils" / "vendor_reviewed_changes.json"

# Raise this when the normalized form changes; stored hashes are then stale.
NORMALIZER = 1
LEVELS = ("resource", "shared", "other_resources", "external")
# Equivalence needs these levels equal. The others are compared on their own.
DECIDING = ("resource", "shared")
EVIDENCE = ("lab_captures", "option_list_only", "fingerprint_only")
DOC_NAMES = frozenset({"DOCUMENTATION", "EXAMPLES", "RETURN"})
RESOURCE_KINDS = ("argspec", "config", "facts", "rm_templates")
# ansible-core's default NETWORK_GROUP_MODULES: a module with one of these prefixes
# falls back to the platform action plugin of its collection.
NETWORK_GROUPS = frozenset({
    "eos", "nxos", "ios", "iosxr", "junos", "enos", "ce", "vyos", "sros", "dellos9",
    "dellos10", "dellos6", "asa", "aruba", "aireos", "bigip", "ironware", "onyx",
    "netconf", "exos", "voss", "slxos",
})
_DYNAMIC = frozenset({"importlib.import_module", "import_module", "__import__"})


# Normalized hashing


def _strip_docstring(body: list) -> list:
    if (body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant)
            and isinstance(body[0].value.value, str)):
        return body[1:]
    return body


def _is_doc_assignment(node: ast.stmt) -> bool:
    return (isinstance(node, ast.Assign) and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name) and node.targets[0].id in DOC_NAMES
            and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str))


class _Mark(str):
    """Literal output text in the serializer, distinct from any string constant."""


_FIELDS: dict[type, tuple[str, ...]] = {}


def _canonical(node) -> str:
    """Serialize an AST the same way on every supported Python version.

    Fields that are None or empty are left out, because newer Pythons add
    fields (such as type_params) that older ones lack. Constant.kind records
    only the u prefix and is left out too.
    """
    out: list[str] = []
    append = out.append
    stack = [node]
    pop, push = stack.pop, stack.append
    while stack:
        item = pop()
        kind = type(item)
        if kind is _Mark:
            append(item)
        elif isinstance(item, ast.AST):
            fields = _FIELDS.get(kind)
            if fields is None:
                fields = _FIELDS[kind] = tuple(
                    name for name in kind._fields if name not in ("kind", "type_comment"))
            append("(" + kind.__name__)
            push(_CLOSE)
            for name in reversed(fields):
                value = getattr(item, name, None)
                if value is None or (type(value) is list and not value):
                    continue
                push(value)
                push(_Mark(" " + name + "="))
        elif kind is list:
            append("[")
            push(_END)
            for index in range(len(item) - 1, -1, -1):
                push(item[index])
                if index:
                    push(_COMMA)
        else:
            append(repr(item))
    return "".join(out)


_CLOSE, _END, _COMMA = _Mark(")"), _Mark("]"), _Mark(",")


def normalize(tree: ast.Module) -> ast.Module:
    """Remove docstrings and the module documentation strings, in place."""
    tree.body = [node for node in _strip_docstring(tree.body) if not _is_doc_assignment(node)]
    for node in ast.walk(tree):
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            node.body = _strip_docstring(node.body)
    return tree


def tree_hash(tree: ast.Module) -> str:
    """Hash a parsed file after normalize. The tree is changed."""
    return hashlib.sha256(_canonical(normalize(tree)).encode("utf-8")).hexdigest()


def normalized_hash(source: bytes) -> str:
    """Return the behavior hash of one Python source file.

    A file that does not parse is hashed as bytes, marked so it never equals a
    parsed hash.
    """
    try:
        return tree_hash(ast.parse(source))
    except (SyntaxError, ValueError):
        return "bytes:" + hashlib.sha256(source).hexdigest()


def _call_name(node) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        return node.value.id + "." + node.attr
    return ""


def import_events(tree: ast.Module) -> list[tuple]:
    """List the imports of one file: (kind, relative depth, module, names, line).

    A computed import whose target is not a string constant has no module.
    """
    events = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            events.extend(("import", 0, alias.name, (), node.lineno) for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            names = tuple(alias.name for alias in node.names)
            events.append(("from", node.level, node.module or "", names, node.lineno))
        elif isinstance(node, ast.Call) and _call_name(node.func) in _DYNAMIC:
            argument = node.args[0] if node.args else None
            constant = (argument.value if isinstance(argument, ast.Constant)
                        and isinstance(argument.value, str) else None)
            events.append(("dynamic", 0, constant, (), node.lineno))
    return events


EMPTY_MODULE = normalized_hash(b"")


def data_hash(value) -> str:
    """Hash parsed data, so YAML comments, order and layout drop out."""
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def level_digest(entries: dict) -> str:
    lines = sorted(f"{collection} {path} {digest}" for (collection, path), digest in entries.items())
    return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()


# Collections on disk


class Collections:
    """Find installed collections in the given roots, first root first."""

    def __init__(self, roots: list[Path]):
        self.roots = [Path(root) for root in roots]
        self._found: dict[str, Path | None] = {}
        self._runtime: dict[str, dict] = {}
        self._versions: dict[str, str | None] = {}
        self._sources: dict[tuple[str, str], tuple[str, list]] = {}

    def path(self, collection: str) -> Path | None:
        if collection not in self._found:
            namespace, name = collection.split(".")
            self._found[collection] = next(
                (root / "ansible_collections" / namespace / name for root in self.roots
                 if (root / "ansible_collections" / namespace / name).is_dir()), None)
        return self._found[collection]

    def version(self, collection: str) -> str | None:
        if collection not in self._versions:
            self._versions[collection] = self._read_version(collection)
        return self._versions[collection]

    def _read_version(self, collection: str) -> str | None:
        path = self.path(collection)
        if path is None:
            return None
        try:
            manifest = json.loads((path / "MANIFEST.json").read_text())
            return str(manifest["collection_info"]["version"])
        except (OSError, ValueError, KeyError, TypeError):
            return "unknown"

    def source(self, collection: str, path: str) -> tuple[str, list]:
        """Return the normalized hash and the import events of one file, read once."""
        key = (collection, path)
        if key not in self._sources:
            source = (self.path(collection) / path).read_bytes()
            try:
                tree = ast.parse(source)
            except (SyntaxError, ValueError):
                self._sources[key] = ("bytes:" + hashlib.sha256(source).hexdigest(), [])
            else:
                events = import_events(tree)
                self._sources[key] = (tree_hash(tree), events)
        return self._sources[key]

    def real_path(self, collection: str, path: str) -> str:
        """The path a link inside the collection points to, or the path itself."""
        root = self.path(collection).resolve()
        target = (self.path(collection) / path).resolve()
        return target.relative_to(root).as_posix() if target.is_relative_to(root) else path

    def runtime(self, collection: str) -> dict:
        if collection not in self._runtime:
            path = self.path(collection)
            data = None
            if path is not None and (path / "meta" / "runtime.yml").is_file():
                data = yaml.safe_load((path / "meta" / "runtime.yml").read_text())
            self._runtime[collection] = data if isinstance(data, dict) else {}
        return self._runtime[collection]


def search_paths(arguments: list[str] | None) -> list[Path]:
    """Return the roots to search: the arguments, else ANSIBLE_COLLECTIONS_PATH,
    else ~/.ansible/collections. The checkout's .collections tree comes last."""
    if arguments:
        roots = [Path(value) for value in arguments]
    else:
        configured = os.environ.get("ANSIBLE_COLLECTIONS_PATH", "")
        roots = [Path(value) for value in configured.split(os.pathsep) if value]
        roots = roots or [Path.home() / ".ansible" / "collections"]
    return roots + [OWN_TREE]


# The import closure of one action


@dataclass
class Fingerprint:
    action: str
    collection: str
    version: str | None
    files: dict = field(default_factory=dict)        # (collection, path) -> hash
    levels: dict = field(default_factory=dict)       # (collection, path) -> level
    versions: dict = field(default_factory=dict)     # collection -> version
    dynamic: list = field(default_factory=list)      # "collection path:line"

    def entries(self, level: str, collection: str | None = None) -> dict:
        return {key: value for key, value in self.files.items()
                if self.levels[key] == level and (collection is None or key[0] == collection)}

    def digest(self, level: str, collection: str | None = None) -> str:
        return level_digest(self.entries(level, collection))

    def external_collections(self) -> list[str]:
        return sorted({key[0] for key in self.files if self.levels[key] == "external"})


class Walker:
    """Follow the static imports of one action through collection source."""

    def __init__(self, collections: Collections, action: str):
        self.collections = collections
        self.action = action
        namespace, name, module = action.split(".")
        self.own = f"{namespace}.{name}"
        self.platform = name
        self.resource = module[len(name) + 1:] if module.startswith(name + "_") else None
        self.result = Fingerprint(action, self.own, collections.version(self.own))
        self.visited: set[str] = set()
        self.modules: dict[str, tuple[bool, bool]] = {}

    # Files and levels

    def _level(self, collection: str, path: str) -> str:
        if collection != self.own:
            return "external"
        parts = path.split("/")
        prefix = ["plugins", "module_utils", "network", self.platform]
        if parts[:4] == prefix and len(parts) > 5 and parts[4] in RESOURCE_KINDS:
            owner = parts[5].removesuffix(".py")
            if owner in ("__init__", "facts"):
                return "shared"
            return "resource" if owner == self.resource else "other_resources"
        return "shared"

    def _add(self, collection: str, path: str, digest: str, level: str | None = None) -> None:
        key = (collection, path)
        self.result.files[key] = digest
        self.result.levels[key] = level or self._level(collection, path)
        version = self.collections.version(collection)
        self.result.versions[collection] = version if version is not None else "absent"

    def _route(self, collection: str, kind: str, name: str, level: str | None = None):
        """Record one routing entry the loader consults, and return it."""
        routing = self.collections.runtime(collection).get("plugin_routing") or {}
        entry = (routing.get(kind) or {}).get(name)
        if self.collections.path(collection) is not None:
            self._add(collection, f"meta/runtime.yml:plugin_routing.{kind}.{name}",
                      data_hash(entry), level)
        return entry if isinstance(entry, dict) else None

    def _route_import(self, dotted: str) -> str:
        """Apply import_redirection, the way the collection loader does."""
        for _attempt in range(32):
            parts = dotted.split(".")
            collection = ".".join(parts[1:3])
            routes = self.collections.runtime(collection).get("import_redirection") or {}
            if self.collections.path(collection) is not None:
                self._add(collection, "meta/runtime.yml:import_redirection", data_hash(routes))
            for end in range(len(parts), 2, -1):
                route = routes.get(".".join(parts[:end]))
                if isinstance(route, dict) and route.get("redirect"):
                    dotted = route["redirect"] + "".join("." + part for part in parts[end:])
                    break
            else:
                return dotted
        return dotted

    # Imports

    def visit(self, dotted: str) -> tuple[bool, bool]:
        """Visit one ansible_collections module; return (is_package, exists)."""
        if not dotted.startswith("ansible_collections.") or dotted.count(".") < 2:
            return False, False
        if dotted not in self.modules:
            self._visit(dotted)
        return self.modules[dotted]

    def _visit(self, requested: str) -> None:
        dotted = self._route_import(requested)
        parts = dotted.split(".")
        collection = ".".join(parts[1:3])
        root = self.collections.path(collection)
        relative = "/".join(parts[3:])
        # Record the answer before reading the file, so an import cycle ends here.
        if root is None:
            self.modules[requested] = (False, False)
            self._add(collection, (relative or ".") + ":absent", "absent")
            return
        if len(parts) == 3:
            self.modules[requested] = (True, True)
            return
        # Ansible's collection loader gives a directory precedence over a .py file.
        package = (root / relative).is_dir()
        path = relative + "/__init__.py" if package else relative + ".py"
        exists = package or (root / path).is_file()
        self.modules[requested] = (package, exists)
        for end in range(4, len(parts)):
            self.visit(".".join(parts[:end]))
        if (root / path).is_file():
            self._file(collection, path, dotted, package=package)
        elif not package:
            self._add(collection, path + ":absent", "absent")

    def _file(self, collection: str, path: str, dotted: str, package: bool,
              level: str | None = None) -> None:
        key = f"{collection}/{path}"
        if key in self.visited:
            return
        self.visited.add(key)
        digest, events = self.collections.source(collection, path)
        # An empty package file imports like no file at all, so neither is recorded.
        if not (package and digest == EMPTY_MODULE):
            self._add(collection, path, digest, level)
        base = dotted.split(".") if package else dotted.split(".")[:-1]
        for kind, depth, module, names, line in events:
            if kind == "import":
                self.visit(module)
            elif kind == "from":
                if depth:
                    anchor = base[:len(base) - depth + 1]
                    module = ".".join(anchor + ([module] if module else []))
                is_package, exists = self.visit(module)
                if is_package and exists:
                    for name in names:
                        if name != "*":
                            self._maybe_submodule(module + "." + name)
            elif module:
                self.visit(module)
            else:
                self.result.dynamic.append(f"{collection} {path}:{line}")

    def _maybe_submodule(self, dotted: str) -> None:
        """Visit `from package import name` when name is a submodule, not a symbol."""
        parts = self._route_import(dotted).split(".")
        root = self.collections.path(".".join(parts[1:3]))
        if root is None:
            return
        relative = "/".join(parts[3:])
        if (root / relative).is_dir() or (root / (relative + ".py")).is_file():
            self.visit(dotted)

    # Plugins

    def _resolve(self, fqcn: str, kind: str, level: str | None = None):
        """Follow plugin routing redirects; return (fqcn, entry) or None when removed."""
        seen = set()
        while fqcn not in seen and len(seen) < 32:
            seen.add(fqcn)
            namespace, name, plugin = fqcn.split(".", 2)
            collection = f"{namespace}.{name}"
            entry = self._route(collection, kind, plugin,
                                level if collection == self.own else None)
            if entry and entry.get("tombstone"):
                return None
            if entry and entry.get("redirect"):
                fqcn = entry["redirect"]
                continue
            return fqcn, entry or {}
        return None

    def _plugin_file(self, fqcn: str, directory: str, resource: bool) -> bool:
        namespace, name, plugin = fqcn.split(".", 2)
        collection = f"{namespace}.{name}"
        root = self.collections.path(collection)
        path = f"plugins/{directory}/{plugin.replace('.', '/')}.py"
        if root is None or not (root / path).is_file():
            return False
        # A module is its own. An action plugin is the module's own only when it is
        # a separate file, not a link to the platform plugin every module shares.
        own_file = resource and collection == self.own and (
            directory == "modules" or not (root / path).is_symlink())
        # A linked plugin is recorded under the file it links to, so one change to the
        # platform plugin is one change, not one per module name.
        path = self.collections.real_path(collection, path)
        dotted = f"ansible_collections.{collection}.plugins.{directory}.{plugin}"
        for end in range(4, len(dotted.split("."))):
            self.visit(".".join(dotted.split(".")[:end]))
        self._file(collection, path, dotted, package=False, level="resource" if own_file else None)
        return True

    def walk(self) -> Fingerprint:
        if self.collections.path(self.own) is None:
            return self.result
        resolved = self._resolve(self.action, "modules", "resource")
        if resolved is None:
            return self.result
        module, entry = resolved
        self._plugin_file(module, "modules", resource=True)
        # The order ansible-core uses to choose the action plugin for a task.
        handler = entry.get("action_plugin")
        if handler:
            target = self._resolve(handler, "action")
            if target:
                self._plugin_file(target[0], "action", resource=True)
            return self.result
        target = self._resolve(self.action, "action", "resource")
        if target and self._plugin_file(target[0], "action", resource=True):
            return self.result
        prefix = self.action.split(".")[2].split("_")[0]
        if prefix in NETWORK_GROUPS:
            group = self._resolve(f"{self.own}.{prefix}", "action")
            if group:
                self._plugin_file(group[0], "action", resource=False)
        return self.result


def adapted_actions() -> list[str]:
    """Read converg's adapted actions from its own registry (never vendor code)."""
    OWN_LINK.parent.mkdir(parents=True, exist_ok=True)
    if not OWN_LINK.is_symlink():
        OWN_LINK.symlink_to(REPO_ROOT, target_is_directory=True)
    if str(OWN_TREE) not in sys.path:
        sys.path.insert(0, str(OWN_TREE))
    from ansible_collections.converg.verify.plugins.plugin_utils import adapters

    return sorted(adapters.supported_actions())


def measure(collections: Collections, actions: list[str]) -> dict[str, Fingerprint]:
    return {action: Walker(collections, action).walk() for action in actions}


def record_of(fp: Fingerprint) -> dict:
    """The JSON record of one action, with its per-file hashes."""
    files: dict = {level: {} for level in LEVELS}
    for (collection, path), digest in sorted(fp.files.items()):
        files[fp.levels[(collection, path)]][f"{collection} {path}"] = digest
    return {
        "collection": fp.collection,
        "version": fp.version,
        "digests": {level: fp.digest(level) for level in LEVELS},
        "external": {name: {"version": fp.versions[name],
                            "digest": fp.digest("external", name)}
                     for name in fp.external_collections()},
        "dynamic_imports": sorted(set(fp.dynamic)),
        "files": files,
    }


# The stored table


def _version_key(version: str) -> tuple:
    numbers = re.findall(r"\d+", version.split("-")[0].split("+")[0])
    return tuple(int(number) for number in numbers) + ((1,) if "-" not in version else (0,))


def nearest(versions: list[str], version: str) -> list[str]:
    """Measured versions ordered by nearness: the closest lower ones first."""
    target = _version_key(version)
    lower = sorted((item for item in versions if _version_key(item) <= target),
                   key=_version_key, reverse=True)
    higher = sorted((item for item in versions if _version_key(item) > target), key=_version_key)
    return lower + higher


def load(path: Path) -> dict:
    try:
        return json.loads(path.read_text())
    except FileNotFoundError:
        return {}


@dataclass
class Verdict:
    action: str
    collection: str
    version: str | None
    status: str                    # measured, equivalent, reviewed, changed or absent
    against: str | None = None
    levels: list = field(default_factory=list)     # levels that differ
    files: list = field(default_factory=list)      # files that differ, when known
    notes: list = field(default_factory=list)
    reviewed: list = field(default_factory=list)   # differing files the ledger covers


def _file_diff(files: dict, collection: str, version: str, action: str, levels: tuple,
               fp: Fingerprint) -> list[str]:
    """Name the files that differ, from the per-file fixture when it holds the version."""
    stored = (files.get(collection) or {}).get(version) or {}
    reached = stored.get("actions", {}).get(action)
    if reached is None:
        return []
    old = {f"{collection} {path}": stored["hashes"][path]
           for level in levels for path in reached.get(level, ())}
    new = {f"{key[0]} {key[1]}": digest for key, digest in fp.files.items()
           if fp.levels[key] in levels and key[0] == collection}
    return sorted(name for name in old.keys() | new.keys() if old.get(name) != new.get(name))


def _external(table: dict, files: dict, fp: Fingerprint, own: str) -> tuple[list, list, list]:
    """Judge each external collection the action reaches against that collection's records.

    An external record keeps, per action, every digest measured for it. The digest
    covers only the files this action reaches, so one record serves each version of
    the action's own collection that reaches the same files.
    """
    changed, equal_to, named = [], [], []
    recorded = table.get("collections", {})
    present, absent = _recorded_external(table, fp, own)
    for name in fp.external_collections():
        version = fp.versions[name]
        if version == "absent":
            if name not in absent:
                changed.append(f"{name} is not installed")
            continue
        digest = fp.digest("external", name)
        records = recorded.get(name) or {}
        measured = {item: data.get("reached_by", {}).get(fp.action, [])
                    for item, data in records.items()}
        measured = {item: value for item, value in measured.items() if value}
        if digest in measured.get(version, ()):
            continue
        candidates = nearest(list(measured), version)
        same = [item for item in candidates if digest in measured[item]]
        if version not in measured and same:
            equal_to.append(f"{name} {version} equal to {same[0]}")
            continue
        against = version if version in measured else (candidates[0] if candidates else None)
        changed.append(f"{name} {version}" + (f" vs {against}" if against else " not recorded"))
        if against:
            named.extend(_file_diff(files, name, against, fp.action, ("external",), fp))
    for name in sorted((present | absent) - set(fp.external_collections())):
        changed.append(f"{name} no longer reached")
    return changed, equal_to, named


def _recorded_external(table: dict, fp: Fingerprint, own: str) -> tuple[set, set]:
    """The external collections one own record reached, present and absent."""
    record = ((table.get("collections", {}).get(fp.collection) or {})
              .get(own) or {}).get("actions", {}).get(fp.action)
    if not record:
        return set(), set()
    return set(record.get("external", [])), set(record.get("absent", []))


def judge(table: dict, files: dict, fp: Fingerprint) -> Verdict:
    verdict = Verdict(fp.action, fp.collection, fp.version, "measured")
    if fp.version is None:
        verdict.status = "absent"
        return verdict
    records = table.get("collections", {}).get(fp.collection) or {}
    measured = {version: data["actions"][fp.action] for version, data in records.items()
                if fp.action in data.get("actions", {})}
    if not measured:
        verdict.status = "changed"
        verdict.notes.append("no record for this action")
        return verdict
    digests = {level: fp.digest(level) for level in LEVELS if level != "external"}
    if fp.version in measured:
        stored = measured[fp.version]
        verdict.against = fp.version
        verdict.levels = [level for level in digests if stored[level] != digests[level]]
    else:
        order = nearest(list(measured), fp.version)
        same = [version for version in order
                if all(measured[version][level] == digests[level] for level in DECIDING)]
        verdict.against = same[0] if same else order[0]
        stored = measured[verdict.against]
        verdict.levels = [level for level in DECIDING if stored[level] != digests[level]]
        verdict.status = "equivalent"
        if stored["other_resources"] != digests["other_resources"]:
            verdict.notes.append("other resources differ")
    if verdict.levels:
        verdict.status = "changed"
        verdict.files = _file_diff(files, fp.collection, verdict.against, fp.action,
                                   tuple(verdict.levels), fp)
    changed, equal_to, named = _external(table, files, fp, verdict.against)
    if changed:
        verdict.status = "changed"
        verdict.levels.append("external")
        verdict.notes.extend(changed)
        verdict.files.extend(named)
    elif equal_to and verdict.status == "measured":
        verdict.status = "equivalent"
    verdict.notes.extend(equal_to)
    return verdict


# Judging against the lab evidence


class Ledger:
    """Reviewed changes: each final record links two normalized hashes of one file.

    A record says the change was read and found unable to alter the commands a
    module sends or the result fields converg reads. A link works in both
    directions, so a chain of records joins any two versions it connects. A
    record has status `draft` or `final`; a `draft` record is never used.
    """

    FIELDS = ("collection", "path", "before", "after", "effect", "reason", "reviewed",
              "status")

    def __init__(self, data: dict):
        self.links: dict[tuple[str, str], dict[str, set[str]]] = {}
        self.drafts = 0
        seen = set()
        for number, item in enumerate(data.get("changes", []), start=1):
            problem = self._problem(item)
            if problem:
                raise SystemExit(f"reviewed change {number}: {problem}")
            key = (item["collection"], item["path"], item["before"], item["after"])
            if key in seen:
                raise SystemExit(f"reviewed change {number}: the same change is recorded twice")
            seen.add(key)
            if item["status"] == "draft":
                self.drafts += 1
                continue
            graph = self.links.setdefault((item["collection"], item["path"]), {})
            graph.setdefault(item["before"], set()).add(item["after"])
            graph.setdefault(item["after"], set()).add(item["before"])

    @classmethod
    def _problem(cls, item) -> str | None:
        if not isinstance(item, dict) or set(item) - set(cls.FIELDS) - {"versions"}:
            return "unknown fields"
        if any(not isinstance(item.get(name), str) or not item[name].strip()
               for name in cls.FIELDS):
            return "every field needs text"
        if item["effect"] != "none":
            return f"effect {item['effect']!r} is not 'none'"
        if item["before"] == item["after"]:
            return "before and after are the same hash"
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", item["reviewed"]):
            return "reviewed is not a date"
        if item["status"] not in ("draft", "final"):
            return f"status {item['status']!r} is not 'draft' or 'final'"
        return None

    def covers(self, collection: str, path: str, old: str, new: str) -> bool:
        graph = self.links.get((collection, path), {})
        seen, pending = {old}, [old]
        while pending:
            node = pending.pop()
            if node == new:
                return True
            for item in graph.get(node, ()):
                if item not in seen:
                    seen.add(item)
                    pending.append(item)
        return False


def lab_versions(table: dict, collection: str, action: str, key: str = "actions") -> list[str]:
    records = table.get("collections", {}).get(collection) or {}
    return [version for version, data in records.items()
            if data.get("evidence") == "lab_captures" and action in data.get(key, {})]


def _differences(files: dict, collection: str, version: str, action: str, levels: tuple,
                 fp: Fingerprint) -> dict | None:
    """Each file of the levels whose hash differs from a stored version.

    Returns path -> (old hash, new hash, level), with "absent" for a missing side.
    """
    stored = (files.get(collection) or {}).get(version) or {}
    reached = stored.get("actions", {}).get(action)
    if reached is None:
        return None
    old = {path: (stored["hashes"][path], level)
           for level in levels for path in reached.get(level, ())}
    new = {path: (digest, fp.levels[(name, path)]) for (name, path), digest in fp.files.items()
           if name == collection and fp.levels[(name, path)] in levels}
    result = {}
    for path in sorted(old.keys() | new.keys()):
        before, after = old.get(path, ("absent", None)), new.get(path, ("absent", None))
        if before[0] != after[0]:
            result[path] = (before[0], after[0], after[1] or before[1])
    return result


def _review(ledger: Ledger, collection: str, differences: dict) -> tuple[list, list]:
    """Split differing files into those the ledger covers and those it does not."""
    covered, open_ = [], []
    for path, (old, new, level) in differences.items():
        (covered if ledger.covers(collection, path, old, new) else open_).append(
            (f"{collection} {path}", level))
    return covered, open_


def judge_lab(table: dict, files: dict, ledger: Ledger, fp: Fingerprint) -> Verdict:
    """Judge one action against the nearest lab_captures version of its collection.

    measured: the installed version is a lab version and matches it. equivalent: the
    resource and shared files equal a lab version's. reviewed: every differing file
    has a final ledger record. changed: at least one differing file has none. A
    collection with no lab version is judged against the table as a whole.
    """
    verdict = judge(table, files, fp)
    if verdict.status == "absent":
        return verdict
    records = table.get("collections", {}).get(fp.collection) or {}
    own = records.get(fp.version, {}).get("actions", {}).get(fp.action)
    if own is not None and verdict.against == fp.version and any(
            level != "external" for level in verdict.levels):
        verdict.notes.insert(0, f"differs from its own {fp.version} record")
        return verdict
    labs = nearest(lab_versions(table, fp.collection, fp.action), fp.version)
    if not labs:
        evidence = records.get(verdict.against or "", {}).get("evidence", "no evidence")
        verdict.notes.append(f"no lab_captures version; {evidence}")
        return verdict
    result = Verdict(fp.action, fp.collection, fp.version, "measured")
    digests = {level: fp.digest(level) for level in ("resource", "shared", "other_resources")}
    equal = [lab for lab in labs
             if all(records[lab]["actions"][fp.action][level] == digests[level]
                    for level in DECIDING)]
    if equal:
        result.against = equal[0]
        if result.against != fp.version:
            result.status = "equivalent"
    else:
        best = None
        for lab in labs:
            differences = _differences(files, fp.collection, lab, fp.action, DECIDING, fp)
            if differences is None:
                continue
            covered, open_ = _review(ledger, fp.collection, differences)
            if best is None or (best[2] and not open_):
                best = (lab, covered, open_)
            if not open_:
                break
        if best is None:
            result.against, result.status = labs[0], "changed"
            result.notes.append(f"no per-file record for {labs[0]}")
        else:
            result.against = best[0]
            result.reviewed = [name for name, _level in best[1]]
            result.files = [name for name, _level in best[2]]
            result.levels = [level for level in DECIDING if any(item == level for _n, item in best[2])]
            result.status = "changed" if result.files else "reviewed"
    if records[result.against]["actions"][fp.action]["other_resources"] != digests["other_resources"]:
        result.notes.append("other resources differ")
    _external_lab(table, files, ledger, fp, result)
    return result


def _external_lab(table: dict, files: dict, ledger: Ledger, fp: Fingerprint,
                  result: Verdict) -> None:
    recorded = table.get("collections", {})
    present, absent = _recorded_external(table, fp, result.against)
    changed, reviewed, equal_other = False, False, False
    for name in fp.external_collections():
        version = fp.versions[name]
        if version == "absent":
            if name not in absent:
                changed = True
                result.notes.append(f"{name} is not installed")
            continue
        digest = fp.digest("external", name)
        records = recorded.get(name) or {}
        labs = nearest(lab_versions(table, name, fp.action, "reached_by"), version)
        pool = labs or list(records)
        same = [item for item in pool if digest in records[item].get("reached_by", {})
                .get(fp.action, [])]
        if same:
            if same[0] != version:
                equal_other = True
                result.notes.append(f"{name} {version} equal to {same[0]}")
            continue
        against = labs[0] if labs else None
        differences = (_differences(files, name, against, fp.action, ("external",), fp)
                       if against else None)
        if differences is None:
            changed = True
            result.notes.append(f"{name} {version} has no lab record to compare with")
            continue
        covered, open_ = _review(ledger, name, differences)
        result.reviewed.extend(item for item, _level in covered)
        if open_:
            changed = True
            result.files.extend(item for item, _level in open_)
            result.notes.append(f"{name} {version} vs {against}")
        else:
            reviewed = True
            result.notes.append(f"{name} {version} reviewed against {against}")
    for name in sorted((present | absent) - set(fp.external_collections())):
        changed = True
        result.notes.append(f"{name} no longer reached")
    if changed:
        result.status = "changed"
        result.levels.append("external")
    elif reviewed and result.status in ("measured", "equivalent"):
        result.status = "reviewed"
    elif equal_other and result.status == "measured":
        result.status = "equivalent"


def compare(table: dict, files: dict, prints: dict[str, Fingerprint],
            ledger: Ledger | None = None) -> list[Verdict]:
    """Judge every action: against the lab evidence with a ledger, else against the table."""
    if table.get("normalizer") != NORMALIZER:
        raise SystemExit(f"the table was made with normalizer {table.get('normalizer')}, "
                         f"this tool uses {NORMALIZER}; record it again")
    if ledger is None:
        return [judge(table, files, prints[action]) for action in sorted(prints)]
    return [judge_lab(table, files, ledger, prints[action]) for action in sorted(prints)]


def _file_lines(names: list[str]) -> list[str]:
    lines = [f"      {name}" for name in names[:8]]
    if len(names) > 8:
        lines.append(f"      and {len(names) - 8} more files")
    return lines


def _evidence(table: dict, collection: str, version: str) -> str:
    record = (table.get("collections", {}).get(collection) or {}).get(version)
    return f"in the table ({record['evidence']})" if record else "not in the table"


def summary(verdicts: list[Verdict], table: dict, prints: dict[str, Fingerprint]) -> str:
    """Name what differs from the nearest measured or lab version, or the equivalence.

    A file of an external collection is listed once, under that collection, not
    under every action that reaches it. Only files without a reviewed record are
    listed.
    """
    lines = []
    own = {verdict.collection for verdict in verdicts}
    reached = sorted({(name, fp.versions[name]) for fp in prints.values()
                      for name in fp.external_collections() if name not in own})
    for name, version in reached:
        if version == "absent":
            lines.append(f"{name}: not installed")
            continue
        equal = sorted({note.rsplit(" ", 1)[1] for verdict in verdicts for note in verdict.notes
                        if note.startswith(f"{name} {version} equal to ")})
        extra = f"; files equal to {', '.join(equal)}" if equal else ""
        lines.append(f"{name} {version}: {_evidence(table, name, version)}{extra}")
        lines.extend(_file_lines(sorted({item for verdict in verdicts for item in verdict.files
                                         if item.startswith(name + " ")})))
    by_collection: dict[str, list[Verdict]] = {}
    for verdict in verdicts:
        by_collection.setdefault(verdict.collection, []).append(verdict)
    for collection, group in sorted(by_collection.items()):
        installed = [item for item in group if item.status != "absent"]
        if not installed:
            continue
        version = installed[0].version
        lines.append(f"{collection} {version}: {_evidence(table, collection, version)}")
        if all(item.status == "equivalent" for item in installed):
            against = sorted({item.against for item in installed})
            lines.append(f"  all adapted {collection} modules are equivalent to "
                         f"{', '.join(against)}")
            continue
        for item in installed:
            if item.status == "measured":
                continue
            detail = ", ".join(item.levels) if item.levels else ""
            if item.reviewed:
                count = len(item.reviewed)
                detail += ("; " if detail else "") + f"{count} reviewed change" + "s" * (count != 1)
            # An external equality is stated once, in that collection's line above.
            note = "; ".join(note for note in item.notes if " equal to " not in note)
            against = f" vs {item.against}" if item.against else ""
            text = f"  {item.status:<10} {item.action}{against}"
            text += f": {detail}" if detail else ""
            text += f" ({note})" if note else ""
            lines.append(text)
            lines.extend(_file_lines([name for name in item.files
                                      if name.startswith(collection + " ")
                                      or name.split(" ")[0] in own]))
    counts = {status: sum(item.status == status for item in verdicts)
              for status in ("measured", "equivalent", "reviewed", "changed", "absent")}
    lines.append(f"{counts['measured']} measured, {counts['equivalent']} equivalent, "
                 f"{counts['reviewed']} reviewed, {counts['changed']} changed, "
                 f"{counts['absent']} not installed")
    return "\n".join(lines)


# The reviewer's diff

DIFF_LEVELS = ("resource", "shared", "external")


def _reached(fp: Fingerprint, collection: str | None = None) -> dict:
    return {key: digest for key, digest in fp.files.items()
            if fp.levels[key] in DIFF_LEVELS and (collection is None or key[0] == collection)}


def _stored_reached(files: dict, collection: str, version: str, action: str) -> dict:
    stored = (files.get(collection) or {}).get(version) or {}
    reached = stored.get("actions", {}).get(action, {})
    return {(collection, path): stored["hashes"][path]
            for level in DIFF_LEVELS for path in reached.get(level, ())}


def distinct_changes(old: dict[str, dict], new: dict[str, dict]) -> dict[tuple, list[str]]:
    """Group the differing files of every action: (collection, path, old, new) -> actions."""
    changes: dict[tuple, list[str]] = {}
    for action in sorted(old.keys() | new.keys()):
        before, after = old.get(action, {}), new.get(action, {})
        for key in sorted(before.keys() | after.keys()):
            if before.get(key) != after.get(key):
                change = (*key, before.get(key, "absent"), after.get(key, "absent"))
                changes.setdefault(change, []).append(action)
    return changes


def _documentation_spans(tree: ast.Module, lines: list[str]) -> list[tuple[tuple[int, int], tuple[int, int]]]:
    """The (start, end) positions of the docstrings and module documentation strings the hash ignores.

    Positions are (line, character column), as tokens give them; the tree counts columns in UTF-8 bytes.
    """
    nodes = [node for node in tree.body if _is_doc_assignment(node)]
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = node.body
            if body and _strip_docstring(body) is not body:
                nodes.append(body[0])

    def column(line, offset):
        text = lines[line - 1] if 0 < line <= len(lines) else ""
        return len(text.encode("utf-8")[:offset].decode("utf-8", errors="ignore"))
    return [((node.lineno, column(node.lineno, node.col_offset)),
             (node.end_lineno, column(node.end_lineno, node.end_col_offset))) for node in nodes]


def _split_lines(text: str) -> list[str]:
    """Split as the tokenizer counts lines, so line numbers agree with token positions."""
    lines = re.split(r"\r\n|\r|\n", text)
    return lines[:-1] if lines and lines[-1] == "" else lines


# The last line shown for a file hashed as bytes that does not end with a newline. Its backslash is
# single, and every backslash of the file shows doubled, so no line of a file shows the same.
NO_FINAL_NEWLINE = "\\ no newline at end of file"


def _byte_lines(data: bytes) -> list[str]:
    """Every line of a file hashed as bytes, shown so that two different files never show the same.

    A byte that is not UTF-8 shows as its escape (`\\xe9`), a backslash shows doubled, and a
    carriage return shows as `\\r`. Lines end only at a newline byte, and a file without a final
    newline gets NO_FINAL_NEWLINE as its last line.
    """
    shown = []
    for char in data.decode("utf-8", errors="surrogateescape"):
        if "\udc80" <= char <= "\udcff":
            shown.append(f"\\x{ord(char) - 0xDC00:02x}")
        else:
            shown.append({"\\": "\\\\", "\r": "\\r"}.get(char, char))
    lines = "".join(shown).split("\n")
    if lines[-1] == "":
        return lines[:-1]
    return [*lines, NO_FINAL_NEWLINE]


def readable(collections: Collections | None, collection: str, path: str) -> list[str] | None:
    """The text a reviewer reads: source lines, or the parsed routing entry.

    Python files are shown as their own complete source lines without the
    documentation strings, docstrings, comment lines and blank lines the hash
    ignores, so the diff shows code as the vendor wrote it. Comment and blank
    lines are found from Python tokens, so a line inside a string is always
    shown. A line is hidden only when no code token outside a documentation
    string reaches it, so code sharing a line with one is shown. A Python file
    is decoded with the source encoding Python detects for it. A file that does
    not parse is hashed as bytes, so every line is shown, with each byte that is
    not UTF-8 as its escape, each backslash doubled, each carriage return as its
    escape, and a last line when the file has no final newline (see _byte_lines).
    None when no source is on disk.
    """
    if collections is None or collections.path(collection) is None:
        return None
    if path.endswith(":absent"):
        return []
    if path.startswith("meta/runtime.yml:"):
        runtime = collections.runtime(collection)
        key = path.split(":", 1)[1]
        if key == "import_redirection":
            value = runtime.get("import_redirection") or {}
        else:
            _routing, kind, name = key.split(".", 2)
            value = ((runtime.get("plugin_routing") or {}).get(kind) or {}).get(name)
        return json.dumps(value, indent=1, sort_keys=True).splitlines()
    source = collections.path(collection) / path
    if not source.is_file():
        return []
    data = source.read_bytes()
    try:
        tree = ast.parse(data)
    except (SyntaxError, ValueError):
        return _byte_lines(data)
    try:
        lines = _split_lines(data.decode(tokenize.detect_encoding(io.BytesIO(data).readline)[0]))
    except (SyntaxError, LookupError, UnicodeDecodeError):
        return _byte_lines(data)
    code = _code_lines(data, _documentation_spans(tree, lines))
    if code is None:
        return lines
    return [line for number, line in enumerate(lines, start=1) if number in code]


_LAYOUT_TOKENS = frozenset({tokenize.COMMENT, tokenize.NL, tokenize.NEWLINE, tokenize.INDENT,
                            tokenize.DEDENT, tokenize.ENCODING, tokenize.ENDMARKER})


def _code_lines(data: bytes, ignored=()) -> set[int] | None:
    """The line numbers a code token reaches, a string's inner lines included.

    A line holding only a comment, or nothing, is not among them. Tokens inside an
    `ignored` (start, end) span count as no code.
    None when the source cannot be read as tokens.
    """
    lines: set[int] = set()
    try:
        for token in tokenize.tokenize(io.BytesIO(data).readline):
            if token.type in _LAYOUT_TOKENS:
                continue
            if any(start <= token.start and token.end <= end for start, end in ignored):
                continue
            lines.update(range(token.start[0], token.end[0] + 1))
    except (tokenize.TokenError, SyntaxError, ValueError):
        return None
    return lines


def diff_report(changes: dict[tuple, list[str]], old: Collections | None, new: Collections,
                old_label: str, limit: int) -> str:
    lines = []
    for (collection, path, before, after), actions in sorted(changes.items()):
        old_version = (old.version(collection) if old else old_label) or "absent"
        new_version = new.version(collection) or "absent"
        lines.append(f"== {collection} {path}")
        lines.append(f"   {old_version} {before[:12]} -> {new_version} {after[:12]}")
        old_text, new_text = readable(old, collection, path), readable(new, collection, path)
        if old_text is None:
            lines.append(f"   no source on disk for {old_label}; the table holds hashes only")
        else:
            body = list(difflib.unified_diff(old_text, new_text or [], lineterm="", n=2))[2:]
            # Whole lines are diffed; only the number of lines shown is limited.
            lines.extend("   " + line for line in body[:limit])
            if len(body) > limit:
                lines.append(f"   and {len(body) - limit} more diff lines; raise --lines to see them")
            if not body:
                lines.append("   the lines this report shows do not differ")
        lines.extend(textwrap.wrap(f"reached by {len(actions)}: " + ", ".join(actions), width=96,
                                   initial_indent="   ", subsequent_indent="     "))
    lines.append(f"{len(changes)} distinct changed files at the resource, shared and external "
                 "levels; files of other resources are not listed")
    return "\n".join(lines)


def missing_records(table: dict, actions: list[str]) -> list[str]:
    """Adapted actions with neither a fingerprint record nor a stated reason."""
    recorded = {action for versions in table.get("collections", {}).values()
                for data in versions.values() for action in data.get("actions", {})}
    return sorted(set(actions) - recorded - set(table.get("unmeasured", {})))


def record(table: dict, files: dict, prints: dict[str, Fingerprint], evidence: dict,
           replace: set[tuple[str, str]] = frozenset()) -> None:
    """Add each installed collection version, with its evidence level, to both stores.

    A version already recorded with lab_captures evidence is never changed: when the installed
    content differs from it, record refuses and changes nothing. A version named in `replace`
    gets a new record with the evidence level given for its collection, and its old record is
    kept under `replaced` in the table, its file hashes under a "VERSION replaced N" key.
    An --evidence level that differs from a recorded version's level is refused the same way.
    """
    work_table, work_files = copy.deepcopy(table), copy.deepcopy(files)
    _record(work_table, work_files, prints, evidence, set(replace))
    problems = _lab_changes(table, files, work_table, work_files, set(replace))
    problems += _evidence_changes(table, prints, evidence, set(replace))
    if problems:
        raise SystemExit("\n".join(problems))
    table.clear()
    table.update(work_table)
    files.clear()
    files.update(work_files)


def _installed_versions(prints: dict[str, Fingerprint]) -> set[tuple[str, str]]:
    found = set()
    for fp in prints.values():
        if fp.version is not None:
            found.add((fp.collection, fp.version))
        found.update((name, version) for name, version in fp.versions.items()
                     if name != fp.collection and version not in (None, "absent"))
    return found


def _replace_version(table: dict, files: dict, collection: str, version: str, evidence: dict,
                     installed: set) -> None:
    """Move a version's record aside so the run records it again from nothing."""
    entry = (table.get("collections", {}).get(collection) or {}).get(version)
    if entry is None:
        raise SystemExit(f"--replace {collection}={version}: the table holds no such version")
    if (collection, version) not in installed:
        raise SystemExit(f"--replace {collection}={version}: that version is not installed")
    if evidence.get(collection) not in EVIDENCE:
        raise SystemExit(f"--replace {collection}={version} needs --evidence {collection}=LEVEL")
    kept = entry.get("replaced", [])
    old = {key: value for key, value in entry.items() if key != "replaced"}
    stored = files.get(collection) or {}
    if version in stored:
        key = f"{version} replaced {len(kept) + 1}"
        stored[key] = stored.pop(version)
        old["files"] = key
    fresh = {"evidence": evidence[collection], "replaced": [*kept, old]}
    if "actions" in old:
        fresh["actions"] = {}
    table["collections"][collection][version] = fresh


def _lab_changes(table: dict, files: dict, work_table: dict, work_files: dict, replace: set) -> list[str]:
    """Each change the run would make to a version that holds lab_captures evidence."""
    problems = []
    for collection, versions in sorted(table.get("collections", {}).items()):
        for version, old in sorted(versions.items()):
            if old.get("evidence") != "lab_captures" or (collection, version) in replace:
                continue
            new = work_table["collections"][collection][version]
            changes = []
            for key in ("actions", "reached_by"):
                before, after = old.get(key) or {}, new.get(key) or {}
                for action in sorted(before.keys() | after.keys()):
                    if before.get(action) == after.get(action):
                        continue
                    if key == "reached_by":
                        changes.append(f"{action} at the external level")
                    elif action not in before:
                        changes.append(f"{action}, which it does not hold")
                    else:
                        levels = [level for level in (*LEVELS, "absent")
                                  if before[action].get(level) != after[action].get(level)]
                        changes.append(f"{action} at the {', '.join(levels)} level")
            if not changes and (files.get(collection) or {}).get(version) != (
                    work_files.get(collection) or {}).get(version):
                changes.append("its stored file hashes")
            problems.extend(
                f"refused: {collection} {version} holds lab_captures evidence, and record would change "
                f"{change}. A lab record is never changed. To record a new evidence basis for this "
                f"version, run record --replace {collection}={version} --evidence {collection}=LEVEL; "
                "the old record is kept." for change in changes)
    return problems


def _evidence_changes(table: dict, prints: dict[str, Fingerprint], evidence: dict, replace: set) -> list[str]:
    """Each --evidence level that differs from the level of an installed version the table holds."""
    problems = []
    for collection, version in sorted(_installed_versions(prints)):
        old = (table.get("collections", {}).get(collection) or {}).get(version)
        level = evidence.get(collection)
        if old is None or level is None or level == old.get("evidence") or (collection, version) in replace:
            continue
        problems.append(
            f"refused: {collection} {version} is recorded with {old.get('evidence')} evidence; "
            f"--evidence {collection}={level} does not change it. To record a new evidence basis, "
            f"run record --replace {collection}={version} --evidence {collection}={level}.")
    return problems


def _record(table: dict, files: dict, prints: dict[str, Fingerprint], evidence: dict, replace: set) -> None:
    table["schema"] = 1
    table["normalizer"] = NORMALIZER
    stored = table.setdefault("collections", {})
    installed = _installed_versions(prints)
    for collection, version in sorted(replace):
        _replace_version(table, files, collection, version, evidence, installed)
    for fp in prints.values():
        if fp.version is None:
            continue
        data = record_of(fp)
        own = stored.setdefault(fp.collection, {}).setdefault(
            fp.version, {"evidence": evidence.get(fp.collection), "actions": {}})
        own["actions"][fp.action] = {
            **{level: data["digests"][level] for level in LEVELS if level != "external"},
            "external": sorted(name for name, item in data["external"].items()
                               if item["version"] != "absent"),
            "absent": sorted(name for name, item in data["external"].items()
                             if item["version"] == "absent"),
        }
        _store_files(files, fp, fp.collection, ("resource", "shared", "other_resources"))
        for name, item in data["external"].items():
            if item["version"] == "absent":
                continue
            other = stored.setdefault(name, {}).setdefault(
                item["version"], {"evidence": evidence.get(name)})
            digests = other.setdefault("reached_by", {}).setdefault(fp.action, [])
            if item["digest"] not in digests:
                digests.append(item["digest"])
                digests.sort()
            _store_files(files, fp, name, ("external",))
    for collection, versions in stored.items():
        for version, data in versions.items():
            if data.get("evidence") not in EVIDENCE:
                raise SystemExit(f"{collection} {version} needs --evidence {collection}=LEVEL")
    table["collections"] = {
        name: dict(sorted(versions.items(), key=lambda item: _version_key(item[0])))
        for name, versions in sorted(stored.items())}


def _store_files(files: dict, fp: Fingerprint, collection: str, levels: tuple) -> None:
    """Keep one collection version's file hashes and the paths each action reaches."""
    version = fp.versions.get(collection, fp.version)
    stored = files.setdefault(collection, {}).setdefault(version, {"hashes": {}, "actions": {}})
    reached = stored["actions"].setdefault(fp.action, {})
    for (name, path), digest in fp.files.items():
        level = fp.levels[(name, path)]
        if name == collection and level in levels:
            stored["hashes"][path] = digest
            paths = reached.setdefault(level, [])
            if path not in paths:
                paths.append(path)
                paths.sort()


def pack_files(files: dict) -> dict:
    """Write each action's paths as positions in the sorted hash list, to keep it small."""
    packed: dict = {}
    for collection, versions in files.items():
        for version, stored in versions.items():
            order = sorted(stored["hashes"])
            index = {path: number for number, path in enumerate(order)}
            packed.setdefault(collection, {})[version] = {
                "hashes": [[path, stored["hashes"][path]] for path in order],
                "actions": {action: {level: [index[path] for path in paths]
                                     for level, paths in levels.items()}
                            for action, levels in stored["actions"].items()}}
    return packed


def unpack_files(packed: dict) -> dict:
    files: dict = {}
    for collection, versions in packed.items():
        for version, stored in versions.items():
            order = [path for path, _digest in stored["hashes"]]
            files.setdefault(collection, {})[version] = {
                "hashes": dict(stored["hashes"]),
                "actions": {action: {level: [order[number] for number in numbers]
                                     for level, numbers in levels.items()}
                            for action, levels in stored["actions"].items()}}
    return files


def write(path: Path, data: dict, indent: int | None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=indent, sort_keys=True) + "\n")


def main(arguments: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("command", choices=("measure", "compare", "record", "diff"))
    parser.add_argument("--path", action="append", help="a collections root; repeat for more")
    parser.add_argument("--table", type=Path, default=TABLE)
    parser.add_argument("--files", type=Path, default=FILES)
    parser.add_argument("--ledger", type=Path, default=LEDGER)
    parser.add_argument("--against-table", action="store_true",
                        help="compare: judge against every table version, not the lab versions")
    parser.add_argument("--evidence", action="append", default=[],
                        help="record: COLLECTION=LEVEL for a version new to the table")
    parser.add_argument("--replace", action="append", default=[],
                        help="record: COLLECTION=VERSION to record again with a new evidence basis, "
                             "keeping the old record")
    parser.add_argument("--old", action="append", help="diff: an older collections root")
    parser.add_argument("--old-version", help="diff: COLLECTION=VERSION from the table instead")
    parser.add_argument("--lines", type=int, default=40, help="diff: lines shown per file")
    options = parser.parse_args(arguments)
    collections = Collections(search_paths(options.path))
    actions = adapted_actions()
    prints = measure(collections, actions)
    if options.command == "measure":
        print(json.dumps({action: record_of(item) for action, item in prints.items()},
                         indent=1, sort_keys=True))
        return 0
    table, files = load(options.table), unpack_files(load(options.files))
    if options.command == "record":
        record(table, files, prints, dict(item.split("=", 1) for item in options.evidence),
               {tuple(item.split("=", 1)) for item in options.replace})
        write(options.table, table, indent=1)
        write(options.files, pack_files(files), indent=None)
        return 0
    if options.command == "diff":
        if bool(options.old) == bool(options.old_version):
            parser.error("diff needs --old DIR or --old-version COLLECTION=VERSION")
        if options.old:
            old = Collections(search_paths(options.old))
            before = {action: _reached(item) for action, item in measure(old, actions).items()}
            after = {action: _reached(item) for action, item in prints.items()}
            label = "the old roots"
        else:
            collection, version = options.old_version.split("=", 1)
            old = None
            before = {action: _stored_reached(files, collection, version, action)
                      for action in actions}
            after = {action: _reached(item, collection) for action, item in prints.items()}
            label = f"{collection} {version}"
        print(diff_report(distinct_changes(before, after), old, collections, label, options.lines))
        return 0
    ledger = None if options.against_table else Ledger(load(options.ledger))
    verdicts = compare(table, files, prints, ledger)
    print(summary(verdicts, table, prints))
    if ledger is not None and ledger.drafts:
        print(f"{ledger.drafts} draft records in the reviewed changes are not counted")
    return 1 if any(item.status == "changed" for item in verdicts) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
