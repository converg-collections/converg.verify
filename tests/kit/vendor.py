"""Installed vendor source pins, including each adapter's config dependencies."""

import ast
import importlib.util
import json
from functools import cache
from pathlib import Path

from scripts.kit_snapshot import digest


def vendor_snapshot():
    from ansible_collections.converg.verify.plugins.plugin_utils import bindings

    roots = {}
    for collection in ("cisco.ios", "arista.eos", "kubernetes.core"):
        spec = importlib.util.find_spec("ansible_collections." + collection)
        if spec is None or not spec.submodule_search_locations:
            raise RuntimeError(f"required vendor collection is missing: {collection}")
        root = Path(next(iter(spec.submodule_search_locations)))
        manifest = json.loads((root / "MANIFEST.json").read_text())
        roots[collection] = root, manifest["collection_info"]["version"]
    result = {
        "collections": {name: version for name, (_, version) in roots.items()},
        "bindings": [],
        "files": {},
    }
    for binding in bindings.declared():
        dependencies = set()
        for action in binding.adapters:
            collection = ".".join(action.split(".")[:2])
            if collection not in roots:
                continue
            root, _ = roots[collection]
            vendor, module = action.split(".")[-2:]
            resource = module.removeprefix(vendor + "_")
            seeds = [root / "plugins/modules" / (module + ".py")]
            for area in ("argspec", "config", "rm_templates"):
                base = root / "plugins/module_utils/network" / vendor / area
                seeds.extend(base.glob(f"{resource}/**/*.py"))
                seeds.extend(base.glob(f"{resource}.py"))
            prefix = "ansible_collections." + collection + "."
            pending = [p for p in seeds if p.is_file()]
            seen = set()
            while pending:
                path = pending.pop()
                if path in seen:
                    continue
                seen.add(path)
                relative = str(path.relative_to(root))
                key = collection + "/" + relative
                dependencies.add(key)
                if key not in result["files"]:
                    result["files"][key] = digest(path)
                pending.extend(imports(path, root, prefix))
        # Dependencies are a set of source files; binding declaration order is retained.
        result["bindings"].append(
            {
                "category": binding.category,
                "platform": binding.platform,
                "files": sorted(dependencies),
            }
        )
    return result


@cache
def imports(path, root, prefix):
    """Parse each installed source once, even when several bindings depend on it."""
    tree = ast.parse(path.read_text())
    relative = str(path.relative_to(root))
    parent = relative.removesuffix(".py").replace("/", ".").rsplit(".", 1)[0]
    found = []
    for node in ast.walk(tree):
        modules = []
        if isinstance(node, ast.Import):
            modules = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                base = ".".join(parent.split(".")[: len(parent.split(".")) - node.level + 1])
                name = prefix + base + ("." + node.module if node.module else "")
            else:
                name = node.module or ""
            modules = [name, *(name + "." + alias.name for alias in node.names)]
        for name in modules:
            if name.startswith(prefix):
                candidate = root / name.removeprefix(prefix).replace(".", "/")
                for imported in (candidate.with_suffix(".py"), candidate / "__init__.py"):
                    if imported.is_file():
                        found.append(imported)
    return tuple(found)
