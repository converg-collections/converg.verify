# SPDX-License-Identifier: GPL-3.0-or-later
"""Check reviewed declaration and hook source without importing it.

This is a build constraint for repository-owned modules, not a Python sandbox.
The builder checks every source before it loads any declaration or hook.
"""
import ast
from pathlib import Path

COLLECTION = "ansible_collections.converg.verify.plugins.plugin_utils."
CONSTRUCTORS = frozenset({
    "ASN", "Codec", "Digest", "Enum", "HookRef", "Host", "HostOrName", "IntRange", "Mask",
    "Pattern", "Port", "Prefix", "Protocol", "RangeForm", "RangeList", "RouteDistinguisher",
    "RouteTarget", "Secret", "Text", "TextDigest", "VlanId", "Wildcard",
})
CONSTANTS = frozenset({"SHOWN", "DIGEST", "NEVER"})
FORBIDDEN_HOOK_IMPORTS = frozenset({
    "logging", "os", "sys", "subprocess", "socket", "pathlib", "shutil", "urllib", "http",
    "requests", "importlib", "pickle",
})
FORBIDDEN_HOOK_CALLS = frozenset({
    "open", "print", "eval", "exec", "compile", "__import__", "globals",
    "vars", "locals", "breakpoint", "input", "delattr",
})
HOOK_IMPORTS = frozenset({"re", "ipaddress", "json", "dataclasses", "typing", "collections.abc"})


class DeclarationError(ValueError):
    """A source location and closed rule, without source text."""

    def __init__(self, path, line, rule):
        self.path, self.line, self.rule = Path(path), line, rule
        super().__init__(f"{path}:{line}: {rule}")


def _reject(path, node, rule):
    raise DeclarationError(path, getattr(node, "lineno", 1), rule)


def _tree(path):
    try:
        return ast.parse(Path(path).read_text(encoding="utf-8"), filename=str(path))
    except SyntaxError as error:
        raise DeclarationError(path, error.lineno or 1, "syntax") from None
    except (UnicodeError, OSError):
        raise DeclarationError(path, 1, "source_unreadable") from None


def _location(path):
    parts = Path(path).with_suffix("").parts
    for root in ("services", "platforms"):
        if root in parts:
            return parts[parts.index(root):]
    return ()


def _source(node, path):
    module = (node.module or "").removeprefix(COLLECTION)
    if node.level:
        parent = _location(path)[:-1]
        if node.level > len(parent):
            _reject(path, node, "import_source")
        module = ".".join((*parent[:len(parent) - node.level + 1], *module.split("."))).rstrip(".")
    return module


def _within(module, prefix):
    return module == prefix or module.startswith(prefix + ".")


def _kit_source(module, symbol=None):
    if module == "kit":
        return symbol is None or symbol in CONSTRUCTORS | CONSTANTS | {"types"}
    return _within(module, "kit.types")


def _dunder(name):
    return name.startswith("__") and name.endswith("__")


def _own_hooks(module, path):
    location = _location(path)
    if len(location) >= 3 and location[0] == "services":
        return _within(module, ".".join((*location[:2], "hooks")))
    if len(location) == 2 and location[0] == "platforms":
        owner = location[1].removesuffix("_hooks")
        return module == f"platforms.{owner}_hooks"
    return False


def _qualified(node, names):
    if isinstance(node, ast.Name):
        return names.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        parent = _qualified(node.value, names)
        return f"{parent}.{node.attr}" if parent else ""
    return ""


def _constructor(name):
    parent, _separator, leaf = name.rpartition(".")
    return parent in {"kit", "kit.types", "kit.types.scalars", "kit.types.network"} and leaf in CONSTRUCTORS


def check_declaration(path):
    """Allow constructor expressions, owned references and literal data only."""
    tree = _tree(path)
    names = {}

    def expression(node, *, starred=False):
        if isinstance(node, ast.Constant):
            if type(node.value) not in (str, int, float, bool, type(None)):
                _reject(path, node, "literal")
        elif isinstance(node, ast.Name):
            if node.id not in names:
                _reject(path, node, "unbound_name")
        elif isinstance(node, ast.Attribute):
            name = _qualified(node, names)
            if not _within(name, "kit") or name.rsplit(".", 1)[-1] not in CONSTRUCTORS | CONSTANTS:
                _reject(path, node, "attribute")
        elif isinstance(node, ast.Call):
            if not _constructor(_qualified(node.func, names)):
                _reject(path, node, "constructor_call")
            for value in node.args:
                expression(value, starred=True)
            for keyword in node.keywords:
                if keyword.arg is None:
                    _reject(path, node, "keyword_unpack")
                expression(keyword.value)
        elif isinstance(node, (ast.Tuple, ast.List)):
            for value in node.elts:
                expression(value)
        elif isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values):
                if key is None:
                    _reject(path, node, "dict_unpack")
                expression(key)
                expression(value)
        elif isinstance(node, ast.Starred) and starred:
            expression(node.value)
        elif (isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd))
              and isinstance(node.operand, ast.Constant) and type(node.operand.value) in (int, float)):
            pass  # Signed numeric literals have a unary operator in Python's AST.
        else:
            _reject(path, node, type(node).__name__)

    for index, node in enumerate(tree.body):
        if isinstance(node, ast.ImportFrom):
            module = _source(node, path)
            if not (_kit_source(module) or _own_hooks(module, path)):
                _reject(path, node, "import_source")
            for alias in node.names:
                if alias.name == "*":
                    _reject(path, node, "star_import")
                if _within(module, "kit") and not _kit_source(module, alias.name):
                    _reject(path, node, "import_source")
                name = alias.asname or alias.name
                if name in names:
                    _reject(path, node, "reassignment")
                if _within(module, "kit") and alias.name not in CONSTRUCTORS | CONSTANTS | {"types"}:
                    _reject(path, node, "import_symbol")
                names[name] = f"{module}.{alias.name}"
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if any(not isinstance(target, ast.Name) for target in targets):
                _reject(path, node, "assignment_target")
            if any(target.id in names for target in targets):
                _reject(path, node, "reassignment")
            if isinstance(node, ast.AnnAssign):
                expression(node.annotation)
            expression(node.value)
            for target in targets:
                # Preserve provenance so assigning a constructor cannot hide its origin.
                names[target.id] = _qualified(node.value, names) or "literal"
        elif isinstance(node, ast.Expr):
            if not (index == 0 and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)):
                _reject(path, node, "bare_expression")
        else:
            _reject(path, node, type(node).__name__)


def check_hooks(path):
    """Allow pure hook imports and refuse effectful calls, including aliases."""
    tree = _tree(path)
    names = {}
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                module = alias.name if isinstance(node, ast.Import) else _source(node, path)
                module = module.removeprefix(COLLECTION)
                symbol = None if isinstance(node, ast.Import) else alias.name
                if (module.split(".")[0] in FORBIDDEN_HOOK_IMPORTS
                        or not (module in HOOK_IMPORTS or _kit_source(module, symbol)
                                or _own_hooks(module, path))):
                    _reject(path, node, "import_source")
                if alias.name == "*":
                    _reject(path, node, "star_import")
                if any(_dunder(part) for part in alias.name.split(".")) or alias.asname == "__builtins__":
                    _reject(path, node, "dunder_access")
                local = alias.asname or (alias.name.split(".")[0] if isinstance(node, ast.Import) else alias.name)
                names[local] = module if isinstance(node, ast.Import) else f"{module}.{alias.name}"
                imported.add(names[local])
    # Resolve simple alias chains regardless of where functions are declared.
    assignments = [n for n in ast.walk(tree) if isinstance(n, (ast.Assign, ast.AnnAssign))]
    for _pass_number in range(len(assignments) + 1):
        changed = False
        for node in assignments:
            value = _qualified(node.value, names)
            for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                if isinstance(target, ast.Name) and value and names.get(target.id) != value:
                    names[target.id] = value
                    changed = True
        if not changed:
            break
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id == "__builtins__":
            _reject(path, node, "dunder_access")
        if isinstance(node, ast.Attribute) and _dunder(node.attr):
            _reject(path, node, "dunder_access")
        if (isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)
                and _qualified(node, names) in FORBIDDEN_HOOK_CALLS):
            _reject(path, node, "forbidden_call")
        if isinstance(node, ast.Call):
            call = _qualified(node.func, names)
            if call in FORBIDDEN_HOOK_CALLS:
                _reject(path, node, "forbidden_call")
            if call in {"getattr", "setattr", "hasattr"}:
                attribute = node.args[1] if len(node.args) > 1 else None
                if not (isinstance(attribute, ast.Constant) and isinstance(attribute.value, str)):
                    _reject(path, node, "forbidden_call")
                if _dunder(attribute.value):
                    _reject(path, node, "dunder_access")
            if call == "setattr" and node.args:
                target = _qualified(node.args[0], names)
                if any(_within(target, module) for module in imported):
                    _reject(path, node, "module_setattr")
