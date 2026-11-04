"""One synthetic source for each declaration and hook gate rule."""
import pytest
from ansible_collections.converg.verify.plugins.plugin_utils.kit import ast_gate as gate


def source(tmp_path, text, name="services/probe/model.py"):
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text + "\n")
    return path


@pytest.mark.parametrize("text,rule", [
    ("def f(): pass", "FunctionDef"), ("x = lambda: 1", "Lambda"),
    ("class X: pass", "ClassDef"), ("if True: x = 1", "If"),
    ("for x in (): pass", "For"), ("while True: pass", "While"),
    ("try: x = 1\nexcept: pass", "Try"), ("with x: pass", "With"),
    ("x = [v for v in ()]", "ListComp"), ("x = {v for v in ()}", "SetComp"),
    ("x = {v: v for v in ()}", "DictComp"), ("x = (v for v in ())", "GeneratorExp"),
    ("from kit.types import *", "star_import"), ("import os", "Import"),
    ("from os import path", "import_source"), ("x = unknown", "unbound_name"),
    ("from .hooks.common import f\nx = f()", "constructor_call"),
    ("from .hooks import common\nx = common.f()", "constructor_call"),
    ("from kit import types as k\nx = k.__dict__.get('open')", "constructor_call"),
    ("from kit.types import IntRange\nIntRange(0, 1)", "bare_expression"),
    ("x = 1\n'not a docstring'", "bare_expression"),
    ("from kit.types import IntRange\nIntRange = 1", "reassignment"),
    ("x = 1 + 2", "BinOp"), ("x.y = 1", "assignment_target"),
    ("from services.other.hooks import f", "import_source"),
    ("from kit.types import IntRange\nx = IntRange.__call__(0, 1)", "constructor_call"),
    ("x = (*(),)", "Starred"), ("x = {'a': 1, **{}}", "dict_unpack"),
    ("from kit.types import IntRange\nx = IntRange(**{})", "keyword_unpack"),
    ("x =", "syntax"),
])
def test_declaration_rejects(tmp_path, text, rule):
    path = source(tmp_path, text)
    with pytest.raises(gate.DeclarationError) as error:
        gate.check_declaration(path)
    assert error.value.rule == rule
    assert str(path) in str(error.value)
    assert error.value.line >= 1
    assert f":{error.value.line}:" in str(error.value)


def test_declaration_accepts_constructors_literals_and_own_hooks(tmp_path):
    path = source(tmp_path, '''"""A declaration."""
from kit import types as k
from kit.types import Codec, HookRef, IntRange, SHOWN
from .hooks.common import valid
limits = (0, 100)
number: IntRange = IntRange(*limits)
negative = IntRange(-3, 3)
codec = Codec(hook=HookRef("fold"), check=valid, display=SHOWN)
values = {"type": k.Text(10), "items": [number, None, True]}
''')
    gate.check_declaration(path)


@pytest.mark.parametrize("module", [
    "logging", "os", "sys", "subprocess", "socket", "pathlib", "shutil", "urllib",
    "http", "requests", "importlib", "pickle", "builtins", "collections", "services.other.hooks",
])
@pytest.mark.parametrize("form", ["import {module}", "from {module} import thing"])
def test_hook_forbidden_imports(tmp_path, module, form):
    path = source(tmp_path, form.format(module=module), "services/probe/hooks/common.py")
    with pytest.raises(gate.DeclarationError, match="import_source"):
        gate.check_hooks(path)


@pytest.mark.parametrize("call", [
    "open", "print", "eval", "exec", "compile", "__import__", "globals",
    "vars", "locals", "breakpoint", "input", "delattr",
])
@pytest.mark.parametrize("form", ["{call}('synthetic')", "alias = {call}\nalias('synthetic')"])
def test_hook_forbidden_calls(tmp_path, call, form):
    path = source(tmp_path, form.format(call=call), "services/probe/hooks/common.py")
    with pytest.raises(gate.DeclarationError, match="forbidden_call") as error:
        gate.check_hooks(path)
    assert str(path) in str(error.value)
    assert error.value.line >= 1


@pytest.mark.parametrize("text", [
    "import re\nsetattr(re, 'synthetic', 1)",
    "import re as module\nsetattr(module, 'synthetic', 1)",
    "import re\nmodule = re\nsetter = setattr\nsetter(module, 'synthetic', 1)",
    "from kit import types\nsetattr(types, 'synthetic', 1)",
])
def test_hook_refuses_module_setattr(tmp_path, text):
    path = source(tmp_path, text, "services/probe/hooks/common.py")
    with pytest.raises(gate.DeclarationError, match="module_setattr"):
        gate.check_hooks(path)


@pytest.mark.parametrize("text", [
    '__builtins__["open"]("synthetic")',
    '__builtins__.exec("synthetic")',
    'parse.__globals__["os"]',
    '().__class__.__base__.__subclasses__()',
    'getattr(parse, "__globals__")',
    'setattr(parse, "__globals__", {})',
    'hasattr(parse, "__globals__")',
    'reader = getattr\nreader(parse, "__globals__")',
    'from kit.types import __builtins__ as hidden',
    'from kit.types import __dict__ as hidden',
])
def test_hook_refuses_dunder_access(tmp_path, text):
    path = source(tmp_path, text, "services/probe/hooks/common.py")
    with pytest.raises(gate.DeclarationError) as error:
        gate.check_hooks(path)
    assert error.value.rule == "dunder_access"


@pytest.mark.parametrize("call", ["getattr", "setattr", "hasattr"])
@pytest.mark.parametrize("form", [
    "{call}(value, name)",
    'name = "__globals__"\nreader = {call}\nreader(value, name)',
    "{call}(*arguments)",
])
def test_hook_refuses_dynamic_attribute_access(tmp_path, call, form):
    path = source(tmp_path, form.format(call=call), "services/probe/hooks/common.py")
    with pytest.raises(gate.DeclarationError) as error:
        gate.check_hooks(path)
    assert error.value.rule == "forbidden_call"


@pytest.mark.parametrize("module", ["manifest_build", "ast_gate", "registration"])
@pytest.mark.parametrize("form", [
    "import kit.{module}",
    "from kit.{module} import thing",
    "from kit import {module}",
    "import ansible_collections.converg.verify.plugins.plugin_utils.kit.{module} as helper",
    "from ansible_collections.converg.verify.plugins.plugin_utils.kit import {module}",
])
def test_hook_refuses_build_module_imports(tmp_path, module, form):
    path = source(tmp_path, form.format(module=module), "services/probe/hooks/common.py")
    with pytest.raises(gate.DeclarationError) as error:
        gate.check_hooks(path)
    assert error.value.rule == "import_source"


@pytest.mark.parametrize("text", [
    "from kit.registration import LegacyService",
    "from kit.manifest_build import Host",
    "from kit.ast_gate import Text",
    "from kit import registration",
    "from ansible_collections.converg.verify.plugins.plugin_utils.kit.registration import Host",
])
def test_declaration_refuses_build_module_imports(tmp_path, text):
    path = source(tmp_path, text)
    with pytest.raises(gate.DeclarationError) as error:
        gate.check_declaration(path)
    assert error.value.rule == "import_source"


def test_hook_accepts_literal_attributes_and_runtime_type_imports(tmp_path):
    path = source(tmp_path, '''import kit
import kit.types.scalars as scalars
from kit import types
from kit.types.base import ValueType
def decode(value):
    reader = getattr
    if hasattr(value, "value"):
        setattr(value, "value", reader(value, "value", None))
    return reader(value, "value", None)
''', "services/probe/hooks/common.py")
    gate.check_hooks(path)


def test_hook_accepts_pure_functions_and_own_imports(tmp_path):
    path = source(tmp_path, '''import re
import ipaddress
import json
from dataclasses import dataclass
from typing import Any
from collections.abc import Mapping
from kit.types import Host
from .other import parse
pattern = re.compile("[0-9]+")
def decode(value):
    return parse(value) if pattern.fullmatch(value) else None
''', "services/probe/hooks/common.py")
    gate.check_hooks(path)


@pytest.mark.parametrize("owner", ["ios", "eos"])
def test_platform_hooks_are_owned_by_the_exact_platform(tmp_path, owner):
    path = source(tmp_path, f"from .{owner}_hooks import decode\nx = decode", "platforms/ios.py")
    if owner == "ios":
        gate.check_declaration(path)
    else:
        with pytest.raises(gate.DeclarationError, match="import_source"):
            gate.check_declaration(path)
