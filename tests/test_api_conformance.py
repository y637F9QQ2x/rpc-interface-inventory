"""Keep the fake Binary Ninja API honest: compare it, and the plugin's calls, with the real Python API sources.

The real sources are only parsed (``ast``), never imported, so no Binary Ninja
core or license is needed.  The module is skipped when no installation is
found; set ``BN_PYTHON_API`` (or ``BN_PYTHON_DIR``) to the directory that
contains ``binaryninja/`` to check a specific installation.
"""

from __future__ import annotations

import ast
import functools
import inspect
import os
from pathlib import Path

import binaryninja as fake
import pytest

PACKAGE = Path(__file__).resolve().parent.parent / "rpc_interface_inventory"
SOURCES = (PACKAGE / "bn_adapter.py", PACKAGE / "plugin.py")


def _candidates():
    for env in ("BN_PYTHON_API", "BN_PYTHON_DIR"):
        if os.environ.get(env):
            yield Path(os.environ[env])
    local = os.environ.get("LOCALAPPDATA")
    if local:
        yield Path(local) / "Programs" / "Vector35" / "BinaryNinja" / "python"
    for env in ("ProgramFiles", "ProgramFiles(x86)"):
        if os.environ.get(env):
            yield Path(os.environ[env]) / "Vector35" / "BinaryNinja" / "python"
    yield Path("/Applications/Binary Ninja.app/Contents/Resources/python")
    yield Path.home() / "binaryninja" / "python"
    yield Path("/opt/binaryninja/python")


API = next((p / "binaryninja" for p in _candidates() if (p / "binaryninja" / "binaryview.py").is_file()), None)
pytestmark = pytest.mark.skipif(API is None, reason="no Binary Ninja Python API sources found")

MODULE_FUNCTIONS = {
    "log.py": ["log_debug", "log_info", "log_warn", "log_error"],
    "interaction.py": ["get_save_filename_input", "show_message_box", "show_markdown_report"],
    "__init__.py": ["core_ui_enabled"],
}
CLASS_METHODS_EXIST = {
    ("plugin.py", "PluginCommand"): ["register"],
    ("settings.py", "Settings"): ["register_group", "register_setting", "contains", "get_bool", "set_bool"],
    ("plugin.py", "BackgroundTaskThread"): ["run", "start"],
    ("binaryview.py", "BinaryView"): ["read", "get_symbol_at", "define_user_symbol", "undefine_user_symbol",
                                      "get_comment_at",
                                      "set_comment_at", "store_metadata", "query_metadata", "undoable_transaction",
                                      "begin_undo_actions", "commit_undo_actions", "revert_undo_actions",
                                      "show_markdown_report", "get_address_for_data_offset"],
    ("types.py", "Symbol"): ["__init__"],
}
CLASS_ATTRIBUTES = {
    ("binaryview.py", "BinaryView"): ["start", "end", "arch", "file", "segments"],
    ("binaryview.py", "Segment"): ["data_offset", "data_length", "start", "end"],
    ("plugin.py", "BackgroundTask"): ["cancelled", "progress"],
    ("filemetadata.py", "FileMetadata"): ["filename", "session_id", "display_name", "raw"],
    ("types.py", "CoreSymbol"): ["name", "address"],
}
ENUMS = ["MessageBoxButtonSet", "MessageBoxIcon", "SegmentFlag", "SymbolType"]


@functools.lru_cache(maxsize=None)
def _tree(name):
    return ast.parse((API / name).read_text(encoding="utf-8"))


def _real_params(node):
    args = node.args
    names = [a.arg for a in args.posonlyargs + args.args]
    if names and names[0] in ("self", "cls"):
        names = names[1:]
    return names + [a.arg for a in args.kwonlyargs]


def _fake_params(func):
    params = list(inspect.signature(func).parameters.values())
    return [p.name for p in params if p.kind not in (p.VAR_POSITIONAL, p.VAR_KEYWORD)]


def _class(tree, name):
    return next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == name)


def _members(cls):
    defined = {n.name for n in cls.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    annotated = {n.target.id for n in cls.body if isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name)}
    assigned = {t.id for n in cls.body if isinstance(n, ast.Assign) for t in n.targets if isinstance(t, ast.Name)}
    return defined | annotated | assigned


@pytest.mark.parametrize("module, name", [(m, n) for m, names in MODULE_FUNCTIONS.items() for n in names])
def test_module_functions(module, name):
    real = next(n for n in _tree(module).body if isinstance(n, ast.FunctionDef) and n.name == name)
    assert _fake_params(getattr(fake, name)) == _real_params(real)


@pytest.mark.parametrize("module, cls, name", [(m, c, n) for (m, c), names in CLASS_METHODS_EXIST.items()
                                               for n in names])
def test_class_methods_exist(module, cls, name):
    assert name in _members(_class(_tree(module), cls)), f"{cls}.{name} is not defined by the real API"


@pytest.mark.parametrize("module, cls, name", [(m, c, n) for (m, c), names in CLASS_ATTRIBUTES.items()
                                               for n in names])
def test_attributes_exist(module, cls, name):
    assert name in _members(_class(_tree(module), cls)), f"{cls}.{name} is not defined by the real API"


@pytest.mark.parametrize("name", ENUMS)
def test_enum_values(name):
    real = _class(_tree("enums.py"), name)
    values = {t.targets[0].id: ast.literal_eval(t.value) for t in real.body
              if isinstance(t, ast.Assign) and isinstance(t.targets[0], ast.Name)}
    assert {m.name: int(m.value) for m in getattr(fake, name)}.items() <= values.items()


def _bv_calls():
    called = set()
    for source in SOURCES:
        for node in ast.walk(ast.parse(source.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                target = node.func.value
                is_bv = (isinstance(target, ast.Name) and target.id == "bv") or \
                        (isinstance(target, ast.Attribute) and target.attr == "bv")
                if is_bv:
                    called.add(node.func.attr)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "getattr" \
                    and len(node.args) >= 2 and isinstance(node.args[1], ast.Constant):
                base = node.args[0]
                if (isinstance(base, ast.Name) and base.id == "bv") or \
                        (isinstance(base, ast.Attribute) and base.attr == "bv"):
                    called.add(node.args[1].value)
    return called


def test_bv_methods_the_plugin_calls_exist_in_the_real_api():
    real = _members(_class(_tree("binaryview.py"), "BinaryView"))
    called = _bv_calls()
    assert called and called <= real, called - real


def test_every_binaryninja_name_the_plugin_uses_exists_in_the_fake():
    used = set()
    for source in SOURCES:
        for node in ast.walk(ast.parse(source.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "bn":
                used.add(node.attr)
    assert used >= {"PluginCommand", "Settings", "BackgroundTaskThread", "Symbol", "SymbolType"}
    assert used <= set(dir(fake)), used - set(dir(fake))
