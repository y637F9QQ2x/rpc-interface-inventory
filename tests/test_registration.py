"""Registration is idempotent and works under whatever package name Binary Ninja chooses."""

from __future__ import annotations

import importlib.util
import os
import sys
import uuid
from pathlib import Path

import binaryninja as bn

from rpc_interface_inventory import plugin

ROOT = Path(__file__).resolve().parent.parent


def test_register_adds_every_command_and_is_idempotent():
    plugin._REGISTERED = False
    bn.PluginCommand.reset()
    plugin.register()
    names = [c["name"] for c in bn.PluginCommand.registered]
    for _method, name, *_rest in plugin.COMMANDS:
        assert f"{plugin.MENU}\\{name}" in names
    first = len(bn.PluginCommand.registered)
    plugin.register()  # a second call must do nothing
    assert len(bn.PluginCommand.registered) == first


def test_settings_are_registered():
    plugin._REGISTERED = False
    bn.Settings.reset()
    bn.PluginCommand.reset()
    plugin.register()
    settings = bn.Settings()
    for name, _props in plugin.SETTINGS:
        assert settings.contains(f"{plugin.SETTINGS_GROUP}.{name}")


def test_entry_point_registers_under_a_random_package_name():
    bn.PluginCommand.reset()
    package = "rii_" + uuid.uuid4().hex
    spec = importlib.util.spec_from_file_location(
        package, os.path.join(ROOT, "__init__.py"), submodule_search_locations=[str(ROOT)])
    module = importlib.util.module_from_spec(spec)
    sys.modules[package] = module
    try:
        spec.loader.exec_module(module)
        assert bn.PluginCommand.registered, "the entry point registered no commands"
    finally:
        for name in [n for n in sys.modules if n == package or n.startswith(package + ".")]:
            del sys.modules[name]
