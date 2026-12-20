"""Command behaviour: analysing, reporting, annotating and exporting through the fake Binary Ninja API."""

from __future__ import annotations

import json

import pytest

import binaryninja as bn
import synthbin
from rpc_interface_inventory import plugin
from rpc_interface_inventory.bn_adapter import METADATA_KEY
from rpc_interface_inventory.core.pe import PeImage


def _views(result):
    """A loaded view (mapped at the image base) with its raw file view attached."""
    raw = bn.BinaryView(result.data, start=0, filename="sample.dll")
    arch = bn.Architecture("x86_64" if result.pointer_size == 8 else "x86", result.pointer_size)
    mapped = bn.BinaryView(bytes(0x40000), start=result.image_base, arch=arch, filename="sample.dll", raw=raw)
    return mapped


@pytest.fixture(autouse=True)
def _enable_registration():
    plugin._REGISTERED = False
    plugin._RUNNING.clear()
    yield


def test_inventory_interfaces_reports_and_annotates():
    bv = _views(synthbin.simple_file("x64"))
    task = plugin.inventory_interfaces(bv)
    assert task is not None and task.completed is True
    assert bn.REPORTS, "a report should have been shown"
    _view, _title, markdown, _plain = bn.REPORTS[-1]
    assert "RPC server interfaces" in markdown and "Changes to the view" in markdown
    stored = bv.query_metadata(METADATA_KEY)
    assert stored["interface_count"] == 1
    assert any(sym.name.startswith("RPC_SERVER_INTERFACE_") for sym in bv._user_symbols.values())
    assert any("[rpc-inventory]" in text for text in bv.comments.values())


def test_show_report_does_not_change_the_view():
    bv = _views(synthbin.simple_file("x86"))
    task = plugin.show_report_command(bv)
    assert task is not None and task.completed is True
    assert bv._user_symbols == {} and bv.comments == {}
    assert bn.REPORTS


def test_no_interfaces_is_reported_not_silent():
    bv = _views(synthbin.build_file("x64", specs=[]))
    task = plugin.inventory_interfaces(bv)
    assert task is not None
    assert any("No RPC server interfaces" in text for _lvl, text, _log in bn.LOG)


def test_export_writes_json(tmp_path):
    bv = _views(synthbin.simple_file("x64"))
    target = tmp_path / "out.json"
    bn.queue_response("get_save_filename_input", str(target))
    task = plugin.export_inventory(bv)
    assert task is not None and task.completed is True
    data = json.loads(target.read_text(encoding="utf-8"))
    assert data["tool"] == "rpc-interface-inventory" and data["interface_count"] == 1


def test_export_cancelled_when_no_path():
    bv = _views(synthbin.simple_file("x64"))
    bn.queue_response("get_save_filename_input", None)
    assert plugin.export_inventory(bv) is None


def test_non_pe_file_is_handled():
    raw = bn.BinaryView(b"this is not a PE file", start=0, filename="notes.txt")
    bv = bn.BinaryView(bytes(0x100), start=0x1000, raw=raw, filename="notes.txt")
    task = plugin.inventory_interfaces(bv)
    assert task is not None and task.completed is False
    assert any("not a PE file" in text for _lvl, text, _log in bn.LOG)


def test_missing_raw_view_is_handled():
    bv = bn.BinaryView(bytes(0x100), start=0x1000, raw=None, filename="x.dll")
    task = plugin.inventory_interfaces(bv)
    assert task is not None and task.completed is False
    assert any("Could not read the file bytes" in text for _lvl, text, _log in bn.LOG)


def test_show_report_setting_off_suppresses_report():
    bv = _views(synthbin.simple_file("x64"))
    plugin.register()  # registers the settings schema
    bn.Settings().set_bool("rpc_interface_inventory.showReport", False)
    plugin.show_report_command(bv)
    assert bn.REPORTS == []


def test_annotate_setting_off_leaves_view_unchanged():
    bv = _views(synthbin.simple_file("x64"))
    plugin.register()
    bn.Settings().set_bool("rpc_interface_inventory.annotate", False)
    plugin.inventory_interfaces(bv)
    assert bv._user_symbols == {}


def test_concurrent_run_is_rejected():
    bv = _views(synthbin.simple_file("x64"))
    plugin._RUNNING.add(plugin._view_key(bv))
    try:
        assert plugin.inventory_interfaces(bv) is None
    finally:
        plugin._RUNNING.clear()


def test_parse_uses_pointer_size(tmp_path):
    # the export path builds the full inventory; confirm pointer_size flows through
    bv = _views(synthbin.simple_file("x86"))
    target = tmp_path / "x86.json"
    bn.queue_response("get_save_filename_input", str(target))
    plugin.export_inventory(bv)
    data = json.loads(target.read_text(encoding="utf-8"))
    assert data["pointer_size"] == 4 and data["arch"] == "x86"
    assert PeImage.parse(synthbin.simple_file("x86").data).pointer_size == 4
