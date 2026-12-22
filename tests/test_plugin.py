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
    mapped = bn.BinaryView(bytes(0x40000), start=result.image_base, arch=arch, filename="sample.dll", raw=raw,
                           segments=synthbin.loader_segments(result.data, result.image_base))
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


def test_show_report_does_not_store_metadata():
    # D-D1: Show Report (No Changes) must not write the run summary into the view metadata either.
    bv = _views(synthbin.simple_file("x64"))
    task = plugin.show_report_command(bv)
    assert task is not None and task.completed is True
    with pytest.raises(KeyError):
        bv.query_metadata(METADATA_KEY)


class _CancelAfter:
    """A ``cancelled`` attribute that turns True after ``polls`` reads (simulates pressing Cancel mid-run)."""

    def __init__(self, polls):
        self.left = polls

    def __get__(self, instance, owner):
        if instance is None:
            return self
        self.left -= 1
        return self.left < 0

    def __set__(self, instance, value):
        pass


@pytest.mark.parametrize("polls", [0, 1, 2, 3])
def test_cancel_during_analysis_stops_before_any_change(monkeypatch, polls):
    # B-B1: Cancel is polled between read, parse, scan and walk; a cancelled run changes nothing and reports
    # nothing.
    monkeypatch.setattr(plugin.AnalyzeTask, "cancelled", _CancelAfter(polls), raising=False)
    bv = _views(synthbin.simple_file("x64"))
    task = plugin.inventory_interfaces(bv)
    assert task is not None and task.completed is False
    assert bv._user_symbols == {} and bv.comments == {}
    with pytest.raises(KeyError):
        bv.query_metadata(METADATA_KEY)
    assert bn.REPORTS == []
    assert any("cancelled" in text for _lvl, text, _log in bn.LOG)


def test_cancel_during_annotation_rolls_back_and_skips_the_summary(monkeypatch):
    # B-B1: after the 4 analysis polls and the pre-annotate poll, the cancel arrives inside annotate.
    monkeypatch.setattr(plugin.AnalyzeTask, "cancelled", _CancelAfter(5), raising=False)
    bv = _views(synthbin.simple_file("x64"))
    task = plugin.inventory_interfaces(bv)
    assert task is not None and task.completed is False
    assert bv._user_symbols == {} and bv.comments == {}
    with pytest.raises(KeyError):
        bv.query_metadata(METADATA_KEY)
    assert any("no changes were kept (rolled back)" in text for _lvl, text, _log in bn.LOG)


def test_cancel_before_export_write_writes_nothing(monkeypatch, tmp_path):
    monkeypatch.setattr(plugin.ExportTask, "cancelled", _CancelAfter(4), raising=False)
    bv = _views(synthbin.simple_file("x64"))
    target = tmp_path / "out.json"
    bn.queue_response("get_save_filename_input", str(target))
    task = plugin.export_inventory(bv)
    assert task is not None and task.completed is False
    assert not target.exists()


def test_rolled_back_annotation_is_not_reported_as_applied(monkeypatch):
    # B-B2: a failed, rolled-back annotation says no changes were kept, and the errors are counted.
    from rpc_interface_inventory import bn_adapter

    def boom(_bv, _pe, _rva):
        raise RuntimeError("mapping failed")

    monkeypatch.setattr(bn_adapter, "resolve_address", boom)
    bv = _views(synthbin.simple_file("x64"))
    plugin.inventory_interfaces(bv)
    markdown = bn.REPORTS[-1][2]
    changes = markdown.split("## Changes to the view", 1)[1]
    assert "No changes were kept" in changes and "symbols defined" not in changes
    assert "1 errors" in changes


def test_per_record_errors_are_reported(monkeypatch):
    # B-B2: per-record failures (summary.errors) appear in the report.
    bv = _views(synthbin.simple_file("x64"))

    def refuse(_symbol):
        raise RuntimeError("read-only")

    monkeypatch.setattr(bv, "define_user_symbol", refuse)
    plugin.inventory_interfaces(bv)
    changes = bn.REPORTS[-1][2].split("## Changes to the view", 1)[1]
    assert "0 symbols defined" in changes and "1 errors" in changes


def test_file_size_cap_is_reported_in_the_export_and_report(monkeypatch, tmp_path):
    # B-B4: the file-size cap reaches the warnings, the JSON count flag and the report headline.
    from rpc_interface_inventory import bn_adapter

    result = synthbin.simple_file("x64")
    monkeypatch.setattr(bn_adapter, "MAX_FILE_BYTES", len(result.data) - 1)
    monkeypatch.setattr(bn_adapter.read_file, "__defaults__", (len(result.data) - 1,))
    bv = _views(result)
    target = tmp_path / "cut.json"
    bn.queue_response("get_save_filename_input", str(target))
    plugin.export_inventory(bv)
    data = json.loads(target.read_text(encoding="utf-8"))
    assert data["interface_count_at_least"] is True
    assert any("only the first" in warning for warning in data["warnings"])
    plugin.show_report_command(bv)
    markdown = bn.REPORTS[-1][2]
    assert "at least" in markdown and "only the first" in markdown


def test_interface_cap_reaches_export_and_stored_summary(monkeypatch, tmp_path):
    # A-A1: the walk's interface cap is a structured flag in the export, the headline and the metadata.
    from rpc_interface_inventory.core import interface as iface

    monkeypatch.setattr(iface, "MAX_INTERFACES", 2)
    specs = [synthbin.InterfaceSpec(uuid=f"{n:08x}-1111-1111-1111-111111111111", opnum_count=1)
             for n in range(4)]
    bv = _views(synthbin.build_file("x64", specs))
    target = tmp_path / "capped.json"
    bn.queue_response("get_save_filename_input", str(target))
    plugin.export_inventory(bv)
    data = json.loads(target.read_text(encoding="utf-8"))
    assert data["interface_count"] == 2 and data["interface_count_at_least"] is True
    plugin.inventory_interfaces(bv)
    assert "at least 2 RPC server interfaces found" in bn.REPORTS[-1][2]
    assert "at least 2 RPC server interfaces found" in bn.REPORTS[-1][3]
    assert bv.query_metadata(METADATA_KEY)["interfaces_truncated"] is True


def test_capped_counts_say_at_least_in_the_log_and_the_export_notice(monkeypatch, tmp_path):
    # Suite rule 4: the info log line and the export notice use "at least N" when the walk was capped.
    from rpc_interface_inventory.core import interface as iface

    monkeypatch.setattr(iface, "MAX_INTERFACES", 2)
    specs = [synthbin.InterfaceSpec(uuid=f"{n:08x}-1111-1111-1111-111111111111", opnum_count=1)
             for n in range(4)]
    bv = _views(synthbin.build_file("x64", specs))
    plugin.inventory_interfaces(bv)
    assert any("at least 2 RPC server interfaces (x64)" in text for _lvl, text, _log in bn.LOG)
    target = tmp_path / "capped.json"
    bn.queue_response("get_save_filename_input", str(target))
    plugin.export_inventory(bv)
    assert any("Wrote at least 2 RPC interfaces" in text for _lvl, text, _log in bn.LOG)


def test_uncapped_counts_keep_the_plain_number(tmp_path):
    bv = _views(synthbin.simple_file("x64"))
    plugin.inventory_interfaces(bv)
    assert any(": 1 RPC server interfaces (x64)." in text for _lvl, text, _log in bn.LOG)
    target = tmp_path / "one.json"
    bn.queue_response("get_save_filename_input", str(target))
    plugin.export_inventory(bv)
    assert any("Wrote 1 RPC interfaces of" in text for _lvl, text, _log in bn.LOG)
    stored = bv.query_metadata(METADATA_KEY)
    assert stored["interfaces"][0]["role"] == "server"
