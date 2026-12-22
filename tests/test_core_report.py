"""Tests for the JSON inventory and the human reports."""

from __future__ import annotations

import synthbin
from rpc_interface_inventory.core import inventory
from rpc_interface_inventory.core.interface import InterfaceRecord, walk
from rpc_interface_inventory.core.ndr_scan import NDR64_GUID, NdrScan, scan
from rpc_interface_inventory.core.pe import PeImage
from rpc_interface_inventory.core.report import (FORMAT, METADATA_FORMAT, METADATA_VERSION, TOOL, build_inventory,
                                                 counts, markdown_report, metadata_summary, plaintext_report,
                                                 record_to_dict)


def _parts(arch="x64", **kw):
    result = synthbin.build_file(arch, **kw)
    pe = PeImage.parse(result.data)
    ndr = scan(pe)
    records, warnings = walk(pe, ndr)
    return pe, ndr, records, warnings


def test_build_inventory_header_and_interfaces():
    pe, ndr, records, warnings = _parts()
    inv = build_inventory(pe, ndr, records, warnings)
    assert inv["tool"] == TOOL and inv["format"] == FORMAT
    assert inv["arch"] == "x64" and inv["pointer_size"] == 8
    assert inv["image_base"] == "0x180000000"
    assert inv["ndr64_guid"] == NDR64_GUID and inv["ndr64_present"] is False
    assert inv["interface_count"] == 1 and len(inv["interfaces"]) == 1
    assert inv["warnings"] == []


def test_inventory_top_level_matches_build():
    data = synthbin.simple_file("x86").data
    assert inventory(data)["interface_count"] == 1


def test_record_to_dict_fields_and_hex():
    pe, _ndr, records, _warn = _parts()
    entry = record_to_dict(records[0])
    assert entry["rva"].startswith("0x") and entry["flags"].startswith("0x")
    assert isinstance(entry["handler_rvas"], list) and all(h.startswith("0x") for h in entry["handler_rvas"])
    assert entry["opnum_count_at_least"] is False and entry["handler_rvas_at_least"] is False
    assert entry["interface_version"] == "1.0"


def test_record_to_dict_handles_missing_fields():
    record = InterfaceRecord(
        file_offset=0x200, rva=None, length=0x60, interface_uuid="", interface_version="0.0",
        transfer_syntax_uuid="", transfer_syntax_version="2.0", flags=0, section="a\x01b" + "z" * 200,
        dispatch_table_rva=None, opnum_count=None, opnum_count_truncated=False, interpreter_info_rva=None,
        server_info_dispatch_rva=None, proc_format_string_rva=None, type_format_string_rva=None,
        handler_rvas=(None,), handlers_truncated=True, notes=("x",))
    entry = record_to_dict(record)
    assert entry["rva"] is None and entry["dispatch_table_rva"] is None and entry["opnum_count"] is None
    assert entry["handler_rvas"] == [None] and entry["handler_rvas_at_least"] is True
    assert "\\x01" in entry["section"] and entry["section"].endswith("...")


def test_ndr64_present_reported():
    pe, ndr, records, warnings = _parts(ndr64=True)
    inv = build_inventory(pe, ndr, records, warnings)
    assert inv["ndr64_present"] is True and inv["ndr64_occurrences"] == 1


def test_markdown_and_plaintext_with_records():
    pe, ndr, records, warnings = _parts(ndr64=True)
    md = markdown_report(pe, ndr, records, warnings, "Title", "sample.dll")
    assert "# Title" in md and "RPC server interfaces" in md
    assert "NDR64 transfer syntax present" in md and "| Interface UUID |" in md
    text = plaintext_report(pe, ndr, records, warnings, "Title", "sample.dll")
    assert "Title" in text and records[0].interface_uuid in text
    assert text.endswith("\n")


def test_reports_when_empty():
    pe, ndr, _records, _warn = _parts()
    md = markdown_report(pe, ndr, [], [], "T", "x.dll")
    assert "No RPC server interfaces" in md
    text = plaintext_report(pe, ndr, [], [], "T", "x.dll")
    assert "No RPC server interfaces" in text


def test_reports_render_warnings_and_truncated_counts():
    pe, _ndr, records, _warn = _parts()
    ndr = NdrScan(ndr32_offsets=(1, 2), ndr64_offsets=(3,), candidate_starts=(), ndr32_truncated=False,
                  ndr64_truncated=True)
    md = markdown_report(pe, ndr, records, ["something was clamped"], "T", "x.dll")
    assert "## Warnings" in md and "something was clamped" in md
    assert "at least 1" in md  # the truncated NDR64 count
    text = plaintext_report(pe, ndr, records, ["clamped"], "T", "x.dll")
    assert "Warnings:" in text


def test_metadata_summary_shape_and_cap():
    pe, ndr, records, _warn = _parts()
    summary = metadata_summary(pe, ndr, records)
    assert summary["format"] == METADATA_FORMAT and summary["version"] == METADATA_VERSION
    assert summary["interface_count"] == 1 and summary["arch"] == "x64"
    assert summary["interfaces"][0]["uuid"] == records[0].interface_uuid
    assert summary["interfaces_truncated"] is False


def test_metadata_summary_flags_truncation(monkeypatch):
    # The stored summary caps the interface list; when it drops entries it must say so (no silent loss), while
    # interface_count keeps the true total.
    from rpc_interface_inventory.core import report as report_mod

    monkeypatch.setattr(report_mod, "MAX_METADATA_INTERFACES", 2)
    pe, ndr, records, _warn = _parts()
    many = list(records) * 3  # 3 records, cap 2
    summary = metadata_summary(pe, ndr, many)
    assert summary["interface_count"] == 3
    assert len(summary["interfaces"]) == 2
    assert summary["interfaces_truncated"] is True


def test_count_phrase_and_markdown_escaping():
    from rpc_interface_inventory.core.report import _count_phrase, _md

    assert _count_phrase(None, False) == "unknown"
    assert _count_phrase(5, True) == "at least 5"
    assert _count_phrase(5, False) == "5"
    assert _md("a\x01b|c") == "a\\x01b\\|c"


def test_markdown_escapes_control_characters_in_a_record():
    record = InterfaceRecord(
        file_offset=0x200, rva=0x2000, length=0x60, interface_uuid="aa\x01bb", interface_version="1.0",
        transfer_syntax_uuid="t", transfer_syntax_version="2.0", flags=0, section="s", dispatch_table_rva=None,
        opnum_count=None, opnum_count_truncated=False, interpreter_info_rva=None, server_info_dispatch_rva=None,
        proc_format_string_rva=None, type_format_string_rva=None, handler_rvas=(), handlers_truncated=False)
    pe, ndr, _records, _warn = _parts()
    md = markdown_report(pe, ndr, [record], [], "T", "x.dll")
    assert "\\x01" in md and "unknown" in md  # control char escaped, None opnum rendered as "unknown"


def test_counts_helper():
    pe, _ndr, records, _warn = _parts()
    total, resolved = counts(records)
    assert total == 1 and resolved == 1


def test_interface_count_at_least_in_json_and_headlines():
    # A-A1: a capped walk shows "at least N" in the JSON flag and both report headlines.
    pe, ndr, records, warnings = _parts()
    inv = build_inventory(pe, ndr, records, warnings)
    assert inv["interface_count_at_least"] is False
    capped = build_inventory(pe, ndr, records, warnings, interfaces_truncated=True)
    assert capped["interface_count"] == 1 and capped["interface_count_at_least"] is True
    md = markdown_report(pe, ndr, records, warnings, "T", "x.dll", interfaces_truncated=True)
    assert "at least 1 RPC server interfaces found" in md
    text = plaintext_report(pe, ndr, records, warnings, "T", "x.dll", interfaces_truncated=True)
    assert "at least 1 RPC server interfaces found" in text
    plain = markdown_report(pe, ndr, records, warnings, "T", "x.dll")
    assert "at least" not in plain.split("\n")[2]


def test_inventory_entry_point_sets_the_cap_flag(monkeypatch):
    from rpc_interface_inventory.core import interface as iface

    monkeypatch.setattr(iface, "MAX_INTERFACES", 1)
    specs = [synthbin.InterfaceSpec(uuid=f"{n:08x}-1111-1111-1111-111111111111", opnum_count=1)
             for n in range(3)]
    data = inventory(synthbin.build_file("x64", specs).data)
    assert data["interface_count"] == 1 and data["interface_count_at_least"] is True


def test_metadata_summary_walk_cap_and_opnum_flags():
    # A-A1 / A-A3: the walk cap ORs into interfaces_truncated; an unknown opnum count is omitted (never 0) and a
    # clamped count carries opnums_at_least.
    import dataclasses

    pe, ndr, records, _warn = _parts()
    assert metadata_summary(pe, ndr, records, interfaces_truncated=True)["interfaces_truncated"] is True
    base = records[0]
    unknown = dataclasses.replace(base, opnum_count=None, opnum_count_truncated=False)
    clamped = dataclasses.replace(base, opnum_count=65536, opnum_count_truncated=True)
    entries = metadata_summary(pe, ndr, [base, unknown, clamped])["interfaces"]
    assert entries[0]["opnums"] == base.opnum_count and entries[0]["opnums_at_least"] is False
    assert "opnums" not in entries[1] and entries[1]["opnums_at_least"] is False
    assert entries[2]["opnums"] == 65536 and entries[2]["opnums_at_least"] is True
    assert METADATA_VERSION == 2
