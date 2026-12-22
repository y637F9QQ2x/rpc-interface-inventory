"""Tests for the role, flag-name, endpoint and syntax output in the JSON inventory and the reports."""

from __future__ import annotations

import dataclasses

import synthbin
from rpc_interface_inventory.core import inventory
from rpc_interface_inventory.core.interface import EndpointRecord, SyntaxRecord, walk
from rpc_interface_inventory.core.ndr_scan import NDR32_GUID, NDR64_GUID, scan
from rpc_interface_inventory.core.pe import PeImage
from rpc_interface_inventory.core.report import (FORMAT, count_phrase, markdown_report, metadata_summary,
                                                 plaintext_report, record_to_dict)


def _mixed():
    specs = [synthbin.InterfaceSpec(uuid="11111111-1111-1111-1111-111111111111", syntaxes=[NDR32_GUID, NDR64_GUID],
                                    flags=0x06000001, endpoints=[(b"ncacn_np\x00", b"\\pipe\\x\x00")]),
             synthbin.InterfaceSpec(uuid="22222222-2222-2222-2222-222222222222", kind="client", flags=0x02000000),
             synthbin.InterfaceSpec(uuid="33333333-3333-3333-3333-333333333333", with_interpreter=False)]
    data = synthbin.build_file("x64", specs).data
    pe = PeImage.parse(data)
    ndr = scan(pe)
    records, warnings = walk(pe, ndr)
    return data, pe, ndr, records, warnings


def test_inventory_adds_role_flags_endpoints_and_syntaxes_keeping_the_format():
    data, *_rest = _mixed()
    report = inventory(data)
    assert report["format"] == FORMAT == 1
    assert report["role_counts"] == {"server": 1, "client": 1, "unknown": 1}
    by_uuid = {entry["interface_uuid"][:8]: entry for entry in report["interfaces"]}
    server, client, unknown = by_uuid["11111111"], by_uuid["22222222"], by_uuid["33333333"]
    assert server["role"] == "server" and client["role"] == "client" and unknown["role"] == "unknown"
    assert server["flags"] == "0x6000001"
    assert server["flag_names"] == ["RPC_INTERFACE_HAS_PIPES", "RPCFLG_HAS_MULTI_SYNTAXES", "RPCFLG_HAS_CALLBACK"]
    assert server["endpoint_count"] == 1 and server["endpoints_at_least"] is False
    assert server["endpoints"] == [{"protseq": "ncacn_np", "endpoint": "\\pipe\\x"}]
    assert [s["transfer_syntax_uuid"] for s in server["syntaxes"]] == [NDR32_GUID, NDR64_GUID]
    assert server["syntaxes"][1]["proc_format_string_rva"] is None
    assert server["syntaxes"][1]["format_string_offset_rva"].startswith("0x")
    assert server["syntaxes_at_least"] is False
    # every pre-existing key is still present on every record
    for key in ("file_offset", "rva", "length", "section", "interface_uuid", "interface_version",
                "transfer_syntax_uuid", "transfer_syntax_version", "flags", "dispatch_table_rva", "opnum_count",
                "opnum_count_at_least", "interpreter_info_rva", "server_info_dispatch_rva", "proc_format_string_rva",
                "type_format_string_rva", "handler_rvas", "handler_rvas_at_least", "notes"):
        assert all(key in entry for entry in report["interfaces"]), key
    assert client["server_info_dispatch_rva"] is None and client["handler_rvas"] == []


def test_markdown_and_plaintext_show_roles_flags_syntaxes_and_endpoints():
    _data, pe, ndr, records, warnings = _mixed()
    md = markdown_report(pe, ndr, records, warnings, "T", "x.dll")
    assert "3 RPC server interfaces found" in md
    assert "By role: 1 server, 1 client, 1 unknown" in md
    assert "| Role | Syntaxes |" in md and "NDR32, NDR64" in md
    assert "0x6000001 (RPC\\_INTERFACE\\_HAS\\_PIPES" in md
    assert "## Static endpoints" in md and "ncacn\\_np \\\\pipe\\\\x" in md
    text = plaintext_report(pe, ndr, records, warnings, "T", "x.dll")
    assert "By role: 1 server, 1 client, 1 unknown" in text
    assert "role=client" in text and "role=server" in text and "syntaxes=NDR32, NDR64" in text
    assert "flags=0x6000001 (RPC_INTERFACE_HAS_PIPES, RPCFLG_HAS_MULTI_SYNTAXES, RPCFLG_HAS_CALLBACK)" in text
    assert "Static endpoints:" in text and "ncacn_np \\pipe\\x" in text


def test_reports_render_truncated_and_odd_syntax_and_endpoint_entries():
    _data, pe, ndr, records, warnings = _mixed()
    odd = dataclasses.replace(
        records[0],
        syntaxes=(SyntaxRecord("12345678-1234-1234-1234-1234567890ab", "1.0", None, None),
                  SyntaxRecord("", "0.0", None, None)),
        syntaxes_truncated=True, endpoint_count=5, endpoints=(EndpointRecord(None, None),), endpoints_truncated=True,
        role="weird")
    md = markdown_report(pe, ndr, [odd], warnings, "T", "x.dll")
    assert "12345678-1234-1234-1234-1234567890ab, ? (at least)" in md
    assert "? ?" in md and "the interface declares 5; at least 1 were read" in md
    assert "0 server, 0 client, 1 unknown" in md  # an unexpected role value counts as unknown
    entry = record_to_dict(odd)
    assert entry["syntaxes_at_least"] is True and entry["endpoints_at_least"] is True
    assert entry["endpoints"] == [{"protseq": None, "endpoint": None}]


def test_empty_report_has_no_role_line():
    _data, pe, ndr, _records, _warnings = _mixed()
    assert "By role" not in markdown_report(pe, ndr, [], [], "T", "x.dll")
    assert "By role" not in plaintext_report(pe, ndr, [], [], "T", "x.dll")


def test_metadata_entries_carry_the_role():
    _data, pe, ndr, records, _warnings = _mixed()
    summary = metadata_summary(pe, ndr, records)
    assert sorted(entry["role"] for entry in summary["interfaces"]) == ["client", "server", "unknown"]
    assert summary["version"] == 2


def test_public_count_phrase():
    assert count_phrase(None, True) == "unknown"
    assert count_phrase(3, True) == "at least 3" and count_phrase(3, False) == "3"
