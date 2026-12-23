"""Tests for the client/server role, NDR64-only anchoring, per-interface syntax information and static endpoints."""

from __future__ import annotations

import struct

import pytest

import synthbin
from rpc_interface_inventory.core import interface as iface
from rpc_interface_inventory.core import inventory
from rpc_interface_inventory.core.interface import (ROLE_CLIENT, ROLE_SERVER, ROLE_UNKNOWN, EndpointRecord,
                                                    flag_names, walk, walk_result)
from rpc_interface_inventory.core.ndr_scan import NDR32_GUID, NDR64_GUID, TRANSFER_SYNTAX_FIELD_OFFSET, scan
from rpc_interface_inventory.core.pe import PeImage

_PTR_FIELDS = {4: {"dispatch": 44, "endpoints": 52, "interp": 60},
               8: {"dispatch": 48, "endpoints": 64, "interp": 80}}


def _records(data: bytes):
    pe = PeImage.parse(data)
    return pe, walk(pe, scan(pe))


def _pack_ptr(pe: PeImage, data: bytearray, offset: int, value: int) -> None:
    struct.pack_into("<Q" if pe.pointer_size == 8 else "<I", data, offset, value)


def _map_last_section_to_file_end(data: bytearray) -> int:
    """Grow the last section's VirtualSize to its raw size; returns the RVA 8 bytes before the end of the file."""
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    count, opt = struct.unpack_from("<H", data, pe_off + 6)[0], struct.unpack_from("<H", data, pe_off + 20)[0]
    header = pe_off + 24 + opt + (count - 1) * 40
    raw_size = struct.unpack_from("<I", data, header + 16)[0]
    struct.pack_into("<I", data, header + 8, raw_size)
    return struct.unpack_from("<I", data, header + 12)[0] + raw_size - 8


# --------------------------------------------------------------------------- roles


@pytest.mark.parametrize("arch", ["x86", "x64", "arm64"])
def test_client_interface_is_labelled_and_read_as_proxy_info(arch):
    spec = synthbin.InterfaceSpec(kind="client", syntaxes=[NDR32_GUID, NDR64_GUID], flags=0x02000000)
    result = synthbin.build_file(arch, [spec])
    _pe, (records, warnings) = _records(result.data)
    assert warnings == [] and len(records) == 1
    record, placed = records[0], result.placed[0]
    assert record.role == ROLE_CLIENT
    assert record.dispatch_table_rva is None and record.opnum_count is None
    assert record.interpreter_info_rva == placed.interpreter_rva
    # the server-only fields stay absent instead of holding the ProcFormatString / FormatStringOffset values
    assert record.server_info_dispatch_rva is None and record.handler_rvas == ()
    assert record.proc_format_string_rva == placed.proc_format_rva
    assert record.type_format_string_rva == placed.type_format_rva
    assert [s.transfer_syntax_uuid for s in record.syntaxes] == [NDR32_GUID, NDR64_GUID]
    assert record.syntaxes_truncated is False
    assert record.syntaxes[0].proc_format_string_rva == placed.syntax_infos[0]["proc_rva"]
    assert record.syntaxes[1].proc_format_string_rva is None
    assert record.syntaxes[1].format_string_offset_rva == placed.syntax_infos[1]["offsets_rva"]
    assert not any("role unknown" in note for note in record.notes)


def test_client_without_interpreter_has_a_client_note():
    spec = synthbin.InterfaceSpec(kind="client", with_interpreter=False)
    _pe, (records, _warn) = _records(synthbin.build_file("x86", [spec]).data)
    record = records[0]
    assert record.role == ROLE_CLIENT and record.interpreter_info_rva is None
    assert any("client interface with no interpreter information" in note for note in record.notes)
    assert not any("/Os" in note for note in record.notes)


def test_callback_client_with_dispatch_table_is_a_client():
    spec = synthbin.InterfaceSpec(kind="callback_client", opnum_count=2)
    result = synthbin.build_file("x64", [spec])
    _pe, (records, _warn) = _records(result.data)
    record = records[0]
    assert record.role == ROLE_CLIENT
    assert record.dispatch_table_rva == result.placed[0].dispatch_table_rva and record.opnum_count == 2
    assert record.handler_rvas == () and record.server_info_dispatch_rva is None
    assert record.proc_format_string_rva == result.placed[0].proc_format_rva


@pytest.mark.parametrize("arch", ["x86", "x64"])
def test_server_role_and_syntax_info(arch):
    spec = synthbin.InterfaceSpec(syntaxes=[NDR32_GUID, NDR64_GUID], flags=0x06000001)
    result = synthbin.build_file(arch, [spec])
    _pe, (records, _warn) = _records(result.data)
    record, placed = records[0], result.placed[0]
    assert record.role == ROLE_SERVER
    assert record.handler_rvas == tuple(placed.handler_rvas)
    assert [s.transfer_syntax_uuid for s in record.syntaxes] == [NDR32_GUID, NDR64_GUID]
    assert record.syntaxes[0].transfer_syntax_version == "2.0" and record.syntaxes[1].transfer_syntax_version == "1.0"
    assert record.syntaxes[0].type_format_string_rva == placed.syntax_infos[0]["type_rva"]
    assert record.syntaxes[1].format_string_offset_rva == placed.syntax_infos[1]["offsets_rva"]
    assert flag_names(record.flags) == ("RPC_INTERFACE_HAS_PIPES", "RPCFLG_HAS_MULTI_SYNTAXES",
                                        "RPCFLG_HAS_CALLBACK")


def test_classic_server_has_no_syntax_list_and_keeps_its_fields():
    result = synthbin.simple_file("x64")
    _pe, (records, _warn) = _records(result.data)
    record = records[0]
    assert record.role == ROLE_SERVER and record.syntaxes == () and record.syntaxes_truncated is False
    assert record.endpoint_count == 0 and record.endpoints == () and record.endpoints_truncated is False


def test_dispatch_table_without_interpreter_is_unknown():
    spec = synthbin.InterfaceSpec(with_interpreter=False)
    _pe, (records, _warn) = _records(synthbin.build_file("x64", [spec]).data)
    record = records[0]
    assert record.role == ROLE_UNKNOWN
    assert any("role unknown" in note for note in record.notes)
    assert any("no interpreter information" in note for note in record.notes)


def test_server_info_without_handler_array_is_unknown():
    spec = synthbin.InterfaceSpec(with_handlers=False)
    _pe, (records, _warn) = _records(synthbin.build_file("x64", [spec]).data)
    assert records[0].role == ROLE_UNKNOWN and records[0].syntaxes == ()


def test_interpreter_matching_both_shapes_is_unknown():
    # A server info whose fourth slot also leads to an NDR GUID matches both shapes: the role is not guessed.
    result = synthbin.simple_file("x64")
    pe = PeImage.parse(result.data)
    placed = result.placed[0]
    data = bytearray(result.data)
    info_offset = pe.rva_to_offset(placed.interpreter_rva)
    _pack_ptr(pe, data, info_offset + 3 * 8, pe.image_base + placed.interface_rva + TRANSFER_SYNTAX_FIELD_OFFSET)
    _pe, (records, _warn) = _records(bytes(data))
    record = records[0]
    assert record.role == ROLE_UNKNOWN
    # the fields are still read with the server layout, as before the role existed
    assert record.server_info_dispatch_rva == placed.server_dispatch_rva
    assert record.handler_rvas == tuple(placed.handler_rvas)


def test_unresolvable_interpreter_with_dispatch_table_is_unknown():
    result = synthbin.simple_file("x64")
    pe = PeImage.parse(result.data)
    data = bytearray(result.data)
    _pack_ptr(pe, data, pe.rva_to_offset(result.placed[0].interface_rva) + _PTR_FIELDS[8]["interp"], 0x1)
    _pe, (records, _warn) = _records(bytes(data))
    assert records[0].role == ROLE_UNKNOWN
    assert any("does not resolve" in note for note in records[0].notes)


def test_interpreter_inside_the_image_but_outside_the_file_bytes():
    # The pointer maps to an RVA (so it has an RVA) but no file bytes back it: absent, never guessed.
    result = synthbin.simple_file("x64")
    pe = PeImage.parse(result.data)
    data = bytearray(result.data)
    _pack_ptr(pe, data, pe.rva_to_offset(result.placed[0].interface_rva) + _PTR_FIELDS[8]["interp"],
              pe.image_base + 0x00F00000)
    _pe, (records, _warn) = _records(bytes(data))
    record = records[0]
    assert record.role == ROLE_UNKNOWN and record.interpreter_info_rva == 0x00F00000
    assert any("does not resolve" in note for note in record.notes)


def test_client_proxy_info_pointer_outside_the_file():
    spec = synthbin.InterfaceSpec(kind="client")
    result = synthbin.build_file("x64", [spec])
    pe = PeImage.parse(result.data)
    data = bytearray(result.data)
    _pack_ptr(pe, data, pe.rva_to_offset(result.placed[0].interface_rva) + _PTR_FIELDS[8]["interp"],
              pe.image_base + 0x00F00000)
    _pe, (records, _warn) = _records(bytes(data))
    record = records[0]
    assert record.role == ROLE_CLIENT and record.proc_format_string_rva is None and record.syntaxes == ()
    assert any("does not resolve" in note for note in record.notes)


def test_client_proxy_info_with_empty_pointers():
    spec = synthbin.InterfaceSpec(kind="client", syntaxes=[])
    result = synthbin.build_file("x64", [spec])
    pe = PeImage.parse(result.data)
    data = bytearray(result.data)
    info = pe.rva_to_offset(result.placed[0].interpreter_rva)
    _pack_ptr(pe, data, info, 0)  # pStubDesc
    _pack_ptr(pe, data, info + 8, 0)  # ProcFormatString
    _pe, (records, _warn) = _records(bytes(data))
    record = records[0]
    assert record.role == ROLE_CLIENT
    assert record.proc_format_string_rva is None and record.type_format_string_rva is None
    assert record.syntaxes == () and record.syntaxes_truncated is False


def test_flag_names():
    assert flag_names(0) == ()
    assert flag_names(0x01000000) == ()  # an unnamed bit stays visible only in the hex value
    assert flag_names(0x04000001) == ("RPC_INTERFACE_HAS_PIPES", "RPCFLG_HAS_CALLBACK")


def test_is_code_and_transfer_syntax_helpers_reject_null():
    pe = PeImage.parse(synthbin.simple_file("x64").data)
    assert iface._is_code(pe, 0) is False
    assert iface._points_at_transfer_syntax(pe, 0) is False


# --------------------------------------------------------------------------- NDR64-only anchoring


@pytest.mark.parametrize("arch", ["x86", "x64", "arm64"])
def test_ndr64_only_interfaces_are_found(arch):
    specs = [synthbin.InterfaceSpec(uuid="ead694ed-2243-44cb-a9dc-85d3ba934dab", transfer_syntax=NDR64_GUID,
                                    syntaxes=[NDR64_GUID]),
             synthbin.InterfaceSpec(uuid="ead694ed-2243-44cb-a9dc-85d3ba934dab", transfer_syntax=NDR64_GUID,
                                    kind="client")]
    result = synthbin.build_file(arch, specs)
    pe = PeImage.parse(result.data)
    ndr = scan(pe)
    assert ndr.candidate_starts == tuple(o - TRANSFER_SYNTAX_FIELD_OFFSET for o in ndr.ndr32_offsets)
    assert len(ndr.ndr64_candidate_starts) == len(ndr.ndr64_offsets) >= 2
    records, _warn = walk(pe, ndr)
    assert len(records) == 2
    assert {r.role for r in records} == {ROLE_SERVER, ROLE_CLIENT}
    assert all(r.transfer_syntax_uuid == NDR64_GUID and r.transfer_syntax_version == "1.0" for r in records)
    assert [r.rva for r in records] == sorted(p.interface_rva for p in result.placed)


def test_ndr64_marker_alone_is_not_an_interface():
    data = synthbin.build_file("x64", specs=[], ndr64=True).data
    report = inventory(data)
    assert report["interface_count"] == 0 and report["ndr64_present"] is True


def test_ndr64_anchor_drops_offsets_before_the_file_start():
    from rpc_interface_inventory.core.ndr_scan import _anchor

    assert _anchor([0, 23, 24, 100]) == [0, 76]


# --------------------------------------------------------------------------- static endpoints


@pytest.mark.parametrize("arch", ["x86", "x64"])
def test_static_endpoints_are_read(arch):
    spec = synthbin.InterfaceSpec(endpoints=[(b"ncacn_np\x00", b"\\pipe\\efsrpc\x00"), (b"ncalrpc\x00", None),
                                             (b"nc\x01x\x00", b"\x00")])
    _pe, (records, _warn) = _records(synthbin.build_file(arch, [spec]).data)
    record = records[0]
    assert record.endpoint_count == 3 and record.endpoints_truncated is False
    assert record.endpoints == (EndpointRecord("ncacn_np", "\\pipe\\efsrpc"), EndpointRecord("ncalrpc", None),
                                EndpointRecord("nc\\x01x", ""))


def test_long_endpoint_string_is_cut_and_noted():
    spec = synthbin.InterfaceSpec(endpoints=[(b"A" * 300 + b"\x00", b"e\x00")])
    _pe, (records, _warn) = _records(synthbin.build_file("x64", [spec]).data)
    record = records[0]
    assert record.endpoints[0].protseq == "A" * iface.MAX_ENDPOINT_TEXT
    assert any("no terminating NUL" in note for note in record.notes)


def test_endpoint_count_cap_reports_at_least(monkeypatch):
    monkeypatch.setattr(iface, "MAX_ENDPOINTS", 1)
    spec = synthbin.InterfaceSpec(endpoints=[(b"a\x00", b"b\x00"), (b"c\x00", b"d\x00")])
    _pe, (records, _warn) = _records(synthbin.build_file("x64", [spec]).data)
    record = records[0]
    assert record.endpoint_count == 2 and len(record.endpoints) == 1 and record.endpoints_truncated is True


def test_endpoint_budget_is_global_and_reported(monkeypatch):
    monkeypatch.setattr(iface, "MAX_TOTAL_ENDPOINTS", 1)
    specs = [synthbin.InterfaceSpec(uuid=f"{n:08x}-1111-1111-1111-111111111111", endpoints=[(b"a\x00", b"b\x00")])
             for n in range(2)]
    pe = PeImage.parse(synthbin.build_file("x64", specs).data)
    result = walk_result(pe, scan(pe))
    assert sum(len(r.endpoints) for r in result.records) == 1
    assert any(r.endpoints_truncated for r in result.records)
    assert any("static-endpoint budget" in w for w in result.warnings)


def test_endpoint_array_that_does_not_resolve():
    spec = synthbin.InterfaceSpec(endpoint_count=3)
    _pe, (records, _warn) = _records(synthbin.build_file("x64", [spec]).data)
    record = records[0]
    assert record.endpoint_count == 3 and record.endpoints == () and record.endpoints_truncated is True
    assert any("endpoint array does not resolve" in note for note in record.notes)


def test_endpoint_array_running_off_the_file_and_unmapped_strings():
    spec = synthbin.InterfaceSpec(endpoints=[(b"a\x00", b"b\x00")], endpoint_count=2)
    result = synthbin.build_file("x64", [spec])
    pe = PeImage.parse(result.data)
    data = bytearray(result.data)
    start = pe.rva_to_offset(result.placed[0].interface_rva)
    # point the array at the last 8 bytes of the file: the first entry (16 bytes) does not fit
    _pack_ptr(pe, data, start + _PTR_FIELDS[8]["endpoints"], pe.image_base + _map_last_section_to_file_end(data))
    _pe, (records, _warn) = _records(bytes(data))
    assert records[0].endpoints == () and records[0].endpoints_truncated is True
    # an entry whose string pointer leads outside the file bytes decodes to None
    single = synthbin.build_file("x64", [synthbin.InterfaceSpec(endpoints=[(b"a\x00", b"b\x00")])])
    pe2 = PeImage.parse(single.data)
    data2 = bytearray(single.data)
    start2 = pe2.rva_to_offset(single.placed[0].interface_rva)
    array_va = struct.unpack_from("<Q", data2, start2 + _PTR_FIELDS[8]["endpoints"])[0]
    _pack_ptr(pe2, data2, pe2.va_to_offset(array_va), pe2.image_base + 0x00F00000)
    _pe, (records2, _warn) = _records(bytes(data2))
    assert records2[0].endpoints == (EndpointRecord(None, "b"),) and records2[0].endpoints_truncated is False


def test_endpoint_count_unreadable_near_the_file_end():
    pe = PeImage.parse(synthbin.simple_file("x64").data)
    notes = []
    assert iface._endpoints(pe, pe.size - 10, iface._HandlerBudget(10), notes) == (None, (), False)


# --------------------------------------------------------------------------- syntax information caps


def test_syntax_cap_reports_at_least(monkeypatch):
    monkeypatch.setattr(iface, "MAX_SYNTAXES", 1)
    spec = synthbin.InterfaceSpec(syntaxes=[NDR32_GUID, NDR64_GUID])
    _pe, (records, _warn) = _records(synthbin.build_file("x64", [spec]).data)
    record = records[0]
    assert len(record.syntaxes) == 1 and record.syntaxes_truncated is True
    assert any("at least 1" in note and "MIDL_SYNTAX_INFO" in note for note in record.notes)


def test_syntax_array_that_does_not_resolve_or_runs_off_the_file():
    spec = synthbin.InterfaceSpec(syntaxes=[NDR32_GUID])
    result = synthbin.build_file("x64", [spec])
    pe = PeImage.parse(result.data)
    info = pe.rva_to_offset(result.placed[0].interpreter_rva)
    data = bytearray(result.data)
    _pack_ptr(pe, data, info + 7 * 8, pe.image_base + 0x00F00000)
    _pe, (records, _warn) = _records(bytes(data))
    assert records[0].syntaxes == () and records[0].syntaxes_truncated is True
    assert records[0].syntax_count == 1
    assert any("MIDL_SYNTAX_INFO array pointer does not resolve" in note for note in records[0].notes)
    data2 = bytearray(result.data)
    _pack_ptr(pe, data2, info + 7 * 8, pe.image_base + _map_last_section_to_file_end(data2))
    _pe, (records2, _warn) = _records(bytes(data2))
    assert records2[0].syntaxes == () and records2[0].syntaxes_truncated is True


def test_syntax_entry_with_empty_pointers():
    spec = synthbin.InterfaceSpec(syntaxes=[NDR64_GUID])
    result = synthbin.build_file("x64", [spec])
    pe = PeImage.parse(result.data)
    info = pe.rva_to_offset(result.placed[0].interpreter_rva)
    array = pe.va_to_offset(struct.unpack_from("<Q", result.data, info + 7 * 8)[0])
    data = bytearray(result.data)
    _pack_ptr(pe, data, array + 24 + 2 * 8, 0)  # FmtStringOffset
    _pe, (records, _warn) = _records(bytes(data))
    syntax = records[0].syntaxes[0]
    assert syntax.proc_format_string_rva is None and syntax.format_string_offset_rva is None
