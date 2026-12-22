"""Tests for the RPC_SERVER_INTERFACE walker."""

from __future__ import annotations

import struct

import pytest

import synthbin
from rpc_interface_inventory.core import interface as iface
from rpc_interface_inventory.core.errors import ParseError
from rpc_interface_inventory.core.interface import (MAX_INTERFACES, MAX_OPNUMS, MAX_TOTAL_HANDLERS, format_guid,
                                                    walk)
from rpc_interface_inventory.core.ndr_scan import NDR32_GUID, NdrScan, scan
from rpc_interface_inventory.core.pe import PeImage

_INTERP_OFFSET = {4: 60, 8: 80}
_DISPATCH_FIELD = {4: 44, 8: 48}


def _analyze(data: bytes):
    pe = PeImage.parse(data)
    ndr = scan(pe)
    return pe, walk(pe, ndr)


def _patch_pointer(data: bytes, pe: PeImage, rva: int, field: int, value_va: int) -> bytes:
    out = bytearray(data)
    offset = pe.rva_to_offset(rva) + field
    struct.pack_into("<Q" if pe.pointer_size == 8 else "<I", out, offset, value_va)
    return bytes(out)


@pytest.mark.parametrize("arch", ["x86", "x64", "arm64"])
def test_full_chain_recovered(arch):
    result = synthbin.simple_file(arch)
    pe, (records, warnings) = _analyze(result.data)
    assert warnings == []
    assert len(records) == 1
    record = records[0]
    placed = result.placed[0]
    assert record.interface_uuid == placed.uuid
    assert record.interface_version == "2.1"
    assert record.transfer_syntax_uuid == NDR32_GUID
    assert record.transfer_syntax_version == "2.0"
    assert record.length == (0x44 if pe.pointer_size == 4 else 0x60)
    assert record.rva == placed.interface_rva
    assert record.section == ".rdata"
    assert record.dispatch_table_rva == placed.dispatch_table_rva
    assert record.opnum_count == placed.opnum_count and record.opnum_count_truncated is False
    assert record.interpreter_info_rva == placed.interpreter_rva
    assert record.server_info_dispatch_rva == placed.server_dispatch_rva
    assert record.proc_format_string_rva == placed.proc_format_rva
    assert record.type_format_string_rva == placed.type_format_rva
    assert [r for r in record.handler_rvas] == placed.handler_rvas
    assert record.handlers_truncated is False and record.notes == ()


def test_format_guid():
    raw = synthbin.guid_bytes("12345678-1234-1234-1234-1234567890ab")
    assert format_guid(raw) == "12345678-1234-1234-1234-1234567890ab"
    with pytest.raises(ValueError):
        format_guid(b"\x00" * 15)


def test_multiple_interfaces_sorted():
    specs = [synthbin.InterfaceSpec(uuid="11111111-1111-1111-1111-111111111111", opnum_count=1),
             synthbin.InterfaceSpec(uuid="22222222-2222-2222-2222-222222222222", opnum_count=2)]
    _pe, (records, _warn) = _analyze(synthbin.build_file("x64", specs).data)
    assert len(records) == 2
    assert [r.file_offset for r in records] == sorted(r.file_offset for r in records)
    assert {r.interface_uuid for r in records} == {s.uuid for s in specs}


def test_interface_without_interpreter():
    spec = synthbin.InterfaceSpec(with_interpreter=False, opnum_count=2)
    _pe, (records, _warn) = _analyze(synthbin.build_file("x64", [spec]).data)
    record = records[0]
    assert record.interpreter_info_rva is None
    assert record.proc_format_string_rva is None and record.type_format_string_rva is None
    assert record.handler_rvas == ()
    assert any("no interpreter" in note for note in record.notes)
    # the dispatch table still resolves and gives the opnum count
    assert record.opnum_count == 2


def test_interface_without_type_format_string():
    spec = synthbin.InterfaceSpec(with_type_format=False)
    _pe, (records, _warn) = _analyze(synthbin.build_file("x64", [spec]).data)
    assert records[0].type_format_string_rva is None
    assert records[0].proc_format_string_rva is not None


def test_interface_without_handlers():
    spec = synthbin.InterfaceSpec(with_handlers=False, opnum_count=3)
    _pe, (records, _warn) = _analyze(synthbin.build_file("x64", [spec]).data)
    record = records[0]
    assert record.handler_rvas == () and record.server_info_dispatch_rva is None
    assert record.opnum_count == 3  # the dispatch table count is still read


def test_interpreter_pointer_that_does_not_resolve():
    result = synthbin.simple_file("x64")
    pe = PeImage.parse(result.data)
    patched = _patch_pointer(result.data, pe, result.placed[0].interface_rva, _INTERP_OFFSET[8], 0x1)
    _pe, (records, _warn) = _analyze(patched)
    record = records[0]
    assert record.interpreter_info_rva is None
    assert any("does not resolve" in note for note in record.notes)


def test_dispatch_pointer_that_does_not_resolve():
    result = synthbin.simple_file("x64")
    pe = PeImage.parse(result.data)
    patched = _patch_pointer(result.data, pe, result.placed[0].interface_rva, _DISPATCH_FIELD[8],
                             pe.image_base + 0x0FFFFFFF)
    _pe, (records, _warn) = _analyze(patched)
    record = records[0]
    assert record.dispatch_table_rva == 0x0FFFFFFF
    assert record.opnum_count is None  # the table itself does not map


def test_opnum_count_and_handlers_truncated():
    result = synthbin.simple_file("x64")
    pe = PeImage.parse(result.data)
    dispatch_offset = pe.rva_to_offset(result.placed[0].dispatch_table_rva)
    data = bytearray(result.data)
    struct.pack_into("<I", data, dispatch_offset, MAX_OPNUMS + 100)  # DispatchTableCount
    _pe, (records, _warn) = _analyze(bytes(data))
    record = records[0]
    assert record.opnum_count == MAX_OPNUMS and record.opnum_count_truncated is True
    assert record.handlers_truncated is True


def test_wrong_length_is_rejected():
    result = synthbin.simple_file("x64")
    pe = PeImage.parse(result.data)
    data = bytearray(result.data)
    struct.pack_into("<I", data, pe.rva_to_offset(result.placed[0].interface_rva), 0x44)  # x86 length in an x64 file
    _pe, (records, _warn) = _analyze(bytes(data))
    assert records == []


def test_candidate_without_full_structure_is_rejected():
    # Truncate the file so the structure runs off the end: the candidate is dropped, not a crash.
    result = synthbin.simple_file("x64")
    pe = PeImage.parse(result.data)
    start = pe.rva_to_offset(result.placed[0].interface_rva)
    truncated = result.data[:start + 40]
    _pe, (records, _warn) = _analyze(bytes(truncated)) if truncated[:2] == b"MZ" else (None, ([], []))
    assert records == []


def test_walk_records_a_parse_error_per_candidate(monkeypatch):
    result = synthbin.simple_file("x64")
    pe = PeImage.parse(result.data)
    ndr = scan(pe)

    def boom(_pe, _start, _length, _budget):
        raise ParseError("synthetic", 0x10)

    monkeypatch.setattr(iface, "_record", boom)
    records, warnings = walk(pe, ndr)
    assert records == []
    assert warnings and "skipped a candidate interface" in warnings[0]


def test_walk_deduplicates_repeated_candidate_starts():
    result = synthbin.simple_file("x64")
    pe = PeImage.parse(result.data)
    real = scan(pe)
    start = real.candidate_starts[0]
    ndr = NdrScan(ndr32_offsets=real.ndr32_offsets, ndr64_offsets=(), candidate_starts=(start, start),
                  ndr32_truncated=False, ndr64_truncated=False)
    records, _warn = walk(pe, ndr)
    assert len(records) == 1


def test_validate_rejects_unknown_pointer_size():
    class _DummyPe:
        pointer_size = 16
    assert iface._validate(_DummyPe(), 0) is None


def test_validate_rejects_non_ndr_transfer_syntax():
    result = synthbin.simple_file("x64")
    pe = PeImage.parse(result.data)
    start = pe.rva_to_offset(result.placed[0].interface_rva)
    data = bytearray(result.data)
    data[start + 24:start + 40] = b"\x00" * 16  # keep the Length, wipe the transfer-syntax GUID
    pe2 = PeImage.parse(bytes(data))
    assert iface._validate(pe2, start) is None


def test_safe_pointer_out_of_range_returns_zero():
    pe = PeImage.parse(synthbin.simple_file("x64").data)
    assert iface._safe_pointer(pe, pe.size + 100) == 0


def test_shared_dispatch_chain_total_handlers_are_globally_bounded(monkeypatch):
    # Many interfaces sharing one large handler array must not multiply the per-interface opnum cap: the
    # aggregate handler-pointer output is bounded by the global budget, and the overflow is reported.
    monkeypatch.setattr(iface, "MAX_TOTAL_HANDLERS", 1000)
    data = synthbin.shared_chain_file(n_interfaces=20, dispatch_count=500)
    pe = PeImage.parse(data)
    records, warnings = walk(pe, scan(pe))
    assert len(records) == 20
    total = sum(len(record.handler_rvas) for record in records)
    assert total <= 1000  # not 20 * 500 = 10000
    assert any("handler-pointer budget" in w for w in warnings)
    assert any(record.handlers_truncated for record in records)


def test_shared_dispatch_chain_bounded_under_real_caps():
    # With the shipped caps, a crafted shared chain still produces a bounded aggregate (no OOM / hang path).
    data = synthbin.shared_chain_file(n_interfaces=40, dispatch_count=65536)
    pe = PeImage.parse(data)
    records, _warnings = walk(pe, scan(pe))
    assert sum(len(record.handler_rvas) for record in records) <= MAX_TOTAL_HANDLERS


def test_interface_count_is_capped(monkeypatch):
    monkeypatch.setattr(iface, "MAX_INTERFACES", 2)
    specs = [synthbin.InterfaceSpec(uuid=f"{n:08x}-1111-1111-1111-111111111111", opnum_count=1)
             for n in range(5)]
    pe = PeImage.parse(synthbin.build_file("x64", specs).data)
    records, warnings = walk(pe, scan(pe))
    assert len(records) == 2
    assert any("interface list hit its cap" in w for w in warnings)


def test_walk_reports_cap_warnings():
    result = synthbin.simple_file("x64")
    pe = PeImage.parse(result.data)
    object.__setattr__(pe, "section_count_truncated", True)
    ndr = NdrScan(ndr32_offsets=(1, 2), ndr64_offsets=(3,), candidate_starts=(), ndr32_truncated=True,
                  ndr64_truncated=True)
    _records, warnings = walk(pe, ndr)
    assert any("section table was clamped" in w for w in warnings)
    assert any("NDR32 GUID scan hit its cap" in w for w in warnings)
    assert any("NDR64 GUID scan hit its cap" in w for w in warnings)


def test_handlers_truncated_when_opnum_count_clamped_with_readable_array(monkeypatch):
    # A-A2: DispatchTableCount above MAX_OPNUMS with every clamped slot readable must still flag the handler
    # list "at least N" (the slots past the cap were dropped).
    monkeypatch.setattr(iface, "MAX_OPNUMS", 2)
    spec = synthbin.InterfaceSpec(opnum_count=3)
    _pe, (records, _warn) = _analyze(synthbin.build_file("x64", [spec]).data)
    record = records[0]
    assert record.opnum_count == 2 and record.opnum_count_truncated is True
    assert len(record.handler_rvas) == 2
    assert record.handlers_truncated is True


def test_handlers_not_truncated_when_count_fits():
    _pe, (records, _warn) = _analyze(synthbin.build_file("x64", [synthbin.InterfaceSpec(opnum_count=3)]).data)
    assert records[0].opnum_count_truncated is False and records[0].handlers_truncated is False


def test_walk_result_carries_the_interface_cap_flag(monkeypatch):
    # A-A1: the cap flag is structured, not only a warning string; walk() keeps its two-value shape.
    monkeypatch.setattr(iface, "MAX_INTERFACES", 2)
    specs = [synthbin.InterfaceSpec(uuid=f"{n:08x}-1111-1111-1111-111111111111", opnum_count=1)
             for n in range(5)]
    pe = PeImage.parse(synthbin.build_file("x64", specs).data)
    result = iface.walk_result(pe, scan(pe))
    assert len(result.records) == 2 and result.interfaces_truncated is True
    records, warnings = walk(pe, scan(pe))
    assert records == result.records and warnings == result.warnings
    small = PeImage.parse(synthbin.simple_file("x64").data)
    assert iface.walk_result(small, scan(small)).interfaces_truncated is False


def test_no_interpreter_note_uses_the_midl_terms():
    # D-D3: an absent InterpreterInfo means hand-written or /Os (mixed-mode, non-stubless) stubs.
    spec = synthbin.InterfaceSpec(with_interpreter=False, opnum_count=1)
    _pe, (records, _warn) = _analyze(synthbin.build_file("x64", [spec]).data)
    note = next(note for note in records[0].notes if "no interpreter" in note)
    assert "non-stubless" in note and "/Os" in note


def test_oversized_size_of_headers_does_not_override_the_section_map():
    # A-A4: SizeOfHeaders larger than the first section's PointerToRawData (legal for the loader) must not
    # turn section bytes into header identity mappings.
    result = synthbin.simple_file("x64")
    pe = PeImage.parse(result.data)
    placed = result.placed[0]
    offset = pe.rva_to_offset(placed.interface_rva)
    data = bytearray(result.data)
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    struct.pack_into("<I", data, pe_off + 24 + 60, len(data))  # SizeOfHeaders covers the whole file
    crafted = PeImage.parse(bytes(data))
    assert crafted.size_of_headers > min(s.raw_pointer for s in crafted.sections)
    assert crafted.offset_to_rva(offset) == placed.interface_rva
    assert crafted.rva_to_offset(placed.interface_rva) == offset
    _crafted, (records, _warn) = _analyze(bytes(data))
    assert records[0].rva == placed.interface_rva
    assert records[0].section != ""
    assert records[0].handler_rvas == tuple(placed.handler_rvas)
