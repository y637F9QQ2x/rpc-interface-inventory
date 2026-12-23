"""Regression tests: declared counts that could not be read are reported, the endpoint report section is
bounded, and endpoint strings are escaped so the original bytes can be recovered."""

from __future__ import annotations

import dataclasses
import random
import re
import struct

import synthbin
from rpc_interface_inventory.core import interface as iface
from rpc_interface_inventory.core import report as rpt
from rpc_interface_inventory.core.interface import EndpointRecord, walk
from rpc_interface_inventory.core.ndr_scan import NDR32_GUID, NDR64_GUID, scan
from rpc_interface_inventory.core.pe import PeImage
from rpc_interface_inventory.core.report import markdown_report, plaintext_report, record_to_dict


def _walk(data: bytes):
    pe = PeImage.parse(data)
    ndr = scan(pe)
    records, warnings = walk(pe, ndr)
    return pe, ndr, records, warnings


def _unresolved_syntax_array():
    """An x64 server declaring NDR32 + NDR64 whose MIDL_SERVER_INFO.pSyntaxInfo (slot 7) does not resolve."""
    spec = synthbin.InterfaceSpec(syntaxes=[NDR32_GUID, NDR64_GUID], flags=0x06000000)
    result = synthbin.build_file("x64", [spec])
    pe = PeImage.parse(result.data)
    info = pe.rva_to_offset(result.placed[0].interpreter_rva)
    data = bytearray(result.data)
    struct.pack_into("<Q", data, info + 7 * 8, pe.image_base + 0x7FFF0000)
    return bytes(data)


def test_unresolved_syntax_array_is_flagged_at_least_and_keeps_the_declared_count():
    pe, ndr, records, warnings = _walk(_unresolved_syntax_array())
    record = records[0]
    assert record.syntaxes == ()
    assert record.syntaxes_truncated is True and record.syntax_count == 2
    entry = record_to_dict(record)
    assert entry["syntaxes"] == [] and entry["syntaxes_at_least"] is True and entry["syntax_count"] == 2
    md = markdown_report(pe, ndr, records, warnings, "T", "x.dll")
    text = plaintext_report(pe, ndr, records, warnings, "T", "x.dll")
    assert "none read (declares 2)" in md and "syntaxes=none read (declares 2)" in text


def test_null_syntax_array_with_a_declared_count_is_flagged_at_least():
    """A NULL pSyntaxInfo (slot 7 = 0) with nCount > 0 is reported like an unresolved pointer."""
    spec = synthbin.InterfaceSpec(syntaxes=[NDR32_GUID, NDR64_GUID], flags=0x06000000)
    result = synthbin.build_file("x64", [spec])
    pe = PeImage.parse(result.data)
    info = pe.rva_to_offset(result.placed[0].interpreter_rva)
    data = bytearray(result.data)
    struct.pack_into("<Q", data, info + 7 * 8, 0)
    pe, ndr, records, warnings = _walk(bytes(data))
    record = records[0]
    assert record.syntaxes == ()
    assert record.syntaxes_truncated is True and record.syntax_count == 2
    assert any("pointer is NULL" in note and "declares 2" in note for note in record.notes)
    entry = record_to_dict(record)
    assert entry["syntaxes"] == [] and entry["syntaxes_at_least"] is True and entry["syntax_count"] == 2
    md = markdown_report(pe, ndr, records, warnings, "T", "x.dll")
    text = plaintext_report(pe, ndr, records, warnings, "T", "x.dll")
    assert "none read (declares 2)" in md and "syntaxes=none read (declares 2)" in text


def test_zero_syntax_count_with_a_null_array_is_not_flagged():
    spec = synthbin.InterfaceSpec(syntaxes=[NDR32_GUID], flags=0x06000000)
    result = synthbin.build_file("x64", [spec])
    pe = PeImage.parse(result.data)
    info = pe.rva_to_offset(result.placed[0].interpreter_rva)
    data = bytearray(result.data)
    struct.pack_into("<Q", data, info + 6 * 8, 0)
    struct.pack_into("<Q", data, info + 7 * 8, 0)
    _pe, _ndr, records, _warnings = _walk(bytes(data))
    assert records[0].syntaxes == () and records[0].syntaxes_truncated is False
    assert records[0].syntax_count == 0


def test_syntax_count_is_exported_when_read_and_null_when_not_read():
    specs = [synthbin.InterfaceSpec(uuid="11111111-1111-1111-1111-111111111111", syntaxes=[NDR32_GUID]),
             synthbin.InterfaceSpec(uuid="33333333-3333-3333-3333-333333333333", with_interpreter=False)]
    _pe, _ndr, records, _warnings = _walk(synthbin.build_file("x64", specs).data)
    by_uuid = {r.interface_uuid[:8]: record_to_dict(r) for r in records}
    assert by_uuid["11111111"]["syntax_count"] == 1 and by_uuid["11111111"]["syntaxes_at_least"] is False
    assert by_uuid["33333333"]["syntax_count"] is None


def test_unresolved_endpoint_array_is_flagged_and_reported():
    spec = synthbin.InterfaceSpec(endpoint_count=3)
    pe, ndr, records, warnings = _walk(synthbin.build_file("x64", [spec]).data)
    record = records[0]
    assert record.endpoint_count == 3 and record.endpoints == () and record.endpoints_truncated is True
    assert record_to_dict(record)["endpoints_at_least"] is True
    md = markdown_report(pe, ndr, records, warnings, "T", "x.dll")
    text = plaintext_report(pe, ndr, records, warnings, "T", "x.dll")
    assert "## Static endpoints" in md and "the interface declares 3; at least 0 were read" in md
    assert "Static endpoints:" in text and "the interface declares 3; at least 0 were read" in text


def test_report_mentions_dropped_endpoints_even_without_the_flag():
    spec = synthbin.InterfaceSpec(endpoint_count=3)
    pe, ndr, records, warnings = _walk(synthbin.build_file("x64", [spec]).data)
    unflagged = dataclasses.replace(records[0], endpoints_truncated=False)
    md = markdown_report(pe, ndr, [unflagged], warnings, "T", "x.dll")
    assert "the interface declares 3; at least 0 were read" in md


def test_endpoint_report_section_is_capped_with_an_at_least_line():
    spec = synthbin.InterfaceSpec(endpoints=[(b"ncalrpc\x00", b"e\x00")])
    pe, ndr, records, warnings = _walk(synthbin.build_file("x64", [spec]).data)
    many = tuple(EndpointRecord("ncalrpc", "A" * 200) for _ in range(rpt.MAX_REPORT_ENDPOINT_LINES + 44))
    big = dataclasses.replace(records[0], endpoint_count=len(many), endpoints=many)
    md = markdown_report(pe, ndr, [big], warnings, "T", "x.dll")
    text = plaintext_report(pe, ndr, [big], warnings, "T", "x.dll")
    assert md.count("ncalrpc AAAA") == rpt.MAX_REPORT_ENDPOINT_LINES
    assert text.count("ncalrpc AAAA") == rpt.MAX_REPORT_ENDPOINT_LINES
    assert "and at least 44 more endpoint lines; see the JSON export" in md
    assert "and at least 44 more endpoint lines; see the JSON export" in text
    # the JSON keeps every endpoint that was read
    assert len(record_to_dict(big)["endpoints"]) == len(many)
    # a small section has no extra line
    small = markdown_report(pe, ndr, records, warnings, "T", "x.dll")
    assert "more endpoint lines" not in small


def test_many_interfaces_sharing_one_endpoint_array_stay_bounded():
    # A crafted image packs many interfaces, each declaring the per-interface maximum of endpoints; the shared
    # budget bounds what is read and the report caps what is shown.
    assert iface.MAX_TOTAL_ENDPOINTS <= 4096
    endpoints = [(b"ncacn_np\x00", b"\\pipe\\" + b"P" * 200 + b"\x00")] * 64
    specs = [synthbin.InterfaceSpec(uuid=f"{n:08x}-1111-1111-1111-111111111111", endpoints=endpoints)
             for n in range(80)]
    pe, ndr, records, warnings = _walk(synthbin.build_file("x64", specs).data)
    assert sum(len(r.endpoints) for r in records) == min(80 * 64, iface.MAX_TOTAL_ENDPOINTS)
    assert any("static-endpoint budget" in w for w in warnings)
    md = markdown_report(pe, ndr, records, warnings, "T", "x.dll")
    assert md.count("ncacn\\_np") <= rpt.MAX_REPORT_ENDPOINT_LINES
    assert "more endpoint lines" in md


# --------------------------------------------------------------------------- reversible escaping


_ESCAPE = re.compile(r"\\x([0-9a-fA-F]{2})")


def _unescape(text: str) -> bytes:
    """The reader's rule: every ``\\xNN`` is one byte, every other character is itself."""
    out = bytearray()
    index = 0
    while index < len(text):
        match = _ESCAPE.match(text, index)
        if match:
            out.append(int(match.group(1), 16))
            index = match.end()
        else:
            out.append(ord(text[index]))
            index += 1
    return bytes(out)


def test_literal_backslash_x_and_a_raw_byte_render_differently():
    # the probe case: the literal text \pipe\xff versus \pipe followed by byte 0xFF
    literal = iface._escape_text(b"\\pipe\\xff")
    byte = iface._escape_text(b"\\pipe\xff")
    assert literal != byte
    assert literal == "\\pipe\\x5cxff" and byte == "\\pipe\\xff"
    assert _unescape(literal) == b"\\pipe\\xff" and _unescape(byte) == b"\\pipe\xff"


def test_ordinary_pipe_names_stay_readable():
    assert iface._escape_text(b"\\pipe\\efsrpc") == "\\pipe\\efsrpc"
    assert iface._escape_text(b"\\pipe\\x") == "\\pipe\\x"  # no two hex digits follow, so no escape
    assert iface._escape_text(b"\\pipe\\xg1") == "\\pipe\\xg1"
    assert iface._escape_text(b"a\\") == "a\\"
    assert iface._escape_text(b"\\XFF") == "\\XFF"  # only a lowercase x forms an escape
    assert iface._escape_text(b"\\xAb") == "\\x5cxAb"


def test_escaping_is_reversible_for_random_bytes():
    rng = random.Random(0x5C)
    alphabet = b"\\x0123456789abcdefABCDEFg \x00\x01\x7f\x80\xff"
    for _ in range(3000):
        raw = bytes(rng.choice(alphabet) for _ in range(rng.randrange(0, 12)))
        text = iface._escape_text(raw)
        assert all(0x20 <= ord(char) < 0x7F for char in text)
        assert _unescape(text) == raw, (raw, text)


def test_endpoint_strings_from_the_file_are_escaped_reversibly():
    spec = synthbin.InterfaceSpec(endpoints=[(b"ncacn_np\x00", b"\\pipe\\xff\x00"),
                                             (b"ncacn_np\x00", b"\\pipe\xff\x00")])
    _pe, _ndr, records, _warnings = _walk(synthbin.build_file("x64", [spec]).data)
    first, second = records[0].endpoints
    assert first.endpoint != second.endpoint
    assert _unescape(first.endpoint) == b"\\pipe\\xff" and _unescape(second.endpoint) == b"\\pipe\xff"
