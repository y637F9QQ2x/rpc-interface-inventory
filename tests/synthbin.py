"""Build synthetic PE files that carry RPC_SERVER_INTERFACE structures, in memory, for the tests.

No Windows DLL is redistributable, so the tests synthesize their own PE files:
a minimal but well-formed PE32 or PE32+ image with a ``.text`` and a ``.rdata``
section, into which this builder lays out an ``RPC_SERVER_INTERFACE`` and the
chain it points at (``RPC_DISPATCH_TABLE``, ``MIDL_SERVER_INFO``,
``MIDL_STUB_DESC``, the proc and type format strings, and a server-routine
handler array) exactly as MIDL and the Windows loader lay them out on disk.

The builder returns the file bytes and a plain record of the RVAs it placed so
the parser's output can be checked field by field.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

NDR32_GUID = "8a885d04-1ceb-11c9-9fe8-08002b104860"
NDR64_GUID = "71710533-beba-4937-8319-b5dbef9ccc36"

_ARCH = {
    "x86": {"machine": 0x014C, "magic": 0x10B, "ptr": 4, "base": 0x10000000},
    "x64": {"machine": 0x8664, "magic": 0x20B, "ptr": 8, "base": 0x180000000},
    "arm64": {"machine": 0xAA64, "magic": 0x20B, "ptr": 8, "base": 0x180000000},
}
_FILE_ALIGN = 0x200
_SECTION_ALIGN = 0x1000


def guid_bytes(text: str) -> bytes:
    parts = text.split("-")
    raw = bytes.fromhex("".join(parts))
    return raw[0:4][::-1] + raw[4:6][::-1] + raw[6:8][::-1] + raw[8:16]


def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) // alignment * alignment


@dataclass
class InterfaceSpec:
    """What one interface in the synthetic file should contain."""

    uuid: str = "906b0ce0-c70b-1067-b317-00dd010662da"
    version: Tuple[int, int] = (1, 0)
    flags: int = 0x04000000
    opnum_count: int = 3
    with_interpreter: bool = True
    with_handlers: bool = True
    with_type_format: bool = True
    #: ``"server"`` (MIDL_SERVER_INFO), ``"client"`` (no dispatch table, MIDL_STUBLESS_PROXY_INFO) or
    #: ``"callback_client"`` (a dispatch table and MIDL_STUBLESS_PROXY_INFO).
    kind: str = "server"
    #: The structure's own TransferSyntax GUID (NDR64 for an NDR64-only interface).
    transfer_syntax: str = NDR32_GUID
    #: Static ``(protseq, endpoint)`` byte strings (``None`` = a null pointer); ``None`` = no endpoint array.
    endpoints: Optional[List[Tuple[Optional[bytes], Optional[bytes]]]] = None
    #: Override ``RpcProtseqEndpointCount`` (defaults to ``len(endpoints)``).
    endpoint_count: Optional[int] = None
    #: Transfer-syntax GUIDs for a MIDL_SYNTAX_INFO array (``None`` = no array, the classic layout).
    syntaxes: Optional[List[str]] = None


@dataclass
class Placed:
    """Where the builder placed one interface (RVAs), for the tests to assert against."""

    uuid: str
    interface_rva: int
    dispatch_table_rva: Optional[int]
    interpreter_rva: Optional[int]
    server_dispatch_rva: Optional[int]
    proc_format_rva: Optional[int]
    type_format_rva: Optional[int]
    handler_rvas: List[int]
    opnum_count: int
    syntax_infos: List[Dict[str, Optional[int]]] = field(default_factory=list)
    format_offset_rva: Optional[int] = None


@dataclass
class BuildResult:
    data: bytes
    arch: str
    pointer_size: int
    image_base: int
    placed: List[Placed] = field(default_factory=list)
    ndr64: bool = False


class PeBuilder:
    def __init__(self, arch: str = "x64", image_base: Optional[int] = None) -> None:
        if arch not in _ARCH:
            raise ValueError(f"unknown arch {arch!r}")
        self.arch = arch
        self.info = _ARCH[arch]
        self.ptr = self.info["ptr"]
        self.image_base = self.info["base"] if image_base is None else image_base
        self.text = bytearray()
        self.rdata = bytearray()
        self.text_rva = 0x1000

    # -- section helpers
    @property
    def rdata_rva(self) -> int:
        return max(0x2000, _align(self.text_rva + len(self.text), _SECTION_ALIGN))

    def add_text(self, data: bytes, align: int = 16) -> int:
        while len(self.text) % align:
            self.text.append(0x90)
        rva = self.text_rva + len(self.text)
        self.text += data
        return rva

    def add_rdata(self, data: bytes, align: int = 8) -> int:
        while len(self.rdata) % align:
            self.rdata.append(0)
        rva = self.rdata_rva + len(self.rdata)
        self.rdata += data
        return rva

    def reserve_rdata(self, size: int, align: int = 8) -> int:
        return self.add_rdata(b"\x00" * size)

    def ptr_bytes(self, rva: Optional[int]) -> bytes:
        va = 0 if rva is None else self.image_base + rva
        return struct.pack("<Q" if self.ptr == 8 else "<I", va)

    # -- RPC structures
    def _handler_array(self, count: int) -> Tuple[int, List[int]]:
        rvas = [self.add_text(b"\xcc\xc3" + bytes(14)) for _ in range(count)]
        blob = b"".join(self.ptr_bytes(rva) for rva in rvas)
        array_rva = self.add_rdata(blob, align=self.ptr)
        return array_rva, rvas

    def _stub_desc(self, type_format_rva: Optional[int]) -> int:
        pointers = [0] * 9
        if type_format_rva is not None:
            pointers[8] = type_format_rva
        blob = b"".join(self.ptr_bytes(rva or None) for rva in pointers)
        return self.add_rdata(blob, align=self.ptr)

    def _syntax_infos(self, guids: List[str]) -> Tuple[Optional[int], List[Dict[str, Optional[int]]]]:
        """A MIDL_SYNTAX_INFO array, one entry per GUID; returns its RVA and the per-entry RVAs placed."""
        entries = []
        blob = bytearray()
        for guid in guids:
            ndr64 = guid == NDR64_GUID
            # NDR64 leaves ProcString and TypeString empty and points FmtStringOffset at a table of pointers.
            proc_rva = None if ndr64 else self.add_rdata(bytes([0x00, 0x48] + list(range(10))), align=2)
            type_rva = None if ndr64 else self.add_rdata(bytes([0x00, 0x02] + list(range(6))), align=2)
            offsets_rva = self.add_rdata(bytes(16), align=self.ptr)
            entry = bytearray(guid_bytes(guid) + struct.pack("<HH", 1 if ndr64 else 2, 0))
            while len(entry) % self.ptr:
                entry.append(0)
            for slot in (None, proc_rva, offsets_rva, type_rva, None, None, None):
                entry += self.ptr_bytes(slot)
            blob += entry
            entries.append({"proc_rva": proc_rva, "type_rva": type_rva, "offsets_rva": offsets_rva})
        if not guids:
            return None, entries
        return self.add_rdata(bytes(blob), align=self.ptr), entries

    def _syntax_id(self, guid: str) -> int:
        return self.add_rdata(guid_bytes(guid) + struct.pack("<HH", 2, 0), align=4)

    def _inline(self, value: int) -> bytes:
        return struct.pack("<Q" if self.ptr == 8 else "<I", value)

    def _server_info(self, spec: InterfaceSpec):
        """Build MIDL_SERVER_INFO and its chain; returns a dict of the RVAs placed."""
        handler_array_rva: Optional[int] = None
        placed_handlers: List[int] = []
        if spec.with_handlers and spec.opnum_count > 0:
            handler_array_rva, placed_handlers = self._handler_array(spec.opnum_count)
        proc_rva = self.add_rdata(bytes([0x00, 0x48] + list(range(20))), align=2)
        type_rva = self.add_rdata(bytes([0x00, 0x01] + list(range(16))), align=2) if spec.with_type_format else None
        stub_rva = self._stub_desc(type_rva)
        syntax_rva, syntax_entries = self._syntax_infos(spec.syntaxes or [])
        transfer_rva = self._syntax_id(spec.syntaxes[0]) if spec.syntaxes else None
        # The classic layout (no MIDL_SYNTAX_INFO array) leaves pTransferSyntax, nCount and pSyntaxInfo zero,
        # as MIDL emits it.
        count = len(spec.syntaxes) if spec.syntaxes else 0
        # MIDL_SERVER_INFO: pStubDesc, DispatchTable, ProcString, FmtStringOffset, ThunkTable,
        # pTransferSyntax, nCount, pSyntaxInfo
        slots = [stub_rva, handler_array_rva, proc_rva, None, None, transfer_rva, None, syntax_rva]
        blob = bytearray()
        for index, slot in enumerate(slots):
            if index == 6:  # nCount is an inline integer, not a pointer
                blob += self._inline(count)
            else:
                blob += self.ptr_bytes(slot)
        info_rva = self.add_rdata(bytes(blob), align=self.ptr)
        return {"info_rva": info_rva, "proc_rva": proc_rva, "type_rva": type_rva,
                "server_dispatch_rva": handler_array_rva, "handlers": placed_handlers, "syntaxes": syntax_entries}

    def _proxy_info(self, spec: InterfaceSpec):
        """Build MIDL_STUBLESS_PROXY_INFO (a client's interpreter information) and its chain."""
        proc_rva = self.add_rdata(bytes([0x00, 0x48] + list(range(12))), align=2)
        type_rva = self.add_rdata(bytes([0x00, 0x03] + list(range(8))), align=2) if spec.with_type_format else None
        stub_rva = self._stub_desc(type_rva)
        offsets_rva = self.add_rdata(bytes(8), align=2)
        guids = spec.syntaxes if spec.syntaxes is not None else [spec.transfer_syntax]
        syntax_rva, syntax_entries = self._syntax_infos(guids)
        transfer_rva = self._syntax_id(guids[0] if guids else spec.transfer_syntax)
        # MIDL_STUBLESS_PROXY_INFO: pStubDesc, ProcFormatString, FormatStringOffset, pTransferSyntax, nCount,
        # pSyntaxInfo
        blob = (self.ptr_bytes(stub_rva) + self.ptr_bytes(proc_rva) + self.ptr_bytes(offsets_rva)
                + self.ptr_bytes(transfer_rva) + self._inline(len(guids)) + self.ptr_bytes(syntax_rva))
        info_rva = self.add_rdata(blob, align=self.ptr)
        return {"info_rva": info_rva, "proc_rva": proc_rva, "type_rva": type_rva, "server_dispatch_rva": None,
                "handlers": [], "syntaxes": syntax_entries, "offsets_rva": offsets_rva}

    def _endpoint_array(self, spec: InterfaceSpec) -> Optional[int]:
        if spec.endpoints is None:
            return None
        blob = bytearray()
        for protseq, endpoint in spec.endpoints:
            for text in (protseq, endpoint):
                blob += self.ptr_bytes(None if text is None else self.add_rdata(text, align=1))
        return self.add_rdata(bytes(blob), align=self.ptr) if blob else None

    def _dispatch_table(self, count: int) -> int:
        thunk_rva = self.add_text(b"\xcc\xc3")
        array_rva = self.add_rdata(self.ptr_bytes(thunk_rva), align=self.ptr)
        if self.ptr == 8:
            blob = struct.pack("<I", count) + b"\x00\x00\x00\x00" + self.ptr_bytes(array_rva) + self.ptr_bytes(None)
        else:
            blob = struct.pack("<I", count) + self.ptr_bytes(array_rva) + self.ptr_bytes(None)
        return self.add_rdata(bytes(blob), align=self.ptr)

    def add_interface(self, spec: InterfaceSpec) -> Placed:
        dispatch_rva = None if spec.kind == "client" else self._dispatch_table(spec.opnum_count)
        interp_rva: Optional[int] = None
        proc_rva: Optional[int] = None
        type_rva: Optional[int] = None
        server_dispatch_rva: Optional[int] = None
        handlers: List[int] = []
        syntax_infos: List[Dict[str, Optional[int]]] = []
        offsets_rva: Optional[int] = None
        if spec.with_interpreter:
            info = self._server_info(spec) if spec.kind == "server" else self._proxy_info(spec)
            interp_rva = info["info_rva"]
            proc_rva = info["proc_rva"]
            type_rva = info["type_rva"]
            server_dispatch_rva = info["server_dispatch_rva"]
            handlers = info["handlers"]
            syntax_infos = info["syntaxes"]
            offsets_rva = info.get("offsets_rva")
        endpoints_rva = self._endpoint_array(spec)
        blob = self._interface_bytes(spec, dispatch_rva, interp_rva, endpoints_rva)
        interface_rva = self.add_rdata(blob, align=16)
        return Placed(uuid=spec.uuid, interface_rva=interface_rva, dispatch_table_rva=dispatch_rva,
                      interpreter_rva=interp_rva, server_dispatch_rva=server_dispatch_rva, proc_format_rva=proc_rva,
                      type_format_rva=type_rva, handler_rvas=handlers, opnum_count=spec.opnum_count,
                      syntax_infos=syntax_infos, format_offset_rva=offsets_rva)

    def _interface_bytes(self, spec: InterfaceSpec, dispatch_rva: Optional[int], interp_rva: Optional[int],
                         endpoints_rva: Optional[int] = None) -> bytes:
        length = 0x44 if self.ptr == 4 else 0x60
        out = bytearray(length)
        struct.pack_into("<I", out, 0, length)
        out[4:20] = guid_bytes(spec.uuid)
        struct.pack_into("<HH", out, 20, spec.version[0], spec.version[1])
        out[24:40] = guid_bytes(spec.transfer_syntax)
        struct.pack_into("<HH", out, 40, 1 if spec.transfer_syntax == NDR64_GUID else 2, 0)
        if self.ptr == 4:
            off = {"dispatch": 44, "count": 48, "endpoints": 52, "interp": 60, "flags": 64}
        else:
            off = {"dispatch": 48, "count": 56, "endpoints": 64, "interp": 80, "flags": 88}
        out[off["dispatch"]:off["dispatch"] + self.ptr] = self.ptr_bytes(dispatch_rva)
        count = spec.endpoint_count if spec.endpoint_count is not None else len(spec.endpoints or [])
        struct.pack_into("<I", out, off["count"], count)
        out[off["endpoints"]:off["endpoints"] + self.ptr] = self.ptr_bytes(endpoints_rva)
        out[off["interp"]:off["interp"] + self.ptr] = self.ptr_bytes(interp_rva)
        struct.pack_into("<I", out, off["flags"], spec.flags)
        return bytes(out)

    def add_ndr64_marker(self) -> int:
        """Place a loose NDR64 GUID in .rdata (as a multi-syntax interface's MIDL_SYNTAX_INFO would)."""
        return self.add_rdata(guid_bytes(NDR64_GUID), align=8)

    # -- final assembly
    def build(self) -> bytes:
        pe_offset = 0x80
        opt_size = 240 if self.ptr == 8 else 224
        section_table = pe_offset + 24 + opt_size
        sections = [("\x2etext", self.text_rva, len(self.text), self.text, 0x60000020),
                    (".rdata", self.rdata_rva, len(self.rdata), self.rdata, 0x40000040)]
        headers_end = section_table + len(sections) * 40
        size_of_headers = _align(headers_end, _FILE_ALIGN)
        raw_ptr = size_of_headers
        placed_sections = []
        for name, rva, vsize, content, chars in sections:
            raw_size = _align(len(content), _FILE_ALIGN)
            placed_sections.append((name, rva, vsize or 1, raw_size, raw_ptr, content, chars))
            raw_ptr += raw_size
        file_size = raw_ptr
        size_of_image = _align(self.rdata_rva + max(len(self.rdata), 1), _SECTION_ALIGN)
        out = bytearray(file_size)
        out[0:2] = b"MZ"
        struct.pack_into("<I", out, 0x3C, pe_offset)
        out[pe_offset:pe_offset + 4] = b"PE\x00\x00"
        struct.pack_into("<HHIIIHH", out, pe_offset + 4, self.info["machine"], len(sections), 0, 0, 0,
                         opt_size, 0x2022)
        optional = pe_offset + 24
        struct.pack_into("<H", out, optional, self.info["magic"])
        struct.pack_into("<I", out, optional + 16, self.text_rva)  # entry point
        if self.ptr == 8:
            struct.pack_into("<Q", out, optional + 24, self.image_base)
            struct.pack_into("<I", out, optional + 32, _SECTION_ALIGN)
            struct.pack_into("<I", out, optional + 36, _FILE_ALIGN)
            struct.pack_into("<I", out, optional + 56, size_of_image)
            struct.pack_into("<I", out, optional + 60, size_of_headers)
            struct.pack_into("<I", out, optional + 108, 16)
        else:
            struct.pack_into("<I", out, optional + 28, self.image_base)
            struct.pack_into("<I", out, optional + 32, _SECTION_ALIGN)
            struct.pack_into("<I", out, optional + 36, _FILE_ALIGN)
            struct.pack_into("<I", out, optional + 56, size_of_image)
            struct.pack_into("<I", out, optional + 60, size_of_headers)
            struct.pack_into("<I", out, optional + 92, 16)
        for index, (name, rva, vsize, raw_size, rptr, content, chars) in enumerate(placed_sections):
            entry = section_table + index * 40
            raw_name = name.encode("latin-1")[:8].ljust(8, b"\x00")
            struct.pack_into("<8sIIIIIIHHI", out, entry, raw_name, vsize, rva, raw_size, rptr, 0, 0, 0, 0, chars)
            out[rptr:rptr + len(content)] = content
        return bytes(out)


def build_file(arch: str = "x64", specs: Optional[List[InterfaceSpec]] = None, *, ndr64: bool = False,
               image_base: Optional[int] = None) -> BuildResult:
    """Build a PE file of ``arch`` holding the given interface specs (one default interface when none given)."""
    builder = PeBuilder(arch, image_base=image_base)
    if ndr64:
        builder.add_ndr64_marker()
    specs = specs if specs is not None else [InterfaceSpec()]
    placed = [builder.add_interface(spec) for spec in specs]
    return BuildResult(data=builder.build(), arch=arch, pointer_size=builder.ptr, image_base=builder.image_base,
                       placed=placed, ndr64=ndr64)


def simple_file(arch: str = "x64") -> BuildResult:
    return build_file(arch, [InterfaceSpec(uuid="12345678-1234-1234-1234-1234567890ab", version=(2, 1),
                                           opnum_count=4, flags=0x01000000)])


def shared_chain_file(n_interfaces: int, dispatch_count: int) -> bytes:
    """A crafted x64 PE where ``n_interfaces`` interface structs share ONE dispatch chain and handler array.

    This is the pointer-sharing shape that defeats a purely per-interface opnum
    cap: every interface points its dispatch table and interpreter info at the
    same structures, so a naive walker re-reads the one ``dispatch_count``-entry
    handler array once per interface.  Used to prove the walk's global
    handler-pointer budget bounds the aggregate work and output.
    """
    base = 0x180000000
    rdata = bytearray()

    def place(blob: bytes, align: int = 8) -> int:
        while len(rdata) % align:
            rdata.append(0)
        offset = len(rdata)
        rdata.extend(blob)
        return offset

    rdata_rva = 0x2000
    handler_target = base + 0x1000
    handler_off = place(b"".join(struct.pack("<Q", handler_target) for _ in range(dispatch_count)), 8)
    handler_va = base + rdata_rva + handler_off
    dispatch_off = place(struct.pack("<I", dispatch_count) + b"\x00\x00\x00\x00"
                         + struct.pack("<Q", base + 0x1000) + struct.pack("<Q", 0), 8)
    server_off = place(struct.pack("<Q", 0) + struct.pack("<Q", handler_va) + b"\x00" * 48, 8)
    dispatch_va = base + rdata_rva + dispatch_off
    server_va = base + rdata_rva + server_off
    for _ in range(n_interfaces):
        iface = bytearray(0x60)
        struct.pack_into("<I", iface, 0, 0x60)
        iface[4:20] = guid_bytes("11111111-1111-1111-1111-111111111111")
        iface[24:40] = guid_bytes(NDR32_GUID)
        struct.pack_into("<HH", iface, 40, 2, 0)
        struct.pack_into("<Q", iface, 48, dispatch_va)
        struct.pack_into("<Q", iface, 80, server_va)
        place(bytes(iface), 16)

    pe_off, opt = 0x80, 240
    section_table = pe_off + 24 + opt
    headers_end = section_table + 2 * 40
    size_of_headers = _align(headers_end, _FILE_ALIGN)
    text = b"\xcc\xc3" + bytes(14)
    text_raw = _align(len(text), _FILE_ALIGN)
    rdata_raw = _align(len(rdata), _FILE_ALIGN)
    out = bytearray(size_of_headers + text_raw + rdata_raw)
    out[0:2] = b"MZ"
    struct.pack_into("<I", out, 0x3C, pe_off)
    out[pe_off:pe_off + 4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", out, pe_off + 4, 0x8664, 2, 0, 0, 0, opt, 0x2022)
    optional = pe_off + 24
    struct.pack_into("<H", out, optional, 0x20B)
    struct.pack_into("<Q", out, optional + 24, base)
    struct.pack_into("<I", out, optional + 32, _SECTION_ALIGN)
    struct.pack_into("<I", out, optional + 36, _FILE_ALIGN)
    struct.pack_into("<I", out, optional + 56, _align(rdata_rva + max(len(rdata), 1), _SECTION_ALIGN))
    struct.pack_into("<I", out, optional + 60, size_of_headers)
    struct.pack_into("<I", out, optional + 108, 16)
    text_ptr, rdata_ptr = size_of_headers, size_of_headers + text_raw
    layout = [(b".text", 0x1000, len(text), text_raw, text_ptr, text, 0x60000020),
              (b".rdata", rdata_rva, len(rdata), rdata_raw, rdata_ptr, bytes(rdata), 0x40000040)]
    for index, (name, rva, vsize, raw_size, raw_ptr, content, chars) in enumerate(layout):
        entry = section_table + index * 40
        struct.pack_into("<8sIIIIIIHHI", out, entry, name.ljust(8, b"\x00"), vsize, rva, raw_size, raw_ptr,
                         0, 0, 0, 0, chars)
        out[raw_ptr:raw_ptr + len(content)] = content
    return bytes(out)


def loader_segments(data: bytes, base: int) -> list:
    """Fake ``Segment`` objects laid out as Binary Ninja's PE loader maps ``data`` at ``base``.

    The headers map at ``base`` and each section at ``base + VirtualAddress``,
    backed by the file bytes at its ``PointerToRawData``, so the fake view's
    ``get_address_for_data_offset`` answers as a loaded PE view does.
    """
    import binaryninja as bn
    from rpc_interface_inventory.core.pe import PeImage

    pe = PeImage.parse(data)
    headers = min(pe.size_of_headers, len(data))
    segments = [bn.Segment(base, headers, data_length=headers, data_offset=0)]
    for section in pe.sections:
        segments.append(bn.Segment(base + section.virtual_address, section.mapped_size,
                                   data_length=section.file_size, data_offset=section.raw_pointer))
    return segments
