"""Walking ``RPC_SERVER_INTERFACE`` structures and the chains they point at.

Every candidate start from :mod:`.ndr_scan` is validated (the ``Length`` field
must equal the fixed size for the file's pointer width, and the transfer
syntax must be the NDR32 or the NDR64 GUID) and then read field by field
following the public Windows SDK ABI (``rpcdcep.h`` ``RPC_SERVER_INTERFACE``,
``RPC_CLIENT_INTERFACE``, ``RPC_DISPATCH_TABLE`` and ``RPC_PROTSEQ_ENDPOINT``,
``rpcndr.h`` ``MIDL_SERVER_INFO``, ``MIDL_STUBLESS_PROXY_INFO``,
``MIDL_SYNTAX_INFO`` and ``MIDL_STUB_DESC``).  Pointer chains (the dispatch
table, the interpreter information, the stub descriptor, the syntax
information, the static endpoints) are followed only as far as they resolve to
mapped file bytes; anything that does not resolve is left absent rather than
guessed.

``RPC_CLIENT_INTERFACE`` has the same size and field offsets as
``RPC_SERVER_INTERFACE``, so a client structure passes the same validation.
Each record therefore carries a ``role``: ``client`` when the structure has no
dispatch table (a server always has one), ``server`` when the interpreter
information has the ``MIDL_SERVER_INFO`` shape (its second pointer leads to an
array of code pointers, the server routines), ``client`` when it has the
``MIDL_STUBLESS_PROXY_INFO`` shape instead (its fourth pointer leads to an NDR
transfer-syntax identifier), and ``unknown`` when the file does not tell (no
interpreter information, or neither or both shapes match).  A client's
interpreter information is read with the ``MIDL_STUBLESS_PROXY_INFO`` layout,
so its server-only fields stay absent instead of holding mislabelled values.

Every read is bounded by :class:`~.pe.PeImage`, counts that come from the file
are capped (:data:`MAX_OPNUMS`), and malformed chains raise
:class:`~.errors.ParseError`, which is caught per candidate so one bad
structure never stops the others.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Dict, List, Optional, Tuple

from .errors import ParseError
from .ndr_scan import NDR32_GUID, NDR32_PATTERN, NDR64_PATTERN, NdrScan, TRANSFER_SYNTAX_FIELD_OFFSET
from .pe import PeImage

__all__ = ["FLAG_NAMES", "MAX_ENDPOINTS", "MAX_ENDPOINT_TEXT", "MAX_INTERFACES", "MAX_OPNUMS", "MAX_SYNTAXES",
           "MAX_TOTAL_ENDPOINTS", "MAX_TOTAL_HANDLERS", "ROLE_CLIENT", "ROLE_SERVER", "ROLE_UNKNOWN",
           "EndpointRecord", "InterfaceRecord", "SyntaxRecord", "WalkResult", "flag_names", "format_guid", "walk",
           "walk_result"]

#: The values of :attr:`InterfaceRecord.role`.
ROLE_SERVER = "server"
ROLE_CLIENT = "client"
ROLE_UNKNOWN = "unknown"
#: Named bits of ``RPC_SERVER_INTERFACE.Flags`` (public SDK ``rpcdcep.h``).  Any other bit stays visible only
#: in the hex ``flags`` value; nothing is dropped.
FLAG_NAMES: Tuple[Tuple[int, str], ...] = (
    (0x00000001, "RPC_INTERFACE_HAS_PIPES"),
    (0x02000000, "RPCFLG_HAS_MULTI_SYNTAXES"),
    (0x04000000, "RPCFLG_HAS_CALLBACK"),
)
#: Most ``MIDL_SYNTAX_INFO`` entries read per interface (MIDL emits one or two); more is reported "at least N".
MAX_SYNTAXES = 16
#: Most ``RPC_PROTSEQ_ENDPOINT`` entries read per interface; more is reported "at least N".
MAX_ENDPOINTS = 256
#: Most endpoints read across the whole image (bounds the work and the JSON size when many interfaces share one
#: huge array).  Real images declare a handful (a System32 sweep found 10 interfaces with static endpoints).
MAX_TOTAL_ENDPOINTS = 4096
#: Longest protocol-sequence or endpoint string read; a longer one is cut and a note says so.
MAX_ENDPOINT_TEXT = 256

#: Most per-opnum handler pointers read from one interface; a larger ``DispatchTableCount`` is clamped and the
#: record reports "at least N".  Real interfaces have at most a few hundred methods.
MAX_OPNUMS = 1 << 16
#: Most interface records one image yields; a larger count stops the walk and is reported as "at least N".
#: Real images carry at most a few hundred, so this is wide headroom while bounding the record count (and so
#: the JSON output) even when a crafted image packs the file with valid-looking interface stubs.
MAX_INTERFACES = 1 << 16
#: Most handler pointers read across the whole image, summed over every interface.  Without this a crafted
#: image whose interfaces all point their dispatch chains at one shared, huge handler array would defeat the
#: per-interface :data:`MAX_OPNUMS` cap (the array is re-read in full per interface) and make the aggregate
#: output grow without bound.  When the budget is spent the remaining interfaces report "at least N" handlers.
MAX_TOTAL_HANDLERS = 1 << 20
#: ``RPC_SERVER_INTERFACE.Length`` for each pointer width: 0x44 (x86) and 0x60 (x64 / ARM64).
_INTERFACE_LENGTH = MappingProxyType({4: 0x44, 8: 0x60})
#: Field offsets inside ``RPC_SERVER_INTERFACE`` that depend on the pointer width.
_INTERFACE_FIELDS = MappingProxyType({
    4: MappingProxyType({"dispatch": 44, "endpoint_count": 48, "endpoints": 52, "interpreter": 60, "flags": 64}),
    8: MappingProxyType({"dispatch": 48, "endpoint_count": 56, "endpoints": 64, "interpreter": 80, "flags": 88}),
})
#: Field offsets inside ``RPC_DISPATCH_TABLE`` (``DispatchTableCount`` then a pointer to the handler array).
_DISPATCH_FIELDS = MappingProxyType({
    4: MappingProxyType({"count": 0, "table": 4}),
    8: MappingProxyType({"count": 0, "table": 8}),
})
#: Field offsets inside ``MIDL_SERVER_INFO`` (pointers; ``nCount`` is ``ULONG_PTR``).
_SERVER_INFO_FIELDS = MappingProxyType({
    4: MappingProxyType({"stub_desc": 0, "dispatch": 4, "proc_string": 8, "transfer_syntax": 20, "count": 24}),
    8: MappingProxyType({"stub_desc": 0, "dispatch": 8, "proc_string": 16, "transfer_syntax": 40, "count": 48}),
})
#: Pointer-sized slot indexes of the syntax-information fields: ``MIDL_SERVER_INFO`` has ``pTransferSyntax``,
#: ``nCount`` and ``pSyntaxInfo`` at slots 5, 6 and 7; ``MIDL_STUBLESS_PROXY_INFO`` at slots 3, 4 and 5.
_SERVER_SYNTAX_SLOTS = (5, 6, 7)
_PROXY_SYNTAX_SLOTS = (3, 4, 5)
#: ``MIDL_STUBLESS_PROXY_INFO.ProcFormatString`` is the second pointer-sized slot.
_PROXY_PROC_STRING_SLOT = 1
#: ``MIDL_SYNTAX_INFO``: an ``RPC_SYNTAX_IDENTIFIER`` (20 bytes, padded to the pointer alignment), then seven
#: pointer-sized fields (DispatchTable, ProcString, FmtStringOffset, TypeString, ...).
_SYNTAX_INFO_SIZE = MappingProxyType({4: 48, 8: 80})
_SYNTAX_INFO_POINTERS = MappingProxyType({4: 20, 8: 24})
_SYNTAX_PROC_INDEX = 1
_SYNTAX_OFFSETS_INDEX = 2
_SYNTAX_TYPE_INDEX = 3
#: ``IMAGE_SCN_CNT_CODE`` and ``IMAGE_SCN_MEM_EXECUTE``: a section holding code.
_CODE_SECTION_FLAGS = 0x00000020 | 0x20000000
#: ``MIDL_STUB_DESC.pFormatTypes`` (the type format string) is the ninth pointer-sized field.
_STUB_DESC_FORMAT_TYPES_INDEX = 8


def format_guid(raw: bytes) -> str:
    """The canonical ``xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`` string for a 16-byte in-memory GUID."""
    if len(raw) != 16:
        raise ValueError("a GUID is 16 bytes")
    data1 = int.from_bytes(raw[0:4], "little")
    data2 = int.from_bytes(raw[4:6], "little")
    data3 = int.from_bytes(raw[6:8], "little")
    return f"{data1:08x}-{data2:04x}-{data3:04x}-{raw[8]:02x}{raw[9]:02x}-{raw[10:16].hex()}"


def flag_names(flags: int) -> Tuple[str, ...]:
    """The SDK names of the known bits set in ``flags`` (see :data:`FLAG_NAMES`), in ascending bit order."""
    return tuple(name for bit, name in FLAG_NAMES if flags & bit)


@dataclass(frozen=True)
class SyntaxRecord:
    """One ``MIDL_SYNTAX_INFO`` entry: a transfer syntax the interface supports and its format-string RVAs.

    For NDR64 MIDL leaves ``ProcString`` and ``TypeString`` empty and puts the
    per-procedure format pointers in the ``FmtStringOffset`` table, so
    ``format_string_offset_rva`` is the field to follow there.
    """

    transfer_syntax_uuid: str
    transfer_syntax_version: str
    proc_format_string_rva: Optional[int]
    type_format_string_rva: Optional[int]
    format_string_offset_rva: Optional[int] = None


@dataclass(frozen=True)
class EndpointRecord:
    """One static ``RPC_PROTSEQ_ENDPOINT`` (``None`` where a string pointer does not resolve)."""

    protseq: Optional[str]
    endpoint: Optional[str]


@dataclass(frozen=True)
class InterfaceRecord:
    """One ``RPC_SERVER_INTERFACE`` (or same-layout ``RPC_CLIENT_INTERFACE``), with the fields and RVAs recovered."""

    file_offset: int
    rva: Optional[int]
    length: int
    interface_uuid: str
    interface_version: str
    transfer_syntax_uuid: str
    transfer_syntax_version: str
    flags: int
    section: str
    dispatch_table_rva: Optional[int]
    opnum_count: Optional[int]
    opnum_count_truncated: bool
    interpreter_info_rva: Optional[int]
    server_info_dispatch_rva: Optional[int]
    proc_format_string_rva: Optional[int]
    type_format_string_rva: Optional[int]
    handler_rvas: Tuple[Optional[int], ...]
    handlers_truncated: bool
    notes: Tuple[str, ...] = field(default=())
    #: :data:`ROLE_SERVER`, :data:`ROLE_CLIENT` or :data:`ROLE_UNKNOWN` (see the module documentation).
    role: str = ROLE_UNKNOWN
    #: ``RpcProtseqEndpointCount`` as the file declares it, and the endpoints read (at most :data:`MAX_ENDPOINTS`).
    endpoint_count: Optional[int] = None
    endpoints: Tuple[EndpointRecord, ...] = field(default=())
    endpoints_truncated: bool = False
    #: The ``MIDL_SYNTAX_INFO`` entries (at most :data:`MAX_SYNTAXES`); empty when the image has none.
    syntaxes: Tuple[SyntaxRecord, ...] = field(default=())
    syntaxes_truncated: bool = False
    #: ``nCount`` as the interpreter information declares it (``None`` when the syntax information is not read).
    syntax_count: Optional[int] = None


class _HandlerBudget:
    """A mutable per-walk allowance of handler-pointer reads, shared across every interface record.

    It is created fresh for each :func:`walk` call (the core keeps no
    module-level mutable state) and drained one pointer at a time, so the total
    number of handler pointers read and emitted for one image is bounded even
    when many interfaces share one dispatch chain.
    """

    __slots__ = ("remaining", "exhausted", "endpoints_remaining", "endpoints_exhausted")

    def __init__(self, total: int, endpoints: Optional[int] = None) -> None:
        self.remaining = total
        self.exhausted = False
        #: The same kind of shared allowance for static endpoint reads (:data:`MAX_TOTAL_ENDPOINTS`).
        self.endpoints_remaining = MAX_TOTAL_ENDPOINTS if endpoints is None else endpoints
        self.endpoints_exhausted = False


def _guid_at(pe: PeImage, offset: int) -> Optional[bytes]:
    return pe.try_read(offset, 16)


def _version(pe: PeImage, offset: int) -> str:
    major = pe.u16(offset)
    minor = pe.u16(offset + 2)
    return f"{major}.{minor}"


def _validate(pe: PeImage, start: int) -> Optional[int]:
    """Return the structure ``Length`` when ``start`` is a real interface for this pointer width, else ``None``."""
    expected = _INTERFACE_LENGTH.get(pe.pointer_size)
    if expected is None:
        return None
    length = pe.try_read(start, 4)
    if length is None or int.from_bytes(length, "little") != expected:
        return None
    transfer = _guid_at(pe, start + TRANSFER_SYNTAX_FIELD_OFFSET)
    if transfer != NDR32_PATTERN and transfer != NDR64_PATTERN:
        return None
    if start + expected > pe.size:
        return None
    return expected


def _dispatch(pe: PeImage, va: int) -> Tuple[Optional[int], Optional[int], Optional[int], bool]:
    """Follow ``RPC_DISPATCH_TABLE`` at virtual address ``va``.

    Returns ``(dispatch_table_rva, opnum_count, handler_array_rva, truncated)``;
    ``handler_array_rva`` is the RVA of the pointer the dispatch table holds
    (the generic server-call thunk array).  Absent fields are ``None``.
    """
    rva = pe.va_to_rva(va)
    offset = pe.rva_to_offset(rva) if rva is not None else None
    if offset is None:
        return rva, None, None, False
    fields = _DISPATCH_FIELDS[pe.pointer_size]
    count = pe.try_read(offset + fields["count"], 4)
    opnum_count = int.from_bytes(count, "little") if count is not None else None
    truncated = False
    if opnum_count is not None and opnum_count > MAX_OPNUMS:
        opnum_count = MAX_OPNUMS
        truncated = True
    table_va = _safe_pointer(pe, offset + fields["table"])
    table_rva = pe.va_to_rva(table_va) if table_va else None
    return rva, opnum_count, table_rva, truncated


def _server_info(pe: PeImage, va: int) -> Dict[str, Optional[int]]:
    """Follow ``MIDL_SERVER_INFO`` at virtual address ``va`` into the RVAs the inventory records."""
    result: Dict[str, Optional[int]] = {"rva": pe.va_to_rva(va), "dispatch_rva": None, "proc_string_rva": None,
                                         "type_string_rva": None, "dispatch_va": None}
    offset = pe.rva_to_offset(result["rva"]) if result["rva"] is not None else None
    if offset is None:
        return result
    fields = _SERVER_INFO_FIELDS[pe.pointer_size]
    dispatch_va = _safe_pointer(pe, offset + fields["dispatch"])
    result["dispatch_va"] = dispatch_va or None
    result["dispatch_rva"] = pe.va_to_rva(dispatch_va) if dispatch_va else None
    proc_va = _safe_pointer(pe, offset + fields["proc_string"])
    result["proc_string_rva"] = pe.va_to_rva(proc_va) if proc_va else None
    stub_va = _safe_pointer(pe, offset + fields["stub_desc"])
    result["type_string_rva"] = _type_format_string(pe, stub_va) if stub_va else None
    return result


def _type_format_string(pe: PeImage, stub_desc_va: int) -> Optional[int]:
    offset = pe.va_to_offset(stub_desc_va)
    if offset is None:
        return None
    format_types_va = _safe_pointer(pe, offset + _STUB_DESC_FORMAT_TYPES_INDEX * pe.pointer_size)
    return pe.va_to_rva(format_types_va) if format_types_va else None


def _handlers(pe: PeImage, array_va: int, count: int,
              budget: "_HandlerBudget") -> Tuple[Tuple[Optional[int], ...], bool]:
    """Read up to ``count`` handler pointers from the ``SERVER_ROUTINE`` array at ``array_va`` as RVAs.

    Reads stop at the per-interface :data:`MAX_OPNUMS` cap and at the shared
    :class:`_HandlerBudget`, whichever comes first; the second return value is
    ``True`` when fewer pointers were read than ``count`` declares, for any of
    those reasons (so the record reports "at least N").
    """
    base = pe.va_to_offset(array_va)
    if base is None or count <= 0:
        return (), False
    wanted = min(count, MAX_OPNUMS)
    rvas: List[Optional[int]] = []
    for index in range(wanted):
        if budget.remaining <= 0:
            budget.exhausted = True
            return tuple(rvas), True
        slot = pe.try_read(base + index * pe.pointer_size, pe.pointer_size)
        if slot is None:
            return tuple(rvas), count > len(rvas)
        budget.remaining -= 1
        rvas.append(pe.va_to_rva(int.from_bytes(slot, "little")))
    return tuple(rvas), count > len(rvas)


def _safe_pointer(pe: PeImage, offset: int) -> int:
    try:
        return pe.pointer(offset)
    except ParseError:
        return 0


def _slot(pe: PeImage, offset: int, index: int) -> int:
    """The pointer-sized value in slot ``index`` of the structure at file ``offset`` (0 when unreadable)."""
    return _safe_pointer(pe, offset + index * pe.pointer_size)


def _is_code(pe: PeImage, va: int) -> bool:
    rva = pe.va_to_rva(va) if va else None
    section = pe.section_of_rva(rva) if rva is not None else None
    return section is not None and bool(section.characteristics & _CODE_SECTION_FLAGS)


def _points_at_transfer_syntax(pe: PeImage, va: int) -> bool:
    offset = pe.va_to_offset(va) if va else None
    guid = _guid_at(pe, offset) if offset is not None else None
    return guid == NDR32_PATTERN or guid == NDR64_PATTERN


def _looks_like_server_info(pe: PeImage, offset: int) -> bool:
    """``MIDL_SERVER_INFO`` shape: the second slot leads to an array whose first entry is a code pointer."""
    array_va = _slot(pe, offset, 1)
    array_offset = pe.va_to_offset(array_va) if array_va else None
    return array_offset is not None and _is_code(pe, _safe_pointer(pe, array_offset))


def _looks_like_proxy_info(pe: PeImage, offset: int) -> bool:
    """``MIDL_STUBLESS_PROXY_INFO`` shape: the fourth slot (``pTransferSyntax``) leads to an NDR syntax GUID."""
    return _points_at_transfer_syntax(pe, _slot(pe, offset, _PROXY_SYNTAX_SLOTS[0]))


def _role(pe: PeImage, dispatch_va: int, info_offset: Optional[int]) -> str:
    if not dispatch_va:
        return ROLE_CLIENT  # the RPC runtime refuses to register a server interface without a dispatch table
    if info_offset is None:
        return ROLE_UNKNOWN
    server_like = _looks_like_server_info(pe, info_offset)
    proxy_like = _looks_like_proxy_info(pe, info_offset)
    if server_like and not proxy_like:
        return ROLE_SERVER
    if proxy_like and not server_like:
        return ROLE_CLIENT  # a client interface with callbacks has a dispatch table too
    return ROLE_UNKNOWN


def _proxy_info(pe: PeImage, va: int) -> Dict[str, Optional[int]]:
    """Follow ``MIDL_STUBLESS_PROXY_INFO`` at ``va``: the proc and type format-string RVAs (no server fields)."""
    result: Dict[str, Optional[int]] = {"rva": pe.va_to_rva(va), "dispatch_rva": None, "proc_string_rva": None,
                                         "type_string_rva": None, "dispatch_va": None}
    offset = pe.rva_to_offset(result["rva"]) if result["rva"] is not None else None
    if offset is None:
        return result
    proc_va = _slot(pe, offset, _PROXY_PROC_STRING_SLOT)
    result["proc_string_rva"] = pe.va_to_rva(proc_va) if proc_va else None
    stub_va = _slot(pe, offset, 0)
    result["type_string_rva"] = _type_format_string(pe, stub_va) if stub_va else None
    return result


def _syntaxes(pe: PeImage, info_offset: int, slots: Tuple[int, int, int],
              notes: List[str]) -> Tuple[Tuple[SyntaxRecord, ...], bool, int]:
    """Read the ``MIDL_SYNTAX_INFO[nCount]`` array the interpreter information points at (bounded).

    Returns ``(entries, truncated, declared nCount)``.  ``truncated`` is
    ``True`` whenever fewer entries were read than ``nCount`` declares (the
    cap :data:`MAX_SYNTAXES`, an entry that runs off the mapped bytes, or an
    array pointer that is NULL or does not resolve), so the record reports "at least N".
    """
    _transfer_slot, count_slot, array_slot = slots
    count = _slot(pe, info_offset, count_slot)
    array_va = _slot(pe, info_offset, array_slot)
    if count <= 0:
        return (), False, count
    if not array_va:
        notes.append(f"the MIDL_SYNTAX_INFO array pointer is NULL; nCount declares {count} entries, so the "
                     "syntax list has at least 0 entries")
        return (), True, count
    base = pe.va_to_offset(array_va)
    if base is None:
        notes.append(f"the MIDL_SYNTAX_INFO array pointer does not resolve in this image; nCount declares {count} "
                     "entries, so the syntax list has at least 0 entries")
        return (), True, count
    size = _SYNTAX_INFO_SIZE[pe.pointer_size]
    pointers = _SYNTAX_INFO_POINTERS[pe.pointer_size]
    out: List[SyntaxRecord] = []
    for index in range(min(count, MAX_SYNTAXES)):
        entry = base + index * size
        if pe.try_read(entry, size) is None:
            break
        guid = _guid_at(pe, entry)
        proc_va = _safe_pointer(pe, entry + pointers + _SYNTAX_PROC_INDEX * pe.pointer_size)
        type_va = _safe_pointer(pe, entry + pointers + _SYNTAX_TYPE_INDEX * pe.pointer_size)
        offsets_va = _safe_pointer(pe, entry + pointers + _SYNTAX_OFFSETS_INDEX * pe.pointer_size)
        out.append(SyntaxRecord(
            transfer_syntax_uuid=format_guid(guid) if guid else "",
            transfer_syntax_version=_version(pe, entry + 16),
            proc_format_string_rva=pe.va_to_rva(proc_va) if proc_va else None,
            type_format_string_rva=pe.va_to_rva(type_va) if type_va else None,
            format_string_offset_rva=pe.va_to_rva(offsets_va) if offsets_va else None,
        ))
    truncated = count > len(out)
    if truncated:
        notes.append(f"nCount declares {count} MIDL_SYNTAX_INFO entries; {len(out)} were read, so the syntax "
                     f"list has at least {len(out)} entries")
    return tuple(out), truncated, count


def _c_string(pe: PeImage, va: int) -> Tuple[Optional[str], bool]:
    """The NUL-terminated ASCII string at ``va`` (see :func:`_escape_text`), and whether it was cut short."""
    offset = pe.va_to_offset(va) if va else None
    if offset is None:
        return None, False
    #: ``va_to_offset`` only returns offsets inside the file, so this read is non-empty and in bounds.
    raw = pe.try_read(offset, min(MAX_ENDPOINT_TEXT, pe.size - offset)) or b""
    end = raw.find(b"\x00")
    cut = end < 0
    text = raw if cut else raw[:end]
    return _escape_text(text), cut


_HEX_DIGITS = b"0123456789abcdefABCDEF"


def _escape_text(raw: bytes) -> str:
    """``raw`` as printable ASCII that decodes back to exactly ``raw``.

    A non-printable byte becomes ``\\xNN``.  A backslash stays as it is
    (so ``\\pipe\\name`` reads naturally) unless it is followed by ``x`` and
    two hex digits, where it becomes ``\\x5c``; so every ``\\xNN`` in the
    output stands for one byte and every other backslash is literal.
    """
    out: List[str] = []
    for index, byte in enumerate(raw):
        if byte == 0x5C and raw[index + 1:index + 2] == b"x" and len(raw) >= index + 4 \
                and raw[index + 2] in _HEX_DIGITS and raw[index + 3] in _HEX_DIGITS:
            out.append("\\x5c")
        elif 0x20 <= byte < 0x7F:
            out.append(chr(byte))
        else:
            out.append(f"\\x{byte:02x}")
    return "".join(out)


def _endpoints(pe: PeImage, start: int, budget: "_HandlerBudget",
               notes: List[str]) -> Tuple[Optional[int], Tuple[EndpointRecord, ...], bool]:
    """``(declared count, endpoints read, truncated)`` from ``RpcProtseqEndpointCount`` / ``RpcProtseqEndpoint``."""
    fields = _INTERFACE_FIELDS[pe.pointer_size]
    raw_count = pe.try_read(start + fields["endpoint_count"], 4)
    if raw_count is None:
        return None, (), False
    count = int.from_bytes(raw_count, "little")
    if count == 0:
        return 0, (), False
    array_va = _safe_pointer(pe, start + fields["endpoints"])
    base = pe.va_to_offset(array_va) if array_va else None
    if base is None:
        notes.append(f"RpcProtseqEndpointCount is {count} but the endpoint array does not resolve in this image")
        return count, (), True
    out: List[EndpointRecord] = []
    cut = False
    for index in range(min(count, MAX_ENDPOINTS)):
        if budget.endpoints_remaining <= 0:
            budget.endpoints_exhausted = True
            break
        entry = base + index * 2 * pe.pointer_size
        if pe.try_read(entry, 2 * pe.pointer_size) is None:
            break
        budget.endpoints_remaining -= 1
        protseq, cut_protseq = _c_string(pe, pe.pointer(entry))
        endpoint, cut_endpoint = _c_string(pe, pe.pointer(entry + pe.pointer_size))
        cut = cut or cut_protseq or cut_endpoint
        out.append(EndpointRecord(protseq, endpoint))
    if cut:
        notes.append(f"an endpoint string has no terminating NUL within {MAX_ENDPOINT_TEXT} bytes (or before the "
                     "end of the file) and was cut there")
    return count, tuple(out), count > len(out)


def _record(pe: PeImage, start: int, length: int, budget: "_HandlerBudget") -> InterfaceRecord:
    fields = _INTERFACE_FIELDS[pe.pointer_size]
    interface_guid = _guid_at(pe, start + 4)
    transfer_guid = _guid_at(pe, start + TRANSFER_SYNTAX_FIELD_OFFSET)
    rva = pe.offset_to_rva(start)
    section = pe.section_of_rva(rva) if rva is not None else None
    dispatch_va = _safe_pointer(pe, start + fields["dispatch"])
    interpreter_va = _safe_pointer(pe, start + fields["interpreter"])
    dispatch_rva, opnum_count, _handler_array_rva, opnum_truncated = _dispatch(pe, dispatch_va)
    info_offset = pe.va_to_offset(interpreter_va) if interpreter_va else None
    role = _role(pe, dispatch_va, info_offset)
    notes: List[str] = []
    info: Dict[str, Optional[int]] = {}
    syntaxes: Tuple[SyntaxRecord, ...] = ()
    syntaxes_truncated = False
    syntax_count: Optional[int] = None
    if interpreter_va:
        #: A client's interpreter information is a MIDL_STUBLESS_PROXY_INFO; a server's (and, as before, one of
        #: unknown role) is read as MIDL_SERVER_INFO.
        info = _proxy_info(pe, interpreter_va) if role == ROLE_CLIENT else _server_info(pe, interpreter_va)
        if info_offset is not None and role != ROLE_UNKNOWN:
            slots = _PROXY_SYNTAX_SLOTS if role == ROLE_CLIENT else _SERVER_SYNTAX_SLOTS
            syntaxes, syntaxes_truncated, syntax_count = _syntaxes(pe, info_offset, slots, notes)
    handler_rvas: Tuple[Optional[int], ...] = ()
    handlers_truncated = False
    dispatch_array_va = info.get("dispatch_va") if info else None
    if dispatch_array_va and opnum_count:
        handler_rvas, handlers_truncated = _handlers(pe, dispatch_array_va, opnum_count, budget)
        #: ``opnum_count`` was already clamped to MAX_OPNUMS, so ``_handlers`` cannot see that the declared
        #: DispatchTableCount was larger; carry the clamp into the handler list's "at least N" flag.
        handlers_truncated = handlers_truncated or opnum_truncated
    if not interpreter_va:
        if role == ROLE_CLIENT:
            notes.append("client interface with no interpreter information (NDR32-only client stubs pass the "
                         "stub descriptor directly)")
        else:
            notes.append("no interpreter information (hand-written or /Os mixed-mode, non-stubless stubs)")
    elif info.get("rva") is None or info_offset is None:
        notes.append("interpreter information pointer does not resolve in this image")
    if role == ROLE_UNKNOWN:
        notes.append("role unknown: the structure has a dispatch table, but its interpreter information is absent "
                     "or does not clearly match MIDL_SERVER_INFO or MIDL_STUBLESS_PROXY_INFO (a server, or a client "
                     "interface with callbacks); its fields are read with the server layout")
    endpoint_count, endpoints, endpoints_truncated = _endpoints(pe, start, budget, notes)
    return InterfaceRecord(
        file_offset=start,
        rva=rva,
        length=length,
        interface_uuid=format_guid(interface_guid) if interface_guid else "",
        interface_version=_version(pe, start + 20),
        transfer_syntax_uuid=format_guid(transfer_guid) if transfer_guid else NDR32_GUID,
        transfer_syntax_version=_version(pe, start + 40),
        flags=pe.u32(start + fields["flags"]),
        section=section.name if section is not None else "",
        dispatch_table_rva=dispatch_rva,
        opnum_count=opnum_count,
        opnum_count_truncated=opnum_truncated,
        interpreter_info_rva=info.get("rva") if info else None,
        server_info_dispatch_rva=info.get("dispatch_rva") if info else None,
        proc_format_string_rva=info.get("proc_string_rva") if info else None,
        type_format_string_rva=info.get("type_string_rva") if info else None,
        handler_rvas=handler_rvas,
        handlers_truncated=handlers_truncated,
        notes=tuple(notes),
        role=role,
        endpoint_count=endpoint_count,
        endpoints=endpoints,
        endpoints_truncated=endpoints_truncated,
        syntaxes=syntaxes,
        syntaxes_truncated=syntaxes_truncated,
        syntax_count=syntax_count,
    )


@dataclass(frozen=True)
class WalkResult:
    """What :func:`walk_result` found: the records, the warnings, and whether the interface cap stopped the walk."""

    records: List[InterfaceRecord]
    warnings: List[str]
    #: ``True`` when :data:`MAX_INTERFACES` stopped the walk, so ``len(records)`` is "at least N".
    interfaces_truncated: bool


def walk(pe: PeImage, ndr: NdrScan) -> Tuple[List[InterfaceRecord], List[str]]:
    """Validate and read every candidate in ``ndr``; returns ``(records, warnings)`` sorted by file offset.

    Each warning names a cap that dropped data or a candidate that could not be
    read; the records themselves carry their own per-interface truncation flags.
    :func:`walk_result` also returns the interface-cap flag in structured form.
    """
    result = walk_result(pe, ndr)
    return result.records, result.warnings


def walk_result(pe: PeImage, ndr: NdrScan) -> WalkResult:
    """:func:`walk`, plus whether the interface list was cut at :data:`MAX_INTERFACES`."""
    records: List[InterfaceRecord] = []
    warnings: List[str] = []
    seen = set()
    budget = _HandlerBudget(MAX_TOTAL_HANDLERS)
    interfaces_truncated = False
    for start in tuple(ndr.candidate_starts) + tuple(ndr.ndr64_candidate_starts):
        if start in seen:
            continue
        seen.add(start)
        length = _validate(pe, start)
        if length is None:
            continue
        if len(records) >= MAX_INTERFACES:
            interfaces_truncated = True
            break
        try:
            records.append(_record(pe, start, length, budget))
        except ParseError as exc:
            warnings.append(f"skipped a candidate interface at offset {start:#x}: {exc}")
    records.sort(key=lambda item: item.file_offset)
    if interfaces_truncated:
        warnings.append(f"the interface list hit its cap of {MAX_INTERFACES}; at least {MAX_INTERFACES} "
                        "interface structures were found")
    if budget.exhausted:
        warnings.append(f"the handler-pointer budget of {MAX_TOTAL_HANDLERS} was exhausted; interfaces past "
                        "the budget report at least as many handler pointers as were read")
    if budget.endpoints_exhausted:
        warnings.append(f"the static-endpoint budget of {MAX_TOTAL_ENDPOINTS} was exhausted; interfaces past the "
                        "budget report at least as many endpoints as were read")
    if pe.section_count_truncated:
        warnings.append(f"the section table was clamped to {len(pe.sections)} entries; the file declares more")
    if ndr.ndr32_truncated:
        warnings.append(f"the NDR32 GUID scan hit its cap; at least {len(ndr.ndr32_offsets)} occurrences exist")
    if ndr.ndr64_truncated:
        warnings.append(f"the NDR64 GUID scan hit its cap; at least {len(ndr.ndr64_offsets)} occurrences exist")
    return WalkResult(records, warnings, interfaces_truncated)
