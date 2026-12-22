"""Walking ``RPC_SERVER_INTERFACE`` structures and the chains they point at.

Every candidate start from :mod:`.ndr_scan` is validated (the ``Length`` field
must equal the fixed size for the file's pointer width, and the transfer
syntax must be the NDR32 GUID) and then read field by field following the
public Windows SDK ABI (``rpcdcep.h`` ``RPC_SERVER_INTERFACE`` and
``RPC_DISPATCH_TABLE``, ``rpcndr.h`` ``MIDL_SERVER_INFO`` and
``MIDL_STUB_DESC``).  Pointer chains (the dispatch table, the interpreter
information, the stub descriptor) are followed only as far as they resolve to
mapped file bytes; anything that does not resolve is left absent rather than
guessed.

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
from .ndr_scan import NDR32_GUID, NDR32_PATTERN, NdrScan, TRANSFER_SYNTAX_FIELD_OFFSET
from .pe import PeImage

__all__ = ["MAX_INTERFACES", "MAX_OPNUMS", "MAX_TOTAL_HANDLERS", "InterfaceRecord", "WalkResult", "format_guid",
           "walk", "walk_result"]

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
    4: MappingProxyType({"dispatch": 44, "endpoint_count": 48, "interpreter": 60, "flags": 64}),
    8: MappingProxyType({"dispatch": 48, "endpoint_count": 56, "interpreter": 80, "flags": 88}),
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


@dataclass(frozen=True)
class InterfaceRecord:
    """One ``RPC_SERVER_INTERFACE`` found in a PE file, with the fields and RVAs recovered from it."""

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


class _HandlerBudget:
    """A mutable per-walk allowance of handler-pointer reads, shared across every interface record.

    It is created fresh for each :func:`walk` call (the core keeps no
    module-level mutable state) and drained one pointer at a time, so the total
    number of handler pointers read and emitted for one image is bounded even
    when many interfaces share one dispatch chain.
    """

    __slots__ = ("remaining", "exhausted")

    def __init__(self, total: int) -> None:
        self.remaining = total
        self.exhausted = False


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
    if transfer != NDR32_PATTERN:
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


def _record(pe: PeImage, start: int, length: int, budget: "_HandlerBudget") -> InterfaceRecord:
    fields = _INTERFACE_FIELDS[pe.pointer_size]
    interface_guid = _guid_at(pe, start + 4)
    transfer_guid = _guid_at(pe, start + TRANSFER_SYNTAX_FIELD_OFFSET)
    rva = pe.offset_to_rva(start)
    section = pe.section_of_rva(rva) if rva is not None else None
    dispatch_va = _safe_pointer(pe, start + fields["dispatch"])
    interpreter_va = _safe_pointer(pe, start + fields["interpreter"])
    dispatch_rva, opnum_count, _handler_array_rva, opnum_truncated = _dispatch(pe, dispatch_va)
    info = _server_info(pe, interpreter_va) if interpreter_va else {}
    handler_rvas: Tuple[Optional[int], ...] = ()
    handlers_truncated = False
    dispatch_array_va = info.get("dispatch_va") if info else None
    if dispatch_array_va and opnum_count:
        handler_rvas, handlers_truncated = _handlers(pe, dispatch_array_va, opnum_count, budget)
        #: ``opnum_count`` was already clamped to MAX_OPNUMS, so ``_handlers`` cannot see that the declared
        #: DispatchTableCount was larger; carry the clamp into the handler list's "at least N" flag.
        handlers_truncated = handlers_truncated or opnum_truncated
    notes: List[str] = []
    if not interpreter_va:
        notes.append("no interpreter information (hand-written or /Os mixed-mode, non-stubless stubs)")
    elif info.get("rva") is None:
        notes.append("interpreter information pointer does not resolve in this image")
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
    for start in ndr.candidate_starts:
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
    if pe.section_count_truncated:
        warnings.append(f"the section table was clamped to {len(pe.sections)} entries; the file declares more")
    if ndr.ndr32_truncated:
        warnings.append(f"the NDR32 GUID scan hit its cap; at least {len(ndr.ndr32_offsets)} occurrences exist")
    if ndr.ndr64_truncated:
        warnings.append(f"the NDR64 GUID scan hit its cap; at least {len(ndr.ndr64_offsets)} occurrences exist")
    return WalkResult(records, warnings, interfaces_truncated)
