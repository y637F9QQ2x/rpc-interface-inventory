"""Turning the recovered interfaces into the JSON inventory and the Markdown / plain-text reports.

The JSON inventory is the orchestrator-facing output: a module header (format,
architecture, pointer size, image base, NDR64 presence, warnings) and an
``interfaces`` array of one record per ``RPC_SERVER_INTERFACE`` (or
same-layout ``RPC_CLIENT_INTERFACE``, told apart by the record's ``role``).
Any count a cap clamped is reported with an ``_at_least`` flag and the human
reports say "at least N", so a capped run is never silently short.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence, Tuple

from .interface import ROLE_CLIENT, ROLE_SERVER, ROLE_UNKNOWN, InterfaceRecord, SyntaxRecord, flag_names
from .ndr_scan import NDR32_GUID, NDR64_GUID, NdrScan
from .pe import PeImage

__all__ = [
    "FORMAT", "METADATA_FORMAT", "METADATA_VERSION", "TOOL", "build_inventory", "count_phrase", "markdown_report",
    "metadata_summary", "plaintext_report", "record_to_dict",
]

TOOL = "rpc-interface-inventory"
#: Version of the JSON inventory shape: bump when a field is removed or changes meaning.  Keys that are only
#: added (``role``, ``flag_names``, ``endpoint_count``, ``endpoints``, ``endpoints_at_least``, ``syntaxes``,
#: ``syntaxes_at_least``, ``syntax_count``, the header's ``role_counts``) keep it, so existing consumers read the same fields.
FORMAT = 1
#: What the summary stored in a Binary Ninja view's metadata says it is, and its version.
METADATA_FORMAT = "rpc-interface-inventory-state"
#: Version 2: an entry omits ``opnums`` when the count is unknown and carries ``opnums_at_least``.  The
#: per-entry ``role`` key was added later without a bump (readers of version 2 ignore unknown keys).
METADATA_VERSION = 2
#: Longest section name shown in a record (names come from the file and are escaped before display).
MAX_SHOWN = 64


def _hex(value: Optional[int]) -> Optional[str]:
    return None if value is None else f"{value:#x}"


def _safe_name(text: str, limit: int = MAX_SHOWN) -> str:
    """A section name from the file as one short printable token (control bytes escaped)."""
    out = []
    for char in text[:limit]:
        out.append(char if 0x20 <= ord(char) < 0x7F else f"\\x{ord(char):02x}")
    rendered = "".join(out)
    return rendered if len(text) <= limit else rendered + "..."


def _syntax_to_dict(syntax: SyntaxRecord) -> Dict[str, Any]:
    return {
        "transfer_syntax_uuid": syntax.transfer_syntax_uuid,
        "transfer_syntax_version": syntax.transfer_syntax_version,
        "proc_format_string_rva": _hex(syntax.proc_format_string_rva),
        "type_format_string_rva": _hex(syntax.type_format_string_rva),
        "format_string_offset_rva": _hex(syntax.format_string_offset_rva),
    }


def record_to_dict(record: InterfaceRecord) -> Dict[str, Any]:
    """One interface record as a JSON-compatible dictionary (RVAs as hex strings; handler list as hex strings)."""
    handlers = [_hex(rva) for rva in record.handler_rvas]
    entry: Dict[str, Any] = {
        "file_offset": _hex(record.file_offset),
        "rva": _hex(record.rva),
        "length": record.length,
        "section": _safe_name(record.section),
        "interface_uuid": record.interface_uuid,
        "interface_version": record.interface_version,
        "transfer_syntax_uuid": record.transfer_syntax_uuid,
        "transfer_syntax_version": record.transfer_syntax_version,
        "flags": _hex(record.flags),
        "dispatch_table_rva": _hex(record.dispatch_table_rva),
        "opnum_count": record.opnum_count,
        "opnum_count_at_least": record.opnum_count_truncated,
        "interpreter_info_rva": _hex(record.interpreter_info_rva),
        "server_info_dispatch_rva": _hex(record.server_info_dispatch_rva),
        "proc_format_string_rva": _hex(record.proc_format_string_rva),
        "type_format_string_rva": _hex(record.type_format_string_rva),
        "handler_rvas": handlers,
        "handler_rvas_at_least": record.handlers_truncated,
        "notes": list(record.notes),
        "role": record.role,
        "flag_names": list(flag_names(record.flags)),
        "endpoint_count": record.endpoint_count,
        "endpoints": [{"protseq": item.protseq, "endpoint": item.endpoint} for item in record.endpoints],
        "endpoints_at_least": record.endpoints_truncated,
        "syntaxes": [_syntax_to_dict(syntax) for syntax in record.syntaxes],
        "syntaxes_at_least": record.syntaxes_truncated,
        "syntax_count": record.syntax_count,
    }
    return entry


def _role_counts(records: Sequence[InterfaceRecord]) -> Dict[str, int]:
    counted = {ROLE_SERVER: 0, ROLE_CLIENT: 0, ROLE_UNKNOWN: 0}
    for record in records:
        counted[record.role if record.role in counted else ROLE_UNKNOWN] += 1
    return counted


def build_inventory(pe: PeImage, ndr: NdrScan, records: Sequence[InterfaceRecord],
                    warnings: Sequence[str], *, interfaces_truncated: bool = False) -> Dict[str, Any]:
    """The full JSON inventory for one PE file: module header plus the ``interfaces`` array.

    ``interfaces_truncated`` (from :class:`~.interface.WalkResult`) marks ``interface_count`` as "at least N".
    """
    return {
        "tool": TOOL,
        "format": FORMAT,
        "arch": pe.arch,
        "pointer_size": pe.pointer_size,
        "image_base": _hex(pe.image_base),
        "ndr32_guid": NDR32_GUID,
        "ndr64_guid": NDR64_GUID,
        "ndr64_present": ndr.ndr64_present,
        "ndr32_occurrences": len(ndr.ndr32_offsets),
        "ndr32_occurrences_at_least": ndr.ndr32_truncated,
        "ndr64_occurrences": len(ndr.ndr64_offsets),
        "ndr64_occurrences_at_least": ndr.ndr64_truncated,
        "interface_count": len(records),
        "interface_count_at_least": bool(interfaces_truncated),
        "role_counts": _role_counts(records),
        "interfaces": [record_to_dict(record) for record in records],
        "warnings": list(warnings),
    }


def count_phrase(count: Optional[int], at_least: bool) -> str:
    """``count`` as report text: ``unknown`` for ``None``, ``at least N`` when a cap clamped it, else ``N``."""
    if count is None:
        return "unknown"
    return f"at least {count}" if at_least else str(count)


_count_phrase = count_phrase


def _role_line(records: Sequence[InterfaceRecord]) -> str:
    counted = _role_counts(records)
    return (f"By role: {counted[ROLE_SERVER]} server, {counted[ROLE_CLIENT]} client, {counted[ROLE_UNKNOWN]} "
            "unknown (RPC_CLIENT_INTERFACE has the same layout, so client structures are listed too).")


def _flags_text(flags: int) -> str:
    names = flag_names(flags)
    return f"{flags:#x} ({', '.join(names)})" if names else f"{flags:#x}"


def _syntax_name(syntax: SyntaxRecord) -> str:
    if syntax.transfer_syntax_uuid == NDR32_GUID:
        return "NDR32"
    if syntax.transfer_syntax_uuid == NDR64_GUID:
        return "NDR64"
    return syntax.transfer_syntax_uuid or "?"


def _syntaxes_text(record: InterfaceRecord) -> str:
    if not record.syntaxes:
        return f"none read (declares {record.syntax_count})" if record.syntaxes_truncated else "-"
    text = ", ".join(_syntax_name(syntax) for syntax in record.syntaxes)
    return text + " (at least)" if record.syntaxes_truncated else text


def _endpoint_lines(records: Sequence[InterfaceRecord]) -> List[Tuple[InterfaceRecord, str]]:
    lines: List[Tuple[InterfaceRecord, str]] = []
    for record in records:
        for item in record.endpoints:
            lines.append((record, f"{item.protseq if item.protseq is not None else '?'} "
                                  f"{item.endpoint if item.endpoint is not None else '?'}"))
        declared_more = record.endpoint_count is not None and record.endpoint_count > len(record.endpoints)
        if record.endpoints_truncated or declared_more:
            lines.append((record, f"(the interface declares {record.endpoint_count}; at least "
                                  f"{len(record.endpoints)} were read)"))
    return lines


#: Most static-endpoint lines the Markdown and plain-text reports show; the JSON export has every endpoint read.
MAX_REPORT_ENDPOINT_LINES = 256


def _shown_endpoint_lines(records: Sequence[InterfaceRecord]) -> Tuple[List[Tuple[InterfaceRecord, str]], int]:
    """The endpoint lines a report shows (at most :data:`MAX_REPORT_ENDPOINT_LINES`) and how many were left out."""
    lines = _endpoint_lines(records)
    return lines[:MAX_REPORT_ENDPOINT_LINES], max(0, len(lines) - MAX_REPORT_ENDPOINT_LINES)


def _hidden_endpoints_text(hidden: int) -> str:
    return f"and at least {hidden} more endpoint lines; see the JSON export for every endpoint read"


def _summary_line(pe: PeImage, records: Sequence[InterfaceRecord], name: str, at_least: bool = False) -> str:
    if not records:
        return f"No RPC server interfaces (RPC_SERVER_INTERFACE) were found in {name} ({pe.arch})."
    return (f"{_count_phrase(len(records), at_least)} RPC server interfaces found in {name} "
            f"({pe.arch}, {pe.pointer_size * 8}-bit).")


def markdown_report(pe: PeImage, ndr: NdrScan, records: Sequence[InterfaceRecord], warnings: Sequence[str],
                    title: str, name: str, *, interfaces_truncated: bool = False) -> str:
    lines = [f"# {_md(title)}", "", _md(_summary_line(pe, records, name, interfaces_truncated)), ""]
    if records:
        lines += [_md(_role_line(records)), ""]
    if ndr.ndr64_present:
        lines += [f"NDR64 transfer syntax present ({_count_phrase(len(ndr.ndr64_offsets), ndr.ndr64_truncated)} "
                  "occurrences of the NDR64 GUID).", ""]
    if records:
        lines += ["| Interface UUID | Ver | RVA | Section | Opnums | Flags | Proc fmt | Type fmt | Role | Syntaxes |",
                  "|---|---|---|---|---|---|---|---|---|---|"]
        for record in records:
            lines.append(
                f"| `{_md(record.interface_uuid)}` | {_md(record.interface_version)} | "
                f"{_md(_hex(record.rva) or '-')} | {_md(_safe_name(record.section) or '-')} | "
                f"{_md(_count_phrase(record.opnum_count, record.opnum_count_truncated))} | "
                f"{_md(_flags_text(record.flags))} | {_md(_hex(record.proc_format_string_rva) or '-')} | "
                f"{_md(_hex(record.type_format_string_rva) or '-')} | {_md(record.role)} | "
                f"{_md(_syntaxes_text(record))} |")
        lines.append("")
    endpoints, hidden = _shown_endpoint_lines(records)
    if endpoints:
        lines += ["## Static endpoints", ""]
        lines += [f"- `{_md(record.interface_uuid)}`: {_md(text)}" for record, text in endpoints]
        if hidden:
            lines.append(f"- {_md(_hidden_endpoints_text(hidden))}")
        lines.append("")
    if warnings:
        lines += ["## Warnings", ""] + [f"- {_md(warning)}" for warning in warnings] + [""]
    return "\n".join(lines)


def plaintext_report(pe: PeImage, ndr: NdrScan, records: Sequence[InterfaceRecord], warnings: Sequence[str],
                     title: str, name: str, *, interfaces_truncated: bool = False) -> str:
    lines = [title, "=" * min(len(title), 80), "", _summary_line(pe, records, name, interfaces_truncated), ""]
    if records:
        lines += [_role_line(records), ""]
    if ndr.ndr64_present:
        lines.append(f"NDR64 transfer syntax present ({_count_phrase(len(ndr.ndr64_offsets), ndr.ndr64_truncated)} "
                     "occurrences).")
        lines.append("")
    for record in records:
        lines.append(f"{record.interface_uuid} v{record.interface_version}  "
                     f"{_hex(record.rva) or '-'}  {_safe_name(record.section) or '-'}  "
                     f"opnums={_count_phrase(record.opnum_count, record.opnum_count_truncated)}  "
                     f"flags={_flags_text(record.flags)}  role={record.role}  syntaxes={_syntaxes_text(record)}")
    endpoints, hidden = _shown_endpoint_lines(records)
    if endpoints:
        lines += ["", "Static endpoints:"] + [f"  {record.interface_uuid}  {text}" for record, text in endpoints]
        if hidden:
            lines.append(f"  {_hidden_endpoints_text(hidden)}")
    if warnings:
        lines += ["", "Warnings:"] + [f"  {warning}" for warning in warnings]
    return "\n".join(lines) + "\n"


_MD_SPECIAL = "\\`*_[]<>|"


def _md(text: object) -> str:
    """``text`` (from the file) as inert one-line Markdown."""
    out = []
    for char in str(text):
        if char in _MD_SPECIAL:
            out.append("\\" + char)
        elif ord(char) < 0x20 or ord(char) == 0x7F:
            out.append(f"\\x{ord(char):02x}")
        else:
            out.append(char)
    return "".join(out)


#: Most interfaces summarised in the stored metadata (a huge inventory stays a small summary).
MAX_METADATA_INTERFACES = 4096


def metadata_summary(pe: PeImage, ndr: NdrScan, records: Sequence[InterfaceRecord], *,
                     interfaces_truncated: bool = False) -> Dict[str, Any]:
    """A compact summary for ``bv.store_metadata`` (strings, integers, booleans, lists and dicts only).

    An entry's ``opnums`` key is omitted when the count is unknown (metadata
    cannot hold ``None``), and ``opnums_at_least`` marks a clamped count.
    ``interfaces_truncated`` is set when this summary's own cap dropped entries
    or when the walk itself stopped at its cap (the caller passes that flag).
    """
    entries: List[Dict[str, Any]] = []
    for record in records[:MAX_METADATA_INTERFACES]:
        entry: Dict[str, Any] = {"uuid": record.interface_uuid, "version": record.interface_version,
                                 "rva": _hex(record.rva) or "", "opnums_at_least": record.opnum_count_truncated,
                                 "role": record.role}
        if record.opnum_count is not None:
            entry["opnums"] = record.opnum_count
        entries.append(entry)
    return {
        "format": METADATA_FORMAT,
        "version": METADATA_VERSION,
        "arch": pe.arch,
        "interface_count": len(records),
        "interfaces_truncated": len(records) > MAX_METADATA_INTERFACES or bool(interfaces_truncated),
        "ndr64_present": ndr.ndr64_present,
        "interfaces": entries,
    }


def counts(records: Sequence[InterfaceRecord]) -> Tuple[int, int]:
    """``(interfaces, interfaces that resolved interpreter information)`` for a quick log line."""
    resolved = sum(1 for record in records if record.interpreter_info_rva is not None)
    return len(records), resolved
