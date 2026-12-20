"""Binary Ninja glue: read the view's file bytes for the core, and write the inventory back as labels.

The core is a raw-bytes PE parser, so this adapter feeds it the bytes of the
view's underlying file (``bv.file.raw``) and then maps the recovered RVAs to
addresses in the loaded view to place names and comments.  Mapping is
best-effort and guarded: the preferred image base is tried first, then the
view's own base, and an interface whose address cannot be resolved is left
unlabelled rather than labelled at a wrong address.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence

import binaryninja as bn

from .core.interface import InterfaceRecord
from .core.pe import PeImage
from .core.report import METADATA_FORMAT, METADATA_VERSION

__all__ = [
    "COMMENT_PREFIX", "LOGGER_NAME", "METADATA_KEY", "MAX_FILE_BYTES", "AnnotateSummary", "annotate",
    "file_name", "log", "read_file_bytes", "resolve_address", "show_message", "show_report", "store_summary",
    "stored_summary", "ui_enabled",
]

LOGGER_NAME = "RPC Interface Inventory"
#: Where the summary of a run is stored in the view's metadata (versioned by ``format`` and ``version``).
METADATA_KEY = "rpc_interface_inventory.state"
COMMENT_PREFIX = "[rpc-inventory]"
#: Hard cap on the file bytes read from a view (a System32 DLL is a few MB; this bounds a pathological file).
MAX_FILE_BYTES = 1 << 28
MAX_LOGGED_ERRORS = 20


# --------------------------------------------------------------------------- logging / UI


def log(level: str, message: str) -> None:
    writer = {"debug": bn.log_debug, "info": bn.log_info, "warn": bn.log_warn, "error": bn.log_error}[level]
    writer(message, LOGGER_NAME)


def ui_enabled() -> bool:
    check = getattr(bn, "core_ui_enabled", None)
    try:
        return bool(check()) if callable(check) else False
    except Exception:  # a UI probe must never break a command
        return False


def show_message(title: str, text: str, *, error: bool = False, warning: bool = False) -> None:
    if error:
        icon = bn.MessageBoxIcon.ErrorIcon
    elif warning:
        icon = bn.MessageBoxIcon.WarningIcon
    else:
        icon = bn.MessageBoxIcon.InformationIcon
    bn.show_message_box(title, text, bn.MessageBoxButtonSet.OKButtonSet, icon)


def show_report(bv, title: str, markdown: str, plaintext: str) -> None:
    shower = getattr(bv, "show_markdown_report", None) if bv is not None else None
    if callable(shower):
        shower(title, markdown, plaintext)
    else:
        bn.show_markdown_report(title, markdown, plaintext)


# --------------------------------------------------------------------------- view -> core input


def _leaf(raw: object) -> str:
    return str(raw or "").replace("\\", "/").rsplit("/", 1)[-1]


def file_name(bv) -> str:
    """The name the view is shown under, else the leaf of its file path, else ``view``."""
    metadata = getattr(bv, "file", None)
    try:
        shown = _leaf(getattr(metadata, "display_name", ""))
    except Exception:
        shown = ""
    return shown or _leaf(getattr(metadata, "filename", "")) or "view"


def read_file_bytes(bv, max_bytes: int = MAX_FILE_BYTES) -> Optional[bytes]:
    """The raw bytes of the view's underlying file (``bv.file.raw``), capped at ``max_bytes``.

    Returns ``None`` when the raw view is unavailable.  The core needs the
    on-disk file layout, so the mapped view's bytes are not a substitute.
    """
    metadata = getattr(bv, "file", None)
    raw = getattr(metadata, "raw", None)
    if raw is None:
        return None
    try:
        start = int(getattr(raw, "start", 0))
        length = int(getattr(raw, "end", start)) - start
    except (TypeError, ValueError):
        return None
    if length <= 0:
        return None
    if length > max_bytes:
        log("warn", f"the file is larger than {max_bytes:#x} bytes; only the first {max_bytes:#x} are read")
        length = max_bytes
    try:
        data = raw.read(start, length)
    except Exception as exc:  # a read failure must not crash the command
        log("error", f"could not read the file bytes: {exc}")
        return None
    return bytes(data or b"")


# --------------------------------------------------------------------------- results -> view


def resolve_address(bv, pe: PeImage, rva: int) -> Optional[int]:
    """The address in ``bv`` that holds the bytes at image ``rva``, or ``None`` when none maps.

    The preferred image base is tried first (an unrebased load), then the
    view's own base; a result is accepted only when it lies inside the view.
    """
    start = getattr(bv, "start", None)
    end = getattr(bv, "end", None)
    if not isinstance(start, int) or not isinstance(end, int):
        return None
    for base in (pe.image_base, start):
        address = base + rva
        if start <= address < end:
            return address
    return None


@dataclass
class AnnotateSummary:
    symbols: int = 0
    comments: int = 0
    unresolved: int = 0
    errors: int = 0
    reverted: bool = False


class _UndoState:
    reverted = False


@contextmanager
def _undo_group(bv) -> Iterator[_UndoState]:
    state = _UndoState()
    transaction = getattr(bv, "undoable_transaction", None)
    if callable(transaction):
        try:
            with transaction():
                yield state
        except Exception:
            state.reverted = True
            raise
        return
    begin = getattr(bv, "begin_undo_actions", None)
    token = begin() if callable(begin) else None
    try:
        yield state
    except Exception:
        revert = getattr(bv, "revert_undo_actions", None)
        if callable(revert):
            revert(token)
            state.reverted = True
        else:
            _commit(bv, token)
        raise
    _commit(bv, token)


def _commit(bv, token) -> None:
    commit = getattr(bv, "commit_undo_actions", None)
    if callable(commit):
        commit(token)


def _short_uuid(uuid: str) -> str:
    return uuid.split("-", 1)[0] if uuid else "interface"


def annotate(bv, pe: PeImage, records: Sequence[InterfaceRecord]) -> AnnotateSummary:
    """Name and comment each resolvable interface structure in one undo step (best-effort)."""
    summary = AnnotateSummary()
    state = _UndoState()
    try:
        with _undo_group(bv) as state:
            for record in records:
                if record.rva is None:
                    summary.unresolved += 1
                    continue
                address = resolve_address(bv, pe, record.rva)
                if address is None:
                    summary.unresolved += 1
                    continue
                _annotate_one(bv, address, record, summary)
    except Exception as exc:  # a view error must not crash the command
        summary.reverted = state.reverted
        summary.errors += 1
        log("error", f"annotation failed and was rolled back: {exc}" if summary.reverted
            else f"annotation stopped on an error: {exc}")
    return summary


def _annotate_one(bv, address: int, record: InterfaceRecord, summary: AnnotateSummary) -> None:
    name = f"RPC_SERVER_INTERFACE_{_short_uuid(record.interface_uuid)}"
    try:
        existing = bv.get_symbol_at(address)
        if existing is None:
            bv.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol, address, name))
            summary.symbols += 1
    except Exception as exc:
        _error(summary, f"could not name {address:#x}: {exc}")
    opnums = "unknown" if record.opnum_count is None else str(record.opnum_count)
    comment = (f"{COMMENT_PREFIX} RPC interface {record.interface_uuid} v{record.interface_version}, "
               f"{opnums} opnums, flags {record.flags:#x}")
    try:
        current = bv.get_comment_at(address) or ""
        if COMMENT_PREFIX not in current:
            bv.set_comment_at(address, f"{current}\n{comment}" if current else comment)
            summary.comments += 1
    except Exception as exc:
        _error(summary, f"could not comment {address:#x}: {exc}")


def _error(summary: AnnotateSummary, text: str) -> None:
    summary.errors += 1
    if summary.errors <= MAX_LOGGED_ERRORS:
        log("warn", text)


# --------------------------------------------------------------------------- stored summary


def store_summary(bv, summary: Dict[str, Any]) -> None:
    try:
        bv.store_metadata(METADATA_KEY, summary)
    except Exception as exc:  # the stored summary is a convenience for scripts
        log("debug", f"could not store the summary: {exc}")


def stored_summary(bv) -> Optional[Dict[str, Any]]:
    """The summary a previous run stored, or ``None`` (absent, unreadable, or a newer format)."""
    getter = getattr(bv, "query_metadata", None)
    if not callable(getter):
        return None
    try:
        value = getter(METADATA_KEY)
    except Exception:  # KeyError when absent, or an API without metadata
        return None
    if not isinstance(value, dict) or value.get("format") != METADATA_FORMAT:
        return None
    version = value.get("version")
    if not isinstance(version, int) or isinstance(version, bool) or not 1 <= version <= METADATA_VERSION:
        return None
    return value
