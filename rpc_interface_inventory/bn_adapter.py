"""Binary Ninja glue: read the view's file bytes for the core, and write the inventory back as labels.

The core is a raw-bytes PE parser, so this adapter feeds it the bytes of the
view's underlying file (``bv.file.raw``) and then maps the recovered RVAs to
addresses in the loaded view to place names and comments.  Mapping goes
through the file offset: the RVA is turned into a file offset with the PE
section table, and the view's own segment map
(``bv.get_address_for_data_offset``) gives the address that holds those file
bytes, so a rebased view or the Raw view is labelled where the bytes really
are.  An interface whose address cannot be resolved is left unlabelled rather
than labelled at a wrong address.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple

import binaryninja as bn

from .core.interface import ROLE_CLIENT, InterfaceRecord
from .core.pe import PeImage
from .core.report import METADATA_FORMAT, METADATA_VERSION, count_phrase

__all__ = [
    "COMMENT_PREFIX", "LOGGER_NAME", "METADATA_KEY", "MAX_FILE_BYTES", "AnnotateSummary", "annotate",
    "file_name", "log", "read_file", "read_file_bytes", "resolve_address", "show_message", "show_report",
    "store_summary", "stored_summary", "ui_enabled",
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
    :func:`read_file` also says whether the cap cut the file short.
    """
    return read_file(bv, max_bytes)[0]


def read_file(bv, max_bytes: int = MAX_FILE_BYTES) -> Tuple[Optional[bytes], bool]:
    """``(bytes, truncated)``: :func:`read_file_bytes`, plus ``True`` when the file was cut at ``max_bytes``."""
    metadata = getattr(bv, "file", None)
    raw = getattr(metadata, "raw", None)
    if raw is None:
        return None, False
    try:
        start = int(getattr(raw, "start", 0))
        length = int(getattr(raw, "end", start)) - start
    except (TypeError, ValueError):
        return None, False
    if length <= 0:
        return None, False
    truncated = False
    if length > max_bytes:
        log("warn", f"the file is larger than {max_bytes:#x} bytes; only the first {max_bytes:#x} are read")
        length = max_bytes
        truncated = True
    try:
        data = raw.read(start, length)
    except Exception as exc:  # a read failure must not crash the command
        log("error", f"could not read the file bytes: {exc}")
        return None, False
    return bytes(data or b""), truncated


# --------------------------------------------------------------------------- results -> view


def resolve_address(bv, pe: PeImage, rva: int) -> Optional[int]:
    """The address in ``bv`` that holds the bytes at image ``rva``, or ``None`` when none maps.

    ``rva`` is turned into a file offset with the PE section table, and the
    view's segment map (``get_address_for_data_offset``) gives the address of
    those file bytes, which is right for an unrebased, a rebased and a Raw
    view alike.  A result is accepted only when it lies inside the view.
    """
    start = getattr(bv, "start", None)
    end = getattr(bv, "end", None)
    if not isinstance(start, int) or not isinstance(end, int):
        return None
    offset = pe.rva_to_offset(rva)
    if offset is None:
        return None
    mapper = getattr(bv, "get_address_for_data_offset", None)
    if not callable(mapper):
        return None
    try:
        address = mapper(offset)
    except Exception:  # a view without a segment map for this offset
        return None
    if not isinstance(address, int) or isinstance(address, bool) or not start <= address < end:
        return None
    return address


@dataclass
class AnnotateSummary:
    symbols: int = 0
    comments: int = 0
    unresolved: int = 0
    errors: int = 0
    reverted: bool = False
    cancelled: bool = False


class _UndoState:
    reverted = False


class _Cancelled(Exception):
    """Raised inside the undo group when the task is cancelled, so the partial annotation is rolled back."""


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


def annotate(bv, pe: PeImage, records: Sequence[InterfaceRecord],
             should_cancel: Optional[Callable[[], bool]] = None) -> AnnotateSummary:
    """Name and comment each resolvable interface structure in one undo step (best-effort).

    ``should_cancel`` is polled before each record; when it returns ``True``
    the undo group is rolled back where the API allows it, and the summary's
    ``cancelled`` and ``reverted`` flags say what happened to the view.
    """
    summary = AnnotateSummary()
    state = _UndoState()
    try:
        with _undo_group(bv) as state:
            for record in records:
                if should_cancel is not None and should_cancel():
                    raise _Cancelled()
                if record.rva is None:
                    summary.unresolved += 1
                    continue
                address = resolve_address(bv, pe, record.rva)
                if address is None:
                    summary.unresolved += 1
                    continue
                _annotate_one(bv, address, record, summary)
    except _Cancelled:
        summary.cancelled = True
        summary.reverted = state.reverted
        log("warn", "annotation was cancelled and rolled back" if summary.reverted
            else "annotation was cancelled; the changes made before the cancel were kept")
    except Exception as exc:  # a view error must not crash the command
        summary.reverted = state.reverted
        summary.errors += 1
        log("error", f"annotation failed and was rolled back: {exc}" if summary.reverted
            else f"annotation stopped on an error: {exc}")
    return summary


def _own_names(record: InterfaceRecord) -> Tuple[str, ...]:
    """Every label this plugin has ever given ``record``'s structure (server label in 1.0.x, either label now)."""
    short = _short_uuid(record.interface_uuid)
    return (f"RPC_SERVER_INTERFACE_{short}", f"RPC_CLIENT_INTERFACE_{short}")


def _annotate_one(bv, address: int, record: InterfaceRecord, summary: AnnotateSummary) -> None:
    kind = "RPC_CLIENT_INTERFACE" if record.role == ROLE_CLIENT else "RPC_SERVER_INTERFACE"
    name = f"{kind}_{_short_uuid(record.interface_uuid)}"
    try:
        existing = bv.get_symbol_at(address)
        if existing is None:
            bv.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol, address, name))
            summary.symbols += 1
        elif getattr(existing, "name", None) != name and getattr(existing, "name", None) in _own_names(record):
            #: A label this plugin gave earlier (e.g. the server label on a client structure); a user's own name
            #: is never replaced.
            bv.undefine_user_symbol(existing)
            bv.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol, address, name))
            summary.symbols += 1
    except Exception as exc:
        _error(summary, f"could not name {address:#x}: {exc}")
    opnums = count_phrase(record.opnum_count, record.opnum_count_truncated)
    comment = (f"{COMMENT_PREFIX} RPC interface {record.interface_uuid} v{record.interface_version}, "
               f"{opnums} opnums, flags {record.flags:#x}")
    if record.role == ROLE_CLIENT:
        comment += ", client interface structure"
    try:
        current = bv.get_comment_at(address) or ""
        if COMMENT_PREFIX not in current:
            bv.set_comment_at(address, f"{current}\n{comment}" if current else comment)
            summary.comments += 1
        else:
            #: Replace this plugin's own earlier line (it starts with the prefix); other lines stay as they are.
            lines = current.split("\n")
            updated = [comment if line.startswith(COMMENT_PREFIX) else line for line in lines]
            if updated != lines:
                bv.set_comment_at(address, "\n".join(updated))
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
    except Exception as exc:  # the stored summary is a convenience for scripts, but a dropped write is reported
        log("warn", f"could not store the summary: {exc}")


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
