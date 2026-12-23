"""Offline stand-in for the parts of the Binary Ninja Python API used by this plugin (tests only).

Signatures follow the real API (checked against Binary Ninja's Python sources
by ``tests/test_api_conformance.py`` when an installation is present) so that a
wrong argument list fails here as it would in the product.  Module-level lists
record what the plugin did; ``reset()`` clears every piece of shared state
between tests.
"""

from __future__ import annotations

import enum
import json
from contextlib import contextmanager
from typing import Any, Callable, Dict, List, Optional, Sequence

FAKE = True


# --------------------------------------------------------------------------- enums (names and values of the API)


class Endianness(enum.IntEnum):
    LittleEndian = 0
    BigEndian = 1


class SegmentFlag(enum.IntFlag):
    SegmentExecutable = 1
    SegmentWritable = 2
    SegmentReadable = 4
    SegmentContainsData = 8
    SegmentContainsCode = 16
    SegmentDenyWrite = 32
    SegmentDenyExecute = 64


class SettingsScope(enum.IntFlag):
    SettingsInvalidScope = 0
    SettingsAutoScope = 1
    SettingsDefaultScope = 2
    SettingsUserScope = 4
    SettingsProjectScope = 8
    SettingsResourceScope = 16


class SymbolType(enum.IntEnum):
    FunctionSymbol = 0
    ImportAddressSymbol = 1
    ImportedFunctionSymbol = 2
    DataSymbol = 3
    ImportedDataSymbol = 4
    ExternalSymbol = 5
    LibraryFunctionSymbol = 6
    SymbolicFunctionSymbol = 7
    LocalLabelSymbol = 8


class SymbolBinding(enum.IntEnum):
    NoBinding = 0
    LocalBinding = 1
    GlobalBinding = 2
    WeakBinding = 3


class MessageBoxButtonSet(enum.IntEnum):
    OKButtonSet = 0
    YesNoButtonSet = 1
    YesNoCancelButtonSet = 2


class MessageBoxIcon(enum.IntEnum):
    InformationIcon = 0
    QuestionIcon = 1
    WarningIcon = 2
    ErrorIcon = 3


class MessageBoxButtonResult(enum.IntEnum):
    NoButton = 0
    YesButton = 1
    OKButton = 2
    CancelButton = 3


class MetadataStoreFlag(enum.IntFlag):
    MetadataStoreEphemeral = 0
    MetadataStorePersistent = 1
    MetadataStoreMarksAnalysisChanged = 2


# --------------------------------------------------------------------------- shared recorder state

LOG: List[tuple] = []  # (level, text, logger)
MESSAGES: List[tuple] = []  # (title, text, buttons, icon)
REPORTS: List[tuple] = []  # (view or None, title, contents, plaintext)
PROMPTS: List[tuple] = []  # (function name, args)
RESPONSES: Dict[str, List[Any]] = {}
STATE: Dict[str, Any] = {"ui": False}


def queue_response(function: str, value: Any) -> None:
    """Script the next answer of an interaction function (FIFO per function)."""
    RESPONSES.setdefault(function, []).append(value)


def _answer(function: str, args: tuple, default: Any = None) -> Any:
    PROMPTS.append((function, args))
    queue = RESPONSES.get(function)
    return queue.pop(0) if queue else default


def reset() -> None:
    LOG.clear()
    MESSAGES.clear()
    REPORTS.clear()
    PROMPTS.clear()
    RESPONSES.clear()
    STATE["ui"] = False
    PluginCommand.reset()
    Settings.reset()


# --------------------------------------------------------------------------- logging


def _logger(level: str) -> Callable[..., None]:
    def write(text: Any, logger: str = "") -> None:
        LOG.append((level, str(text), logger))
    write.__name__ = f"log_{level}"
    return write


log_debug = _logger("debug")
log_info = _logger("info")
log_warn = _logger("warn")
log_error = _logger("error")


# --------------------------------------------------------------------------- plugin commands


class PluginCommand:
    registered: List[Dict[str, Any]] = []

    @classmethod
    def reset(cls) -> None:
        cls.registered = []

    @classmethod
    def _add(cls, kind: str, name: str, description: str, action: Callable, is_valid: Optional[Callable]) -> None:
        if not isinstance(name, str) or not isinstance(description, str) or not callable(action):
            raise TypeError("PluginCommand registration needs (str, str, callable[, callable])")
        if is_valid is not None and not callable(is_valid):
            raise TypeError("is_valid must be callable")
        cls.registered.append({"kind": kind, "name": name, "description": description, "action": action,
                               "is_valid": is_valid})

    @classmethod
    def register(cls, name: str, description: str, action: Callable, is_valid: Optional[Callable] = None) -> None:
        cls._add("view", name, description, action, is_valid)

    @classmethod
    def register_for_address(cls, name: str, description: str, action: Callable,
                             is_valid: Optional[Callable] = None) -> None:
        cls._add("address", name, description, action, is_valid)

    @classmethod
    def find(cls, name: str) -> Dict[str, Any]:
        matches = [c for c in cls.registered if c["name"] == name]
        if len(matches) != 1:
            raise KeyError(f"{len(matches)} commands named {name!r}")
        return matches[0]


# --------------------------------------------------------------------------- settings


class Settings:
    """Dict-backed settings; values are stored per (key, resource id)."""

    _groups: Dict[str, str] = {}
    _schema: Dict[str, Dict[str, Any]] = {}
    _values: Dict[tuple, Any] = {}

    def __init__(self, instance_id: str = "default", handle: Any = None) -> None:
        self.instance_id = instance_id

    @classmethod
    def reset(cls) -> None:
        cls._groups = {}
        cls._schema = {}
        cls._values = {}

    def register_group(self, group: str, title: str) -> bool:
        self._groups[group] = title
        return True

    def register_setting(self, key: str, properties: str) -> bool:
        props = json.loads(properties)
        group = key.split(".", 1)[0]
        if group not in self._groups or "." not in key:
            return False
        for required in ("title", "type", "description"):
            if required not in props:
                raise ValueError(f"setting {key} lacks {required!r}")
        if props["type"] not in ("array", "boolean", "number", "string", "object"):
            raise ValueError(f"setting {key} has an invalid type")
        self._schema[key] = props
        return True

    def contains(self, key: str) -> bool:
        return key in self._schema

    @staticmethod
    def _resource_id(resource: Any) -> Any:
        return None if resource is None else id(resource)

    def get_bool(self, key: str, resource: Any = None) -> bool:
        props = self._schema[key]
        if props["type"] != "boolean":
            raise TypeError(f"{key} is not a boolean setting")
        for scope in (self._resource_id(resource), None):
            if (key, scope) in self._values:
                return bool(self._values[(key, scope)])
        return bool(props.get("default"))

    def set_bool(self, key: str, value: bool, resource: Any = None,
                 scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        if self._schema.get(key, {}).get("type") != "boolean":
            raise TypeError(f"{key} is not a boolean setting")
        self._values[(key, self._resource_id(resource))] = bool(value)
        return True


# --------------------------------------------------------------------------- background tasks


class BackgroundTask:
    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False, handle: Any = None) -> None:
        self.progress = initial_progress_text
        self.can_cancel = can_cancel
        self.cancelled = False
        self.finished = False

    def finish(self) -> None:
        self.finished = True

    def cancel(self) -> None:
        self.cancelled = True


class BackgroundTaskThread(BackgroundTask):
    """``start()`` runs ``run()`` synchronously so tests can inspect the outcome right away."""

    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False) -> None:
        super().__init__(initial_progress_text, can_cancel)
        self.started = False

    def run(self) -> None:
        pass

    def start(self) -> None:
        if self.started:
            raise RuntimeError("Can not call run more than once per thread")
        self.started = True
        try:
            self.run()
        finally:
            self.finish()

    def join(self, timeout: Optional[float] = None) -> None:
        return None


# --------------------------------------------------------------------------- interaction


def core_ui_enabled() -> bool:
    return bool(STATE["ui"])


def get_save_filename_input(prompt: str, ext: str = "", default_name: str = "") -> Optional[str]:
    return _answer("get_save_filename_input", (prompt, ext, default_name))


def show_message_box(title: str, text: str, buttons: MessageBoxButtonSet = MessageBoxButtonSet.OKButtonSet,
                     icon: MessageBoxIcon = MessageBoxIcon.InformationIcon) -> MessageBoxButtonResult:
    MESSAGES.append((title, text, buttons, icon))
    ok = buttons == MessageBoxButtonSet.OKButtonSet
    default = MessageBoxButtonResult.OKButton if ok else MessageBoxButtonResult.YesButton
    return _answer("show_message_box", (title, text), default)


def show_markdown_report(title: str, contents: str, plaintext: str = "") -> None:
    REPORTS.append((None, title, contents, plaintext))


# --------------------------------------------------------------------------- core objects


class Architecture:
    def __init__(self, name: str = "x86_64", address_size: int = 8,
                 endianness: Endianness = Endianness.LittleEndian) -> None:
        self.name = name
        self.address_size = address_size
        self.endianness = endianness


class CoreSymbol:
    def __init__(self, sym_type: SymbolType, addr: int, short_name: str, full_name: Optional[str] = None,
                 raw_name: Optional[str] = None, binding: Optional[SymbolBinding] = None, namespace: Any = None,
                 ordinal: int = 0, auto: bool = False) -> None:
        if isinstance(sym_type, str):
            sym_type = SymbolType[sym_type]
        self.type = SymbolType(sym_type)
        self.address = addr
        self.short_name = short_name
        self.full_name = full_name if full_name is not None else short_name
        self.raw_name = raw_name if raw_name is not None else self.full_name
        self.binding = binding if binding is not None else SymbolBinding.NoBinding
        self.namespace = namespace
        self.ordinal = ordinal
        self.auto = auto

    @property
    def name(self) -> str:
        return self.raw_name


class Symbol(CoreSymbol):
    def __init__(self, sym_type, addr, short_name, full_name=None, raw_name=None, binding=None, namespace=None,
                 ordinal=0):
        if not isinstance(short_name, str):
            raise TypeError("symbol names are strings")
        super().__init__(sym_type, addr, short_name, full_name, raw_name, binding, namespace, ordinal, auto=False)


class Segment:
    def __init__(self, start: int, length: int,
                 flags: int = SegmentFlag.SegmentReadable | SegmentFlag.SegmentExecutable,
                 data_length: Optional[int] = None, data_offset: int = 0) -> None:
        self._start = start
        self._length = length
        self._data_length = length if data_length is None else data_length
        self._data_offset = data_offset
        self.flags = int(flags)

    @property
    def data_offset(self) -> int:
        return self._data_offset

    @property
    def start(self) -> int:
        return self._start

    @property
    def end(self) -> int:
        return self._start + self._length

    @property
    def data_length(self) -> int:
        return self._data_length

    @property
    def executable(self) -> bool:
        return bool(self.flags & SegmentFlag.SegmentExecutable)

    @property
    def readable(self) -> bool:
        return bool(self.flags & SegmentFlag.SegmentReadable)

    @property
    def writable(self) -> bool:
        return bool(self.flags & SegmentFlag.SegmentWritable)


class FileMetadata:
    _next_session = [1]

    def __init__(self, filename: str = "") -> None:
        self.filename = filename
        self._display_name = ""
        self.raw: Optional["BinaryView"] = None
        self._session_id = FileMetadata._next_session[0]
        FileMetadata._next_session[0] += 1

    @property
    def session_id(self) -> int:
        return self._session_id

    @property
    def display_name(self) -> str:
        return self._display_name or self.filename.replace("\\", "/").rsplit("/", 1)[-1]

    @display_name.setter
    def display_name(self, value: str) -> None:
        self._display_name = str(value)


_METADATA_TYPES = (str, bytes, int, float, bool, list, tuple, dict)


def _check_metadata(value: Any, depth: int = 0) -> None:
    if depth > 64:
        raise ValueError("metadata nests too deeply")
    if value is None or not isinstance(value, _METADATA_TYPES):
        raise ValueError(f"{type(value).__name__} cannot be stored as metadata")
    if isinstance(value, int) and not isinstance(value, bool) and not -(1 << 63) <= value < (1 << 64):
        raise ValueError("integer metadata must fit in 64 bits")
    if isinstance(value, (list, tuple)):
        for item in value:
            _check_metadata(item, depth + 1)
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError("metadata dictionary keys must be strings")
            _check_metadata(item, depth + 1)


class BinaryView:
    """Bytearray-backed view with the subset of ``BinaryView`` used by the plugin."""

    def __init__(self, data: bytes = b"", *, start: int = 0, arch: Optional[Architecture] = None,
                 segments: Optional[Sequence[Segment]] = None, view_type: str = "PE",
                 filename: str = "sample.dll", raw: Optional["BinaryView"] = None) -> None:
        self._data = bytearray(data)
        self._start = start
        self.arch = arch if arch is not None else Architecture()
        self.view_type = view_type
        self.file = FileMetadata(filename)
        self.file.raw = raw
        self._segments = list(segments) if segments is not None else [Segment(start, len(data))]
        self.comments: Dict[int, str] = {}
        self._user_symbols: Dict[int, CoreSymbol] = {}
        self._metadata: Dict[str, Any] = {}
        self.mutations: List[tuple] = []
        self.reads: List[tuple] = []
        self.open_undo: Optional[str] = None
        self.undo_groups = 0
        self.reverted = 0
        self._session: Dict[str, Any] = {}
        self._snapshots: List[tuple] = []

    # -- state snapshots for revert
    def _snapshot(self) -> tuple:
        return (dict(self._user_symbols), dict(self.comments), dict(self._metadata))

    def _restore(self, snap: tuple) -> None:
        self._user_symbols, self.comments, self._metadata = snap
        self.reverted += 1

    @property
    def session_data(self) -> Dict[str, Any]:
        return self._session

    # -- geometry / bytes
    @property
    def start(self) -> int:
        return self._start

    @property
    def end(self) -> int:
        return self._start + len(self._data)

    @property
    def length(self) -> int:
        return len(self._data)

    def __len__(self) -> int:
        return len(self._data)

    @property
    def address_size(self) -> int:
        return self.arch.address_size if self.arch is not None else 8

    @property
    def endianness(self) -> Endianness:
        return self.arch.endianness if self.arch is not None else Endianness.LittleEndian

    def read(self, addr: int, length: int) -> bytes:
        self.reads.append((addr, length))
        lo = max(addr, self._start) - self._start
        hi = min(addr + length, self.end) - self._start
        return bytes(self._data[lo:hi]) if hi > lo and addr >= self._start else b""

    @property
    def segments(self) -> List[Segment]:
        return list(self._segments)

    def get_address_for_data_offset(self, offset: int) -> Optional[int]:
        """The address of the first segment that holds parent-view (file) ``offset``, as in Binary Ninja."""
        for segment in self._segments:
            if segment.data_offset <= offset < segment.data_offset + segment.data_length:
                return segment.start + (offset - segment.data_offset)
        return None

    # -- symbols
    def define_user_symbol(self, sym: CoreSymbol) -> None:
        if not isinstance(sym, CoreSymbol):
            raise TypeError("define_user_symbol needs a Symbol")
        self._user_symbols[sym.address] = sym
        self.mutations.append(("symbol", sym.address))

    def undefine_user_symbol(self, sym: CoreSymbol) -> None:
        if self._user_symbols.get(sym.address) is sym:
            del self._user_symbols[sym.address]
        self.mutations.append(("undefine", sym.address))

    def get_symbol_at(self, addr: int, namespace: Any = None) -> Optional[CoreSymbol]:
        return self._user_symbols.get(addr)

    # -- metadata
    def store_metadata(self, key: str, md: Any,
                       flags: Any = MetadataStoreFlag.MetadataStorePersistent,
                       isAuto: Optional[bool] = None) -> None:
        _check_metadata(md)
        self._metadata[key] = json.loads(json.dumps(md))

    def query_metadata(self, key: str) -> Any:
        if key not in self._metadata:
            raise KeyError(key)
        return self._metadata[key]

    def remove_metadata(self, key: str) -> None:
        self._metadata.pop(key, None)

    # -- comments
    def get_comment_at(self, addr: int) -> str:
        return self.comments.get(addr, "")

    def set_comment_at(self, addr: int, comment: str) -> None:
        self.mutations.append(("comment", addr))
        self.comments[addr] = comment

    # -- undo (an exception inside a transaction reverts it, as in Binary Ninja)
    @contextmanager
    def undoable_transaction(self):
        self.undo_groups += 1
        self.open_undo = "transaction"
        snap = self._snapshot()
        try:
            yield
        except Exception:
            self._restore(snap)
            raise
        finally:
            self.open_undo = None

    def begin_undo_actions(self, anonymous_allowed: bool = True) -> str:
        self.open_undo = f"undo-{self.undo_groups}"
        self._snapshots.append(self._snapshot())
        return self.open_undo

    def commit_undo_actions(self, id: Optional[str] = None) -> None:
        self.undo_groups += 1
        self.open_undo = None
        if self._snapshots:
            self._snapshots.pop()

    def revert_undo_actions(self, id: Optional[str] = None) -> None:
        self.open_undo = None
        if self._snapshots:
            self._restore(self._snapshots.pop())

    # -- reports
    def show_markdown_report(self, title: str, contents: str, plaintext: str = "") -> None:
        REPORTS.append((self, title, contents, plaintext))


FakeBinaryView = BinaryView
