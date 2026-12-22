"""Plugin registration (commands and settings) and the command implementations.

Each command reads the view's file bytes, runs the pure core to enumerate the
RPC server interfaces, and shows a report.  The work runs in a cancellable
background task; only the annotate command changes the view, in one undo step.
"""

from __future__ import annotations

import functools
import json
import threading
import traceback
from pathlib import Path
from typing import Callable, Optional, Set, Tuple

import binaryninja as bn

from . import bn_adapter as adapter
from .core.errors import ParseError
from .core.interface import walk_result
from .core.ndr_scan import scan
from .core.pe import PeImage
from .core.report import build_inventory, count_phrase, markdown_report, metadata_summary, plaintext_report

__all__ = ["MENU", "SETTINGS_GROUP", "COMMANDS", "SETTINGS", "AnalyzeTask", "ExportTask", "register"]

MENU = "RPC Interface Inventory"
SETTINGS_GROUP = "rpc_interface_inventory"
JSON_SUFFIX = ".rpc-inventory.json"

_REGISTERED = False
_RUNNING: Set[object] = set()
_RUNNING_LOCK = threading.Lock()

SETTINGS: Tuple[Tuple[str, dict], ...] = (
    ("annotate", {
        "title": "Annotate the view",
        "type": "boolean",
        "default": True,
        "description": ("When running Inventory Interfaces, also name and comment each interface structure "
                        "in the view (one undo step). Export and Show Report never change the view."),
    }),
    ("showReport", {
        "title": "Show report",
        "type": "boolean",
        "default": True,
        "description": "Show a Markdown report after a command.",
        "ignore": ["SettingsProjectScope", "SettingsResourceScope"],
    }),
)
_DEFAULTS = {name: props["default"] for name, props in SETTINGS}


def _key(name: str) -> str:
    return f"{SETTINGS_GROUP}.{name}"


def _register_settings() -> None:
    settings = bn.Settings()
    settings.register_group(SETTINGS_GROUP, MENU)
    for name, props in SETTINGS:
        if settings.register_setting(_key(name), json.dumps(props)) is False and not settings.contains(_key(name)):
            adapter.log("warn", f"setting {_key(name)} could not be registered; its default is used")


def _setting(name: str, bv=None) -> bool:
    try:
        settings = bn.Settings()
        if not settings.contains(_key(name)):
            return bool(_DEFAULTS[name])
        return bool(settings.get_bool(_key(name), bv))
    except Exception:  # API differences: fall back to the default
        return bool(_DEFAULTS[name])


def _notify(text: str, *, level: str = "info") -> None:
    adapter.log(level, text)
    if adapter.ui_enabled():
        adapter.show_message(MENU, text, error=level == "error", warning=level == "warn")


def _title(bv) -> str:
    return f"{MENU}: {adapter.file_name(bv)}"


# --------------------------------------------------------------------------- background task


def _view_key(bv) -> object:
    session = getattr(getattr(bv, "file", None), "session_id", None)
    return ("session", session) if isinstance(session, int) else ("object", id(bv))


def _launch(bv, task: "_Task") -> Optional["_Task"]:
    key = _view_key(bv)
    with _RUNNING_LOCK:
        busy = key in _RUNNING
        if not busy:
            _RUNNING.add(key)
    if busy:
        _notify(f"{MENU} is already running on {adapter.file_name(bv)}; wait for it to finish.", level="warn")
        return None
    task.guard = key
    try:
        task.start()
    except Exception:
        with _RUNNING_LOCK:
            _RUNNING.discard(key)
        raise
    return task


class _Task(bn.BackgroundTaskThread):
    def __init__(self, bv, label: str) -> None:
        super().__init__(f"{MENU}: {label}", True)
        self.bv = bv
        self.guard: Optional[object] = None
        self.completed = False

    def run(self) -> None:
        try:
            self._run()
        except Exception:
            adapter.log("error", f"{type(self).__name__} failed:\n{traceback.format_exc()}")
            if adapter.ui_enabled():
                adapter.show_message(MENU, "The command failed; the details are in the log.", error=True)
        finally:
            if self.guard is not None:
                with _RUNNING_LOCK:
                    _RUNNING.discard(self.guard)

    def _run(self) -> None:  # pragma: no cover - overridden
        raise NotImplementedError

    def _cancel_requested(self) -> bool:
        """``True`` once the user pressed Cancel on this task (polled between the stages)."""
        return bool(getattr(self, "cancelled", False))

    def _stop_if_cancelled(self) -> bool:
        if not self._cancel_requested():
            return False
        adapter.log("info", f"{MENU}: cancelled on {adapter.file_name(self.bv)}.")
        return True

    def _analyze(self):
        """``(pe, ndr, records, warnings, truncated)`` for the view, or ``None`` when it cannot be parsed or the
        task was cancelled.  ``truncated`` is ``True`` when the interface count is only "at least N"."""
        self.progress = f"{MENU}: reading the file"
        data, file_truncated = adapter.read_file(self.bv)
        if data is None:
            _notify(f"Could not read the file bytes of {adapter.file_name(self.bv)}.", level="warn")
            return None
        if self._stop_if_cancelled():
            return None
        self.progress = f"{MENU}: scanning for RPC interfaces"
        try:
            pe = PeImage.parse(data)
        except ParseError as exc:
            _notify(f"{adapter.file_name(self.bv)} is not a PE file the inventory can read: {exc}", level="warn")
            return None
        if self._stop_if_cancelled():
            return None
        ndr = scan(pe)
        if self._stop_if_cancelled():
            return None
        result = walk_result(pe, ndr)
        if self._stop_if_cancelled():
            return None
        records, warnings = result.records, list(result.warnings)
        if file_truncated:
            warnings.append(f"the file is larger than {adapter.MAX_FILE_BYTES:#x} bytes and only the first "
                            f"{len(data):#x} bytes were read; the counts are at least the numbers shown")
        for warning in warnings:
            adapter.log("warn", warning)
        return pe, ndr, records, warnings, result.interfaces_truncated or file_truncated

    def _report(self, pe, ndr, records, warnings, *, applied: str = "", truncated: bool = False) -> None:
        if not _setting("showReport", self.bv):
            return
        title = _title(self.bv)
        name = adapter.file_name(self.bv)
        markdown = markdown_report(pe, ndr, records, warnings, title, name, interfaces_truncated=truncated)
        if applied:
            markdown += f"\n## Changes to the view\n\n{applied}\n"
        adapter.show_report(self.bv, title, markdown,
                            plaintext_report(pe, ndr, records, warnings, title, name, interfaces_truncated=truncated))


class AnalyzeTask(_Task):
    """Run the inventory; ``annotate`` also names and comments the interfaces in the view.

    ``store`` writes the run summary into the view metadata; Show Report (No
    Changes) turns it off so that command leaves the view untouched.
    """

    def __init__(self, bv, *, annotate: bool, store: bool = True) -> None:
        super().__init__(bv, "inventorying RPC interfaces")
        self.annotate = annotate
        self.store = store

    def _run(self) -> None:
        result = self._analyze()
        if result is None:
            return
        pe, ndr, records, warnings, truncated = result
        applied = ""
        if self.annotate and records:
            if self._stop_if_cancelled():
                return
            self.progress = f"{MENU}: annotating the view"
            summary = adapter.annotate(self.bv, pe, records, self._cancel_requested)
            if summary.cancelled:
                kept = ("no changes were kept (rolled back)" if summary.reverted
                        else f"the changes made before the cancel were kept ({summary.symbols} symbols defined, "
                             f"{summary.comments} comments added)")
                _notify(f"{MENU} was cancelled while annotating {adapter.file_name(self.bv)}; {kept}.",
                        level="warn")
                return
            if summary.reverted:
                applied = "No changes were kept: the annotation failed and was rolled back."
            else:
                applied = (f"{summary.symbols} symbols defined, {summary.comments} comments added, "
                           f"{summary.unresolved} interfaces not mapped to an address.")
            applied += f" {summary.errors} errors (see the log)."
        if self._stop_if_cancelled():
            return
        if self.store:
            adapter.store_summary(self.bv, metadata_summary(pe, ndr, records, interfaces_truncated=truncated))
        name = adapter.file_name(self.bv)
        if records:
            adapter.log("info", f"{name}: {count_phrase(len(records), truncated)} RPC server interfaces ({pe.arch}).")
        else:
            _notify(f"No RPC server interfaces were found in {name}.", level="warn")
        self._report(pe, ndr, records, warnings, applied=applied, truncated=truncated)
        self.completed = True


class ExportTask(_Task):
    """Write the full JSON inventory to a file (never changes the view)."""

    def __init__(self, bv, path: str) -> None:
        super().__init__(bv, "exporting the inventory")
        self.path = path

    def _run(self) -> None:
        result = self._analyze()
        if result is None:
            return
        pe, ndr, records, warnings, truncated = result
        data = (json.dumps(build_inventory(pe, ndr, records, warnings, interfaces_truncated=truncated), indent=1,
                           ensure_ascii=False) + "\n")
        if self._stop_if_cancelled():
            return
        try:
            Path(self.path).write_text(data, encoding="utf-8", newline="\n")
        except OSError as exc:
            _notify(f"Could not write {self.path}: {exc}", level="error")
            return
        _notify(f"Wrote {count_phrase(len(records), truncated)} RPC interfaces of {adapter.file_name(self.bv)} "
                f"to {self.path}.")
        self.completed = True


# --------------------------------------------------------------------------- commands


def _safe(action: Callable) -> Callable:
    @functools.wraps(action)
    def wrapper(*args):
        try:
            return action(*args)
        except Exception as exc:
            adapter.log("error", f"{action.__name__} failed: {exc}\n{traceback.format_exc()}")
            if adapter.ui_enabled():
                adapter.show_message(MENU, str(exc), error=True)
            return None
    return wrapper


def _safe_check(check: Callable) -> Callable:
    @functools.wraps(check)
    def wrapper(*args) -> bool:
        try:
            return bool(check(*args))
        except Exception:
            return False
    return wrapper


def inventory_interfaces(bv) -> Optional[AnalyzeTask]:
    """Command: enumerate the RPC interfaces, report them, and annotate the view when the setting is on."""
    return _launch(bv, AnalyzeTask(bv, annotate=_setting("annotate", bv)))  # type: ignore[return-value]


def show_report_command(bv) -> Optional[AnalyzeTask]:
    """Command: enumerate the RPC interfaces and report them without changing the view."""
    return _launch(bv, AnalyzeTask(bv, annotate=False, store=False))  # type: ignore[return-value]


def export_inventory(bv) -> Optional[ExportTask]:
    """Command: write the full JSON inventory to a file."""
    default = f"{adapter.file_name(bv)}{JSON_SUFFIX}"
    path = bn.get_save_filename_input("Export the RPC interface inventory to", "JSON (*.json)", default)
    if not path:
        return None
    return _launch(bv, ExportTask(bv, str(path)))  # type: ignore[return-value]


def _has_view(bv) -> bool:
    return bv is not None


COMMANDS = (
    ("register", "Inventory Interfaces", "Enumerate the RPC server interfaces and report (annotates the view "
     "when enabled)", inventory_interfaces, _has_view),
    ("register", "Show Report (No Changes)", "List the RPC server interfaces without changing the view",
     show_report_command, _has_view),
    ("register", "Export Inventory (JSON)...", "Write the full RPC interface inventory to a JSON file",
     export_inventory, _has_view),
)


def register() -> None:
    """Register settings and commands once; later calls do nothing."""
    global _REGISTERED
    if _REGISTERED:
        return
    _REGISTERED = True
    try:
        _register_settings()
    except Exception as exc:  # the commands work with the defaults; do not lose them over a settings problem
        adapter.log("warn", f"the settings could not be registered ({exc}); their defaults are used")
    for method, name, description, action, check in COMMANDS:
        getattr(bn.PluginCommand, method)(f"{MENU}\\{name}", description, _safe(action), _safe_check(check))
