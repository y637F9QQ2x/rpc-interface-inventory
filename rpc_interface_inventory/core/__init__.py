"""Pure-Python RPC interface inventory: parse a PE file's bytes and enumerate its RPC server interfaces.

The public entry point is :func:`inventory`, which takes the raw bytes of one
PE file (the orchestrator reads the file; the core never touches the file
system) and returns the JSON-compatible inventory described in
:mod:`.report`.  Everything here is standard library only, bounds-checked and
bounded, and raises :class:`~.errors.ParseError` for input that is not a PE
file.
"""

from __future__ import annotations

from typing import Any, Dict, List

from . import interface as _interface
from . import ndr_scan as _ndr_scan
from . import report as _report
from .errors import LimitError, ParseError
from .interface import InterfaceRecord, walk, walk_result
from .ndr_scan import NdrScan, scan
from .pe import PeImage
from .report import build_inventory

__all__ = [
    "InterfaceRecord", "LimitError", "NdrScan", "ParseError", "PeImage", "build_inventory", "inventory",
    "inventory_records", "scan", "walk", "walk_result",
]


def _analyze(data: bytes):
    pe = PeImage.parse(data)
    ndr = scan(pe)
    result = walk_result(pe, ndr)
    return pe, ndr, result


def inventory(data: bytes) -> Dict[str, Any]:
    """The full JSON inventory for one PE file's bytes (module header plus the ``interfaces`` array).

    Raises :class:`ParseError` when ``data`` is not a PE file.
    """
    pe, ndr, result = _analyze(data)
    return build_inventory(pe, ndr, result.records, result.warnings,
                           interfaces_truncated=result.interfaces_truncated)


def inventory_records(data: bytes) -> List[InterfaceRecord]:
    """Only the parsed :class:`InterfaceRecord` objects for one PE file's bytes (no JSON shaping)."""
    _pe, _ndr, result = _analyze(data)
    return result.records
