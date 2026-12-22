"""Locating the NDR transfer-syntax GUIDs in a PE file and anchoring candidate interface structures.

An ``RPC_SERVER_INTERFACE`` carries the NDR transfer syntax in its
``TransferSyntax`` field, which sits at a fixed offset (24 bytes) from the
start of the structure on every architecture the reader supports.  So every
occurrence of the NDR32 transfer-syntax GUID in the image is a candidate
``TransferSyntax`` field, and the structure that owns it starts 24 bytes
earlier.  The NDR64 GUID is located as well.  It appears in the
``MIDL_SYNTAX_INFO`` records of multiple-transfer-syntax interfaces (its
offsets are reported at the module level as evidence that the image negotiates
NDR64), and it is the ``TransferSyntax`` of an NDR64-only interface (MIDL
``/protocol ndr64``), so each NDR64 offset is also a candidate start; the
walker's ``Length`` check rejects the occurrences that are not interface
structures.

The GUIDs are stored in the little-endian memory layout of a Windows ``GUID``
(``Data1`` and ``Data2``/``Data3`` little-endian, ``Data4`` in order).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Tuple

from .pe import PeImage

__all__ = [
    "NDR32_GUID", "NDR32_PATTERN", "NDR64_GUID", "NDR64_PATTERN", "TRANSFER_SYNTAX_FIELD_OFFSET",
    "NdrScan", "guid_bytes", "scan",
]

#: Offset of the ``TransferSyntax`` field inside ``RPC_SERVER_INTERFACE`` (after ``Length`` and ``InterfaceId``);
#: the same on x86, x64 and ARM64 because everything before it is naturally aligned at four bytes.
TRANSFER_SYNTAX_FIELD_OFFSET = 24
#: The DCE / NDR (version 2.0) transfer-syntax GUID that MIDL writes into every classic server interface.
NDR32_GUID = "8a885d04-1ceb-11c9-9fe8-08002b104860"
#: The Microsoft NDR64 transfer-syntax GUID (64-bit NDR), used by multiple-transfer-syntax interfaces.
NDR64_GUID = "71710533-beba-4937-8319-b5dbef9ccc36"


def guid_bytes(text: str) -> bytes:
    """The 16-byte little-endian memory image of a ``XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX`` GUID string."""
    parts = text.split("-")
    if len(parts) != 5 or [len(p) for p in parts] != [8, 4, 4, 4, 12]:
        raise ValueError(f"not a GUID string: {text!r}")
    digits = "".join(parts)
    try:
        raw = bytes.fromhex(digits)
    except ValueError:
        raise ValueError(f"not a GUID string: {text!r}") from None
    data1 = raw[0:4][::-1]
    data2 = raw[4:6][::-1]
    data3 = raw[6:8][::-1]
    rest = raw[8:16]
    return data1 + data2 + data3 + rest


#: The NDR32 / NDR64 GUIDs as the 16-byte patterns they appear as in the file.
NDR32_PATTERN = guid_bytes(NDR32_GUID)
NDR64_PATTERN = guid_bytes(NDR64_GUID)


@dataclass(frozen=True)
class NdrScan:
    """Where the NDR GUIDs were found in a PE file, and the candidate interface-structure starts.

    ``candidate_starts`` are file offsets at which an ``RPC_SERVER_INTERFACE``
    may begin (each is an NDR32 GUID offset minus the fixed ``TransferSyntax``
    field offset, dropped when that would fall before the file start);
    ``ndr64_candidate_starts`` are the same for the NDR64 GUID offsets (an
    NDR64-only interface).
    ``*_truncated`` is ``True`` when the match cap was hit and later matches
    were not recorded (the report then says "at least N").
    """

    ndr32_offsets: Tuple[int, ...]
    ndr64_offsets: Tuple[int, ...]
    candidate_starts: Tuple[int, ...]
    ndr32_truncated: bool
    ndr64_truncated: bool
    ndr64_candidate_starts: Tuple[int, ...] = ()

    @property
    def ndr64_present(self) -> bool:
        return bool(self.ndr64_offsets)


def scan(pe: PeImage) -> NdrScan:
    """Find the NDR32 and NDR64 GUIDs in ``pe`` and derive the candidate interface starts."""
    ndr32, trunc32 = pe.find_all(NDR32_PATTERN)
    ndr64, trunc64 = pe.find_all(NDR64_PATTERN)
    starts = _anchor(ndr32)
    starts64 = _anchor(ndr64)
    return NdrScan(tuple(ndr32), tuple(ndr64), tuple(starts), trunc32, trunc64, tuple(starts64))


def _anchor(offsets: List[int]) -> List[int]:
    """The structure starts implied by ``TransferSyntax`` GUID ``offsets`` (negative starts dropped)."""
    return [offset - TRANSFER_SYNTAX_FIELD_OFFSET for offset in offsets if offset >= TRANSFER_SYNTAX_FIELD_OFFSET]
