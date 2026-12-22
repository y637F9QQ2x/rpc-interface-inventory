"""A small, bounded Portable Executable reader over a ``memoryview`` of file bytes.

The reader parses only what the RPC interface scan needs: the DOS and NT
headers, the COFF and optional headers (PE32 and PE32+), the section table and
the data directories, and it builds the maps between relative virtual
addresses (RVAs), virtual addresses (VAs) and file offsets.  It never maps the
file into an address space and never follows anything it was not asked to: it
hands back bounded reads so the interface walker can chase pointer chains
itself.

Every read is bounds-checked against the mapped file; sizes and counts that
come from the file are capped (:data:`MAX_SECTIONS`, :data:`MAX_DIRECTORIES`)
so a crafted header cannot make the reader allocate or loop without bound.
Malformed input raises :class:`ParseError` only, never ``struct.error`` or
``IndexError``; nothing here can hang.
"""

from __future__ import annotations

import struct
from bisect import bisect_right
from dataclasses import dataclass
from types import MappingProxyType
from typing import Callable, List, Optional, Tuple

from .errors import LimitError, ParseError

__all__ = [
    "FIND_WINDOW", "MAX_DIRECTORIES", "MAX_SCAN_HITS", "MAX_SECTIONS", "PeImage", "Section", "arch_name",
    "find_all", "find_bytes",
]

#: Machine field (COFF header) to the short architecture name the reports use.
_MACHINES = MappingProxyType({
    0x014C: "x86", 0x8664: "x64", 0xAA64: "arm64", 0x01C0: "arm", 0x01C2: "thumb", 0x01C4: "armnt",
    0x0200: "ia64", 0x0EBC: "efi", 0x5032: "riscv32", 0x5064: "riscv64", 0x6232: "loongarch32",
    0x6264: "loongarch64", 0xAA65: "arm64ec", 0xA641: "arm64x",
})
#: PE optional-header magic to pointer size in bytes.
_MAGIC_PTR = MappingProxyType({0x10B: 4, 0x20B: 8})
#: Largest number of section headers read from one file (a valid image has far fewer; the cap stops a
#: crafted count field from making a huge table).  A larger count is clamped and reported as "at least N".
MAX_SECTIONS = 4096
#: Largest number of data-directory entries honoured (the PE format defines 16).
MAX_DIRECTORIES = 16
#: Most matches :func:`find_all` returns for one pattern; a larger count stops and is reported as "at least N".
MAX_SCAN_HITS = 1 << 20
#: Start positions one ``bytes.find`` call covers.  A whole-file search runs to the next hit in a single
#: call that holds the GIL; a window keeps that call short even on a file with no hit.
FIND_WINDOW = 1 << 20
_SECTION_SIZE = 40


def arch_name(machine: int) -> str:
    """The short architecture name for a COFF ``machine`` value (``pe-<hex>`` when unknown)."""
    return _MACHINES.get(machine, f"pe-{machine:#x}")


def find_bytes(data, needle: bytes, start: int = 0, window: int = FIND_WINDOW) -> int:
    """``data.find(needle, start)`` computed from searches that each cover ``window`` start positions.

    Each search also sees the ``len(needle) - 1`` bytes after its window, so a
    match starting inside the window is found whole; the result equals a single
    search over the whole buffer.  ``data`` is anything ``bytes.find`` accepts
    (``bytes`` or ``memoryview``).
    """
    if window < 1:
        raise ValueError("the search window must be at least one byte")
    size = len(data)
    if start < 0:
        start = max(0, size + start)
    if not needle:
        return start if start <= size else -1
    overlap = len(needle) - 1
    position = start
    while position < size:
        end = min(size, position + window + overlap)
        hit = _find(data, needle, position, end)
        if hit >= 0:
            return hit
        if end >= size:
            break
        position += window
    return -1


def _find(data, needle: bytes, start: int, end: int) -> int:
    if isinstance(data, memoryview):
        chunk = bytes(data[start:end])
        hit = chunk.find(needle)
        return start + hit if hit >= 0 else -1
    return data.find(needle, start, end)


def find_all(data, needle: bytes, limit: int = MAX_SCAN_HITS) -> Tuple[List[int], bool]:
    """Every start offset of ``needle`` in ``data`` (non-overlapping forward scan), and whether it was capped.

    Returns ``(offsets, truncated)``.  ``truncated`` is ``True`` when the cap
    ``limit`` was reached and later matches were not returned (the caller then
    reports "at least N").

    The scan copies each :data:`FIND_WINDOW`-sized window of a ``memoryview``
    exactly once (plus the ``len(needle) - 1`` byte overlap so a match that
    straddles a window boundary is still found whole) and collects every hit in
    that window before advancing.  Total copying is therefore ``O(len(data))``
    regardless of how many matches the buffer holds: a buffer densely packed
    with ``needle`` can no longer force a fresh whole-window copy per hit.
    """
    if not needle:
        raise ValueError("the search pattern must not be empty")
    size = len(data)
    needle_len = len(needle)
    overlap = needle_len - 1
    is_view = isinstance(data, memoryview)
    offsets: List[int] = []
    base = 0
    #: Smallest start offset the next (non-overlapping) match may take.
    next_start = 0
    while base < size:
        #: The window carries the ``overlap`` trailing bytes so a match that starts in this window but ends in
        #: the next is found whole here; a match that *starts* at or after ``base + FIND_WINDOW`` needs a byte
        #: past the window, so ``chunk.find`` never returns it and it falls naturally to the next window.  No
        #: hit is therefore counted twice, and ``next_start`` keeps the scan non-overlapping across windows.
        end = min(size, base + FIND_WINDOW + overlap)
        chunk = bytes(data[base:end]) if is_view else data[base:end]
        local = next_start - base
        if local < 0:
            local = 0
        while True:
            hit = chunk.find(needle, local)
            if hit < 0:
                break
            start = base + hit
            offsets.append(start)
            if len(offsets) >= limit:
                return offsets, True
            next_start = start + needle_len
            local = next_start - base
        base += FIND_WINDOW
    return offsets, False


@dataclass(frozen=True)
class Section:
    """One image section, as named by the section table (every field comes straight from the header)."""

    name: str
    virtual_size: int
    virtual_address: int
    raw_size: int
    raw_pointer: int
    characteristics: int

    @property
    def mapped_size(self) -> int:
        """The number of bytes the section occupies in memory (virtual size, or the raw size when zero)."""
        return self.virtual_size or self.raw_size

    @property
    def file_size(self) -> int:
        """The number of bytes of the section that the file actually holds (never more than is mapped)."""
        size = self.mapped_size
        return self.raw_size if size == 0 else min(self.raw_size, size)


def _u(fmt: str, data, offset: int) -> tuple:
    try:
        return struct.unpack_from(fmt, data, offset)
    except (struct.error, OverflowError):
        raise ParseError(f"truncated header ({fmt})", offset) from None


#: A sorted address index: parallel ``(starts, ends, sections)`` tuples so an address lookup is a binary
#: search (:func:`_index_lookup`) instead of a linear scan over every section.  Built once per image.
_RangeIndex = Tuple[Tuple[int, ...], Tuple[int, ...], Tuple[Section, ...]]


def _range_index(sections: Tuple[Section, ...], start_of: Callable[[Section], int],
                 extent_of: Callable[[Section], int]) -> _RangeIndex:
    """Sort the sections with a positive ``extent`` by ``start`` into the parallel arrays a lookup bisects."""
    rows: List[Tuple[int, int, Section]] = []
    for section in sections:
        extent = extent_of(section)
        if extent > 0:
            start = start_of(section)
            rows.append((start, start + extent, section))
    rows.sort(key=lambda row: row[0])
    starts = tuple(row[0] for row in rows)
    ends = tuple(row[1] for row in rows)
    chosen = tuple(row[2] for row in rows)
    return starts, ends, chosen


def _index_lookup(index: _RangeIndex, key: int) -> Optional[Section]:
    """The section whose ``[start, end)`` range contains ``key`` (binary search), or ``None``.

    For a well-formed image (sections are disjoint and ascending) this is the
    same section a linear scan would return; a crafted image with overlapping
    ranges may resolve to a different containing section, which is harmless and
    still bounded.
    """
    starts, ends, sections = index
    position = bisect_right(starts, key)
    if position == 0:
        return None
    candidate = position - 1
    return sections[candidate] if key < ends[candidate] else None


class PeImage:
    """A parsed PE file: headers, section table, and the RVA / VA / file-offset maps.

    The whole file is kept as a ``memoryview`` and every read is bounds-checked
    against it.  Construct with :meth:`parse`.
    """

    __slots__ = ("data", "machine", "arch", "pointer_size", "image_base", "size_of_headers", "sections",
                 "directories", "section_count_truncated", "_rva_file_index", "_offset_index",
                 "_rva_mapped_index")

    def __init__(self, data: memoryview, machine: int, pointer_size: int, image_base: int, size_of_headers: int,
                 sections: Tuple[Section, ...], directories: Tuple[Tuple[int, int], ...],
                 section_count_truncated: bool) -> None:
        self.data = data
        self.machine = machine
        self.arch = arch_name(machine)
        self.pointer_size = pointer_size
        self.image_base = image_base
        self.size_of_headers = size_of_headers
        self.sections = sections
        self.directories = directories
        self.section_count_truncated = section_count_truncated
        #: Address indexes built once so every RVA / offset / section lookup is a binary search, not a scan
        #: over all sections (a crafted image may declare up to MAX_SECTIONS of them).
        self._rva_file_index = _range_index(sections, lambda s: s.virtual_address, lambda s: s.file_size)
        self._offset_index = _range_index(sections, lambda s: s.raw_pointer, lambda s: s.file_size)
        self._rva_mapped_index = _range_index(sections, lambda s: s.virtual_address, lambda s: s.mapped_size)

    # ------------------------------------------------------------------ parsing

    @classmethod
    def parse(cls, raw: bytes) -> "PeImage":
        """Parse ``raw`` as a PE file; raises :class:`ParseError` if it is not one or is malformed."""
        data = memoryview(bytes(raw))
        size = len(data)
        if size < 0x40 or data[:2] != b"MZ":
            raise ParseError("not a PE file (no MZ signature)", 0)
        (pe_offset,) = _u("<I", data, 0x3C)
        if pe_offset < 0 or pe_offset + 24 > size:
            raise ParseError("PE header offset is outside the file", 0x3C)
        if bytes(data[pe_offset:pe_offset + 4]) != b"PE\x00\x00":
            raise ParseError("no PE signature", pe_offset)
        machine, nsections, _stamp, _symtab, _nsym, optsize, _chars = _u("<HHIIIHH", data, pe_offset + 4)
        optional = pe_offset + 24
        if optional + 2 > size:
            raise ParseError("optional header is outside the file", optional)
        (magic,) = _u("<H", data, optional)
        pointer_size = _MAGIC_PTR.get(magic)
        if pointer_size is None:
            raise ParseError(f"unknown PE optional-header magic {magic:#x}", optional)
        if pointer_size == 8:
            (image_base,) = _u("<Q", data, optional + 24)
            dir_count_off, dir_base = optional + 108, optional + 112
        else:
            (image_base,) = _u("<I", data, optional + 28)
            dir_count_off, dir_base = optional + 92, optional + 96
        (size_of_headers,) = _u("<I", data, optional + 60)
        directories = cls._directories(data, dir_count_off, dir_base, size)
        sections, truncated = cls._sections(data, optional + optsize, nsections, size)
        return cls(data, machine, pointer_size, image_base, size_of_headers, sections, directories, truncated)

    @staticmethod
    def _directories(data: memoryview, count_off: int, base: int, size: int) -> Tuple[Tuple[int, int], ...]:
        if count_off + 4 > size:
            return ()
        (count,) = _u("<I", data, count_off)
        count = max(0, min(count, MAX_DIRECTORIES))
        entries: List[Tuple[int, int]] = []
        for index in range(count):
            offset = base + index * 8
            if offset + 8 > size:
                break
            rva, length = _u("<II", data, offset)
            entries.append((rva, length))
        return tuple(entries)

    @staticmethod
    def _sections(data: memoryview, table: int, nsections: int, size: int) -> Tuple[Tuple[Section, ...], bool]:
        truncated = nsections > MAX_SECTIONS
        wanted = min(nsections, MAX_SECTIONS)
        sections: List[Section] = []
        for index in range(wanted):
            offset = table + index * _SECTION_SIZE
            if offset + _SECTION_SIZE > size:
                truncated = truncated or index < nsections
                break
            raw_name, vsize, va, raw_size, raw_ptr, _r, _l, _nr, _nl, chars = _u("<8sIIIIIIHHI", data, offset)
            name = raw_name.rstrip(b"\x00").decode("latin-1").replace("\x00", "")
            sections.append(Section(name, vsize, va, raw_size, raw_ptr, chars))
        return tuple(sections), truncated

    # ------------------------------------------------------------------ address maps

    @property
    def size(self) -> int:
        return len(self.data)

    def rva_to_offset(self, rva: int) -> Optional[int]:
        """The file offset that holds the bytes mapped at ``rva``, or ``None`` when none does."""
        if rva < 0:
            return None
        #: Sections first: ``SizeOfHeaders`` comes from the file unvalidated and may overlap a section's
        #: bytes, so the header identity mapping is only the fallback (as the loader and pefile resolve it).
        section = _index_lookup(self._rva_file_index, rva)
        if section is not None:
            offset = section.raw_pointer + (rva - section.virtual_address)
            return offset if 0 <= offset < self.size else None
        if rva < self.size_of_headers and rva < self.size:
            return rva
        return None

    def offset_to_rva(self, offset: int) -> Optional[int]:
        """The RVA mapped from file ``offset``, or ``None`` when the offset backs no mapped bytes."""
        if offset < 0 or offset >= self.size:
            return None
        section = _index_lookup(self._offset_index, offset)
        if section is not None:
            return section.virtual_address + (offset - section.raw_pointer)
        if offset < self.size_of_headers:
            return offset
        return None

    def va_to_rva(self, va: int) -> Optional[int]:
        """The RVA for an absolute virtual address, or ``None`` when ``va`` is below the image base."""
        if va == 0 or va < self.image_base:
            return None
        rva = va - self.image_base
        return rva if rva < (1 << 48) else None

    def va_to_offset(self, va: int) -> Optional[int]:
        """The file offset backing an absolute virtual address, or ``None``."""
        rva = self.va_to_rva(va)
        return None if rva is None else self.rva_to_offset(rva)

    def section_of_rva(self, rva: int) -> Optional[Section]:
        """The section whose mapped range contains ``rva`` (headers and gaps give ``None``)."""
        return _index_lookup(self._rva_mapped_index, rva)

    # ------------------------------------------------------------------ bounded reads

    def read(self, offset: int, length: int) -> bytes:
        """``length`` bytes at file ``offset``; raises :class:`ParseError` unless all lie in the file."""
        if offset < 0 or length < 0 or offset + length > self.size:
            raise ParseError(f"read of {length} bytes is outside the file", offset)
        return bytes(self.data[offset:offset + length])

    def try_read(self, offset: int, length: int) -> Optional[bytes]:
        try:
            return self.read(offset, length)
        except ParseError:
            return None

    def u8(self, offset: int) -> int:
        return self.read(offset, 1)[0]

    def u16(self, offset: int) -> int:
        return _u("<H", self.data, offset)[0] if 0 <= offset and offset + 2 <= self.size else self._oob(offset)

    def u32(self, offset: int) -> int:
        return _u("<I", self.data, offset)[0] if 0 <= offset and offset + 4 <= self.size else self._oob(offset)

    def u64(self, offset: int) -> int:
        return _u("<Q", self.data, offset)[0] if 0 <= offset and offset + 8 <= self.size else self._oob(offset)

    def pointer(self, offset: int) -> int:
        """The pointer-sized unsigned integer at file ``offset`` (4 or 8 bytes by the optional-header magic)."""
        return self.u64(offset) if self.pointer_size == 8 else self.u32(offset)

    @staticmethod
    def _oob(offset: int) -> int:
        raise ParseError("integer read is outside the file", offset)

    # ------------------------------------------------------------------ scanning

    def find_all(self, needle: bytes, limit: int = MAX_SCAN_HITS) -> Tuple[List[int], bool]:
        """Every file offset of ``needle`` and whether the cap ``limit`` was reached (see :func:`find_all`)."""
        if limit < 1:
            raise LimitError("the match limit must be at least one")
        return find_all(self.data, needle, limit)
