"""Tests for the bounded PE reader."""

from __future__ import annotations

import struct

import pytest

import synthbin
from rpc_interface_inventory.core import pe as pe_mod
from rpc_interface_inventory.core.errors import LimitError, ParseError
from rpc_interface_inventory.core.pe import MAX_SECTIONS, PeImage, Section, arch_name, find_all, find_bytes


def _x64() -> PeImage:
    return PeImage.parse(synthbin.simple_file("x64").data)


def _x86() -> PeImage:
    return PeImage.parse(synthbin.simple_file("x86").data)


def test_parses_pe32_plus_headers():
    pe = _x64()
    assert pe.arch == "x64" and pe.pointer_size == 8 and pe.image_base == 0x180000000
    assert pe.size_of_headers >= 0x200
    assert any(section.name == ".rdata" for section in pe.sections)
    assert len(pe.directories) == 16


def test_parses_pe32_headers():
    pe = _x86()
    assert pe.arch == "x86" and pe.pointer_size == 4 and pe.image_base == 0x10000000


def test_arch_name_known_and_unknown():
    assert arch_name(0xAA64) == "arm64"
    assert arch_name(0x1234) == "pe-0x1234"


@pytest.mark.parametrize("mangle, message", [
    (lambda b: b[:30], "not a PE file"),
    (lambda b: b"ZZ" + b[2:], "not a PE file"),
])
def test_rejects_non_pe(mangle, message):
    data = bytearray(synthbin.simple_file("x64").data)
    with pytest.raises(ParseError) as info:
        PeImage.parse(bytes(mangle(data)))
    assert message in str(info.value)


def test_rejects_bad_pe_offset():
    data = bytearray(synthbin.simple_file("x64").data)
    struct.pack_into("<I", data, 0x3C, len(data))  # points past the file
    with pytest.raises(ParseError):
        PeImage.parse(bytes(data))


def test_rejects_missing_pe_signature():
    data = bytearray(synthbin.simple_file("x64").data)
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    data[pe_off:pe_off + 2] = b"XY"
    with pytest.raises(ParseError) as info:
        PeImage.parse(bytes(data))
    assert "no PE signature" in str(info.value)


def test_rejects_unknown_optional_magic():
    data = bytearray(synthbin.simple_file("x64").data)
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    struct.pack_into("<H", data, pe_off + 24, 0x1234)
    with pytest.raises(ParseError) as info:
        PeImage.parse(bytes(data))
    assert "magic" in str(info.value)


def test_rva_to_offset_covers_headers_sections_and_gaps():
    pe = _x64()
    assert pe.rva_to_offset(0) == 0  # headers map 1:1
    rdata = next(s for s in pe.sections if s.name == ".rdata")
    assert pe.rva_to_offset(rdata.virtual_address) == rdata.raw_pointer
    assert pe.rva_to_offset(-1) is None
    assert pe.rva_to_offset(0x7FFFFFFF) is None  # unmapped gap


def test_offset_to_rva_round_trips():
    pe = _x64()
    rdata = next(s for s in pe.sections if s.name == ".rdata")
    rva = rdata.virtual_address + 8
    offset = pe.rva_to_offset(rva)
    assert pe.offset_to_rva(offset) == rva
    assert pe.offset_to_rva(0) == 0
    assert pe.offset_to_rva(-1) is None
    assert pe.offset_to_rva(pe.size) is None
    assert pe.offset_to_rva(pe.size - 1) is None or isinstance(pe.offset_to_rva(pe.size - 1), int)


def test_va_maps():
    pe = _x64()
    assert pe.va_to_rva(0) is None
    assert pe.va_to_rva(pe.image_base - 1) is None
    assert pe.va_to_rva(pe.image_base + 0x2000) == 0x2000
    assert pe.va_to_rva(pe.image_base + (1 << 60)) is None
    assert pe.va_to_offset(pe.image_base + 0x2000) == pe.rva_to_offset(0x2000)
    assert pe.va_to_offset(0) is None


def test_section_of_rva():
    pe = _x64()
    rdata = next(s for s in pe.sections if s.name == ".rdata")
    assert pe.section_of_rva(rdata.virtual_address).name == ".rdata"
    assert pe.section_of_rva(0) is None  # headers are not a section
    assert pe.section_of_rva(0x7FFFFFFF) is None


def test_bounded_reads():
    pe = _x64()
    assert pe.read(0, 2) == b"MZ"
    assert pe.try_read(pe.size - 1, 4) is None
    with pytest.raises(ParseError):
        pe.read(-1, 1)
    with pytest.raises(ParseError):
        pe.read(0, -1)
    with pytest.raises(ParseError):
        pe.read(pe.size, 1)


def test_integer_reads_and_bounds():
    pe = _x64()
    assert pe.u8(0) == ord("M")
    assert pe.u16(0) == struct.unpack("<H", b"MZ")[0]
    assert pe.u32(0) == struct.unpack("<I", bytes(pe.read(0, 4)))[0]
    assert isinstance(pe.u64(0), int)
    assert pe.pointer(0) == pe.u64(0)
    for reader in (pe.u16, pe.u32, pe.u64):
        with pytest.raises(ParseError):
            reader(pe.size)
        with pytest.raises(ParseError):
            reader(-1)


def test_pointer_size_four_reads_u32():
    pe = _x86()
    assert pe.pointer(0) == pe.u32(0)


def test_section_file_size_and_mapped_size():
    section = Section("x", virtual_size=0x40, virtual_address=0x1000, raw_size=0x200, raw_pointer=0x400,
                      characteristics=0)
    assert section.mapped_size == 0x40 and section.file_size == 0x40
    zero = Section("y", 0, 0x2000, 0x200, 0x600, 0)
    assert zero.mapped_size == 0x200 and zero.file_size == 0x200


def test_find_bytes_windowed_matches_plain_find():
    data = b"\x00" * 5000 + b"NEEDLE" + b"\x00" * 5000
    assert find_bytes(data, b"NEEDLE", window=64) == data.find(b"NEEDLE")
    assert find_bytes(data, b"NEEDLE", start=data.find(b"NEEDLE") + 1, window=64) == -1
    assert find_bytes(data, b"ABSENT", window=64) == -1
    assert find_bytes(data, b"NEEDLE", start=-3, window=64) == -1
    assert find_bytes(b"", b"x") == -1


def test_find_bytes_rejects_bad_window():
    with pytest.raises(ValueError):
        find_bytes(b"abc", b"a", window=0)


def test_find_bytes_empty_needle():
    assert find_bytes(b"abc", b"") == 0
    assert find_bytes(b"", b"") == 0


def test_find_bytes_over_memoryview():
    data = memoryview(b"xx" + b"HIT" + b"yy")
    assert find_bytes(data, b"HIT", window=2) == 2


def test_find_all_collects_and_caps():
    data = b"ABAB" * 10
    offsets, truncated = find_all(data, b"AB")
    assert offsets == list(range(0, 40, 2)) and truncated is False
    offsets, truncated = find_all(data, b"AB", limit=3)
    assert len(offsets) == 3 and truncated is True
    with pytest.raises(ValueError):
        find_all(data, b"")


def test_pe_find_all_limit_guard():
    pe = _x64()
    with pytest.raises(LimitError):
        pe.find_all(b"PE", limit=0)
    offsets, truncated = pe.find_all(b"MZ")
    assert offsets and truncated is False


def _ref_find_all(data: bytes, needle: bytes):
    """A plain non-overlapping forward scan, to cross-check the windowed find_all."""
    offsets = []
    position = 0
    while True:
        hit = data.find(needle, position)
        if hit < 0:
            break
        offsets.append(hit)
        position = hit + len(needle)
    return offsets


def test_find_all_on_dense_buffer_is_correct_and_bounded():
    # A buffer densely packed with the needle: every non-overlapping start is returned, exactly once, and
    # the work is bounded (one copy per window, not one per hit).  This is the superlinear-scan regression.
    needle = b"\x04\x5d\x88\x8a" + bytes(12)
    data = memoryview(needle * 4096)
    offsets, truncated = find_all(data, needle)
    assert truncated is False
    assert offsets == list(range(0, len(data), len(needle)))
    capped, capped_trunc = find_all(data, needle, limit=100)
    assert len(capped) == 100 and capped_trunc is True


def test_find_all_matches_reference_across_window_boundaries(monkeypatch):
    # Force many tiny windows so matches straddle window boundaries, and confirm the result still equals a
    # plain scan (no double counting, no missed or spurious boundary hits), for bytes and memoryview alike.
    import random

    monkeypatch.setattr(pe_mod, "FIND_WINDOW", 4)
    rng = random.Random(20261220)
    for _ in range(500):
        data = rng.randbytes(rng.randrange(0, 80))
        needle = rng.randbytes(rng.randint(1, 3))
        expected = _ref_find_all(data, needle)
        assert find_all(data, needle)[0] == expected
        assert find_all(memoryview(data), needle)[0] == expected


def _linear_rva_to_offset(pe: PeImage, rva: int):
    if rva < 0:
        return None
    if rva < pe.size_of_headers and rva < pe.size:
        return rva
    for section in pe.sections:
        start, backed = section.virtual_address, section.file_size
        if backed and start <= rva < start + backed:
            offset = section.raw_pointer + (rva - start)
            return offset if 0 <= offset < pe.size else None
    return None


def _linear_offset_to_rva(pe: PeImage, offset: int):
    if offset < 0 or offset >= pe.size:
        return None
    if offset < pe.size_of_headers:
        return offset
    for section in pe.sections:
        start, backed = section.raw_pointer, section.file_size
        if backed and start <= offset < start + backed:
            return section.virtual_address + (offset - start)
    return None


def _linear_section_of_rva(pe: PeImage, rva: int):
    for section in pe.sections:
        if section.mapped_size and section.virtual_address <= rva < section.virtual_address + section.mapped_size:
            return section
    return None


def test_address_index_matches_linear_scan_for_disjoint_sections():
    # The sorted address index replaces a per-lookup linear scan; for well-formed (disjoint) sections it must
    # return exactly what the old linear scan returned, whatever order the section table lists them in.
    import random

    rng = random.Random(0x5EC)
    for _ in range(40):
        count = rng.randint(1, 12)
        sections = []
        va = rng.randint(0x1000, 0x4000)
        raw = rng.randint(0x400, 0x1000)
        for index in range(count):
            size = rng.randint(1, 0x800)
            sections.append(Section(f"s{index}", size, va, size, raw, 0))
            va += size + rng.randint(0, 0x400)
            raw += size + rng.randint(0, 0x400)
        rng.shuffle(sections)  # table order need not match address order
        total = max(s.raw_pointer + s.raw_size for s in sections) + 0x1000
        pe = PeImage(memoryview(bytes(total)), 0x8664, 8, 0x180000000, 0x200, tuple(sections), (), False)
        probes = {0, pe.size_of_headers, pe.size - 1, pe.size}
        for section in sections:
            probes.update({section.virtual_address, section.virtual_address + section.virtual_size - 1,
                           section.virtual_address + section.virtual_size, section.raw_pointer,
                           section.raw_pointer + section.raw_size - 1})
        for value in probes:
            assert pe.rva_to_offset(value) == _linear_rva_to_offset(pe, value)
            assert pe.offset_to_rva(value) == _linear_offset_to_rva(pe, value)
            assert pe.section_of_rva(value) == _linear_section_of_rva(pe, value)


def test_section_count_clamped(monkeypatch):
    data = bytearray(synthbin.simple_file("x64").data)
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    struct.pack_into("<H", data, pe_off + 6, MAX_SECTIONS + 50)  # NumberOfSections
    pe = PeImage.parse(bytes(data))
    assert pe.section_count_truncated is True
    assert len(pe.sections) <= MAX_SECTIONS


def test_directory_count_clamped():
    data = bytearray(synthbin.simple_file("x64").data)
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    optional = pe_off + 24
    struct.pack_into("<I", data, optional + 108, 999)  # NumberOfRvaAndSizes
    pe = PeImage.parse(bytes(data))
    assert len(pe.directories) <= pe_mod.MAX_DIRECTORIES


def test_find_bytes_empty_needle_honours_start():
    # A-A5: the same result as bytes.find for an empty needle at any start.
    for start in (-5, -1, 0, 1, 2, 3, 4, 5):
        assert find_bytes(b"abc", b"", start=start) == b"abc".find(b"", start), start
        assert find_bytes(memoryview(b"abc"), b"", start=start) == b"abc".find(b"", start), start
    assert find_bytes(b"", b"", start=1) == b"".find(b"", 1)


def test_rva_maps_through_sections_before_the_header_range():
    # A-A4: a section that starts inside the declared header range wins over the header identity mapping.
    section = Section(".text", 0x800, 0x1000, 0x800, 0x400, 0)
    pe = PeImage(memoryview(bytes(0x2000)), 0x8664, 8, 0x180000000, 0x1000, (section,), (), False)
    assert pe.offset_to_rva(0x600) == 0x1200
    assert pe.section_of_rva(pe.offset_to_rva(0x600)) is section
    assert pe.rva_to_offset(0x1200) == 0x600
    # bytes no section backs still use the header identity mapping
    assert pe.offset_to_rva(0x100) == 0x100 and pe.rva_to_offset(0x100) == 0x100
    assert pe.offset_to_rva(0x1800) is None and pe.rva_to_offset(0x1FFF) is None
