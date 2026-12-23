"""Tests for the Binary Ninja adapter (file reading, address mapping, annotation, stored summary)."""

from __future__ import annotations

import pytest

import binaryninja as bn
import synthbin
from rpc_interface_inventory import bn_adapter as adapter
from rpc_interface_inventory.core import inventory_records
from rpc_interface_inventory.core.pe import PeImage


def _loaded(result, base=None):
    """A view of ``result`` mapped as the PE loader maps it (at the image base unless ``base`` rebases it)."""
    base = result.image_base if base is None else base
    raw = bn.BinaryView(result.data, start=0, filename="sample.dll")
    return bn.BinaryView(bytes(0x40000), start=base, raw=raw, filename="sample.dll",
                         segments=synthbin.loader_segments(result.data, base))


def test_log_levels_and_ui(monkeypatch):
    adapter.log("info", "hello")
    assert ("info", "hello", adapter.LOGGER_NAME) in bn.LOG
    assert adapter.ui_enabled() is False
    bn.STATE["ui"] = True
    assert adapter.ui_enabled() is True


def test_show_message_and_report_fallback():
    bn.STATE["ui"] = True
    adapter.show_message("T", "ok")
    adapter.show_message("T", "bad", error=True)
    adapter.show_message("T", "warn", warning=True)
    assert len(bn.MESSAGES) == 3
    adapter.show_report(None, "title", "md", "plain")  # falls back to the module function
    assert bn.REPORTS[-1][1] == "title"


def test_file_name_prefers_display_name_then_filename():
    bv = bn.BinaryView(b"", filename="C:/path/to/thing.dll")
    assert adapter.file_name(bv) == "thing.dll"
    bv.file.display_name = "shown.dll"
    assert adapter.file_name(bv) == "shown.dll"
    empty = bn.BinaryView(b"", filename="")
    assert adapter.file_name(empty) == "view"


def test_read_file_bytes_normal_and_missing():
    result = synthbin.simple_file("x64")
    bv = _loaded(result)
    data = adapter.read_file_bytes(bv)
    assert data == result.data
    no_raw = bn.BinaryView(b"abc", start=0)
    no_raw.file.raw = None
    assert adapter.read_file_bytes(no_raw) is None


def test_read_file_bytes_caps_length():
    result = synthbin.simple_file("x64")
    bv = _loaded(result)
    data = adapter.read_file_bytes(bv, max_bytes=16)
    assert data is not None and len(data) == 16
    assert any("larger than" in text for _lvl, text, _log in bn.LOG)


def test_read_file_bytes_handles_read_errors():
    class _BadRaw:
        start = 0
        end = 32

        def read(self, addr, length):
            raise OSError("boom")

    bv = bn.BinaryView(b"x", start=0)
    bv.file.raw = _BadRaw()
    assert adapter.read_file_bytes(bv) is None
    assert any("could not read" in text for _lvl, text, _log in bn.LOG)


def test_read_file_bytes_zero_length():
    class _EmptyRaw:
        start = 10
        end = 10

        def read(self, addr, length):  # pragma: no cover - not reached
            return b""

    bv = bn.BinaryView(b"x", start=0)
    bv.file.raw = _EmptyRaw()
    assert adapter.read_file_bytes(bv) is None


def test_resolve_address_prefers_image_base_then_view():
    result = synthbin.simple_file("x64")
    pe = PeImage.parse(result.data)
    bv = _loaded(result)
    rva = result.placed[0].interface_rva
    assert adapter.resolve_address(bv, pe, rva) == result.image_base + rva


def test_resolve_address_uses_view_base_when_image_base_is_out_of_range():
    result = synthbin.simple_file("x64")
    pe = PeImage.parse(result.data)
    rva = result.placed[0].interface_rva
    # A view mapped at a different base than the PE's preferred base.
    bv = _loaded(result, base=0x70000000)
    assert adapter.resolve_address(bv, pe, rva) == 0x70000000 + rva


def test_resolve_address_none_when_unmapped_or_bad_view():
    result = synthbin.simple_file("x64")
    pe = PeImage.parse(result.data)
    small = bn.BinaryView(bytes(0x10), start=result.image_base, raw=bn.BinaryView(result.data, start=0))
    assert adapter.resolve_address(small, pe, 0x7FFFFFFF) is None

    class _NoGeometry:
        start = None
        end = None
    assert adapter.resolve_address(_NoGeometry(), pe, 0x2000) is None


def test_resolve_address_rebased_view_covering_the_preferred_base_uses_the_view_base():
    # B-B3: a view rebased just below the preferred base, large enough that image_base + rva still lies inside
    # it.  The old code accepted image_base + rva (unrelated bytes); the segment map gives the real address.
    result = synthbin.simple_file("x64")
    pe = PeImage.parse(result.data)
    rva = result.placed[0].interface_rva
    base = result.image_base - 0x10000
    bv = _loaded(result, base=base)
    assert bv.start <= result.image_base + rva < bv.end  # the old, wrong answer was inside the view
    address = adapter.resolve_address(bv, pe, rva)
    assert address == base + rva
    offset = pe.rva_to_offset(rva)
    assert address == bv.get_address_for_data_offset(offset)


def test_resolve_address_on_the_raw_view_is_the_file_offset_not_the_rva():
    # B-B3: on the Raw view (start 0, file offset == address) an RVA is not an address; the record is labelled
    # at its file offset, where the bytes are in that view.
    result = synthbin.simple_file("x64")
    pe = PeImage.parse(result.data)
    rva = result.placed[0].interface_rva
    raw = bn.BinaryView(result.data, start=0, filename="sample.dll")
    offset = pe.rva_to_offset(rva)
    assert offset != rva
    assert adapter.resolve_address(raw, pe, rva) == offset
    assert raw.read(offset, 4) == result.data[offset:offset + 4]


def test_resolve_address_none_without_a_segment_map_or_on_mapper_failure():
    result = synthbin.simple_file("x64")
    pe = PeImage.parse(result.data)
    rva = result.placed[0].interface_rva

    class _NoMapper:
        start = result.image_base
        end = result.image_base + 0x40000
    assert adapter.resolve_address(_NoMapper(), pe, rva) is None

    class _Raises(_NoMapper):
        def get_address_for_data_offset(self, offset):
            raise RuntimeError("no segment")
    assert adapter.resolve_address(_Raises(), pe, rva) is None

    class _Unmapped(_NoMapper):
        def get_address_for_data_offset(self, offset):
            return None
    assert adapter.resolve_address(_Unmapped(), pe, rva) is None

    class _Outside(_NoMapper):
        def get_address_for_data_offset(self, offset):
            return 0x10
    assert adapter.resolve_address(_Outside(), pe, rva) is None


def test_read_file_reports_truncation():
    # B-B4: the cap is returned in structured form, not only logged.
    result = synthbin.simple_file("x64")
    bv = _loaded(result)
    data, truncated = adapter.read_file(bv, max_bytes=16)
    assert data is not None and len(data) == 16 and truncated is True
    whole, whole_truncated = adapter.read_file(bv)
    assert whole == result.data and whole_truncated is False
    no_raw = bn.BinaryView(b"abc", start=0)
    assert adapter.read_file(no_raw) == (None, False)


def test_annotate_cancelled_rolls_back():
    # B-B1: a cancel during annotation rolls the undo group back and says so.
    specs = [synthbin.InterfaceSpec(uuid=f"{n:08x}-1111-1111-1111-111111111111", opnum_count=1)
             for n in range(3)]
    result = synthbin.build_file("x64", specs)
    pe = PeImage.parse(result.data)
    bv = _loaded(result)
    records = inventory_records(result.data)
    polls = []

    def should_cancel():
        polls.append(1)
        return len(polls) > 1  # cancel after the first record was annotated

    summary = adapter.annotate(bv, pe, records, should_cancel)
    assert summary.cancelled is True and summary.reverted is True and summary.errors == 0
    assert bv._user_symbols == {} and bv.comments == {}
    assert any("cancelled and rolled back" in text for _lvl, text, _log in bn.LOG)


def test_annotate_cancelled_without_revert_says_partial():
    result = synthbin.simple_file("x64")
    pe = PeImage.parse(result.data)
    records = inventory_records(result.data)

    class _NoRevert:
        start = 0
        end = 1 << 40

        def get_address_for_data_offset(self, offset):
            return offset

    summary = adapter.annotate(_NoRevert(), pe, records, lambda: True)
    assert summary.cancelled is True and summary.reverted is False
    assert any("changes made before the cancel were kept" in text for _lvl, text, _log in bn.LOG)


def test_annotate_names_and_comments_each_interface():
    result = synthbin.simple_file("x64")
    pe = PeImage.parse(result.data)
    bv = _loaded(result)
    records = inventory_records(result.data)
    summary = adapter.annotate(bv, pe, records)
    assert summary.symbols == 1 and summary.comments == 1 and summary.unresolved == 0
    # a second run adds nothing (symbol and comment already present)
    again = adapter.annotate(bv, pe, records)
    assert again.symbols == 0 and again.comments == 0


def test_annotate_counts_unresolved():
    result = synthbin.simple_file("x64")
    pe = PeImage.parse(result.data)
    tiny = bn.BinaryView(bytes(0x10), start=result.image_base, raw=bn.BinaryView(result.data, start=0))
    records = inventory_records(result.data)
    summary = adapter.annotate(tiny, pe, records)
    assert summary.unresolved == 1 and summary.symbols == 0


def test_annotate_rolls_back_on_error(monkeypatch):
    result = synthbin.simple_file("x64")
    pe = PeImage.parse(result.data)
    bv = _loaded(result)
    records = inventory_records(result.data)

    def boom(_bv, _pe, _rva):
        raise RuntimeError("mapping failed")

    monkeypatch.setattr(adapter, "resolve_address", boom)
    summary = adapter.annotate(bv, pe, records)
    assert summary.errors == 1 and summary.reverted is True
    assert bv._user_symbols == {}


def test_store_and_read_summary_round_trip():
    result = synthbin.simple_file("x64")
    bv = _loaded(result)
    summary = {"format": adapter.METADATA_FORMAT, "version": 1, "interface_count": 2}
    adapter.store_summary(bv, summary)
    assert adapter.stored_summary(bv) == summary


def test_stored_summary_rejects_absent_or_foreign():
    bv = bn.BinaryView(b"x", start=0)
    assert adapter.stored_summary(bv) is None  # nothing stored
    bv.store_metadata(adapter.METADATA_KEY, {"format": "other", "version": 1})
    assert adapter.stored_summary(bv) is None
    bv.store_metadata(adapter.METADATA_KEY, {"format": adapter.METADATA_FORMAT, "version": 999})
    assert adapter.stored_summary(bv) is None


def test_store_summary_tolerates_store_failure(monkeypatch):
    class _NoMeta:
        def store_metadata(self, *_a, **_k):
            raise RuntimeError("no metadata")
    adapter.store_summary(_NoMeta(), {"format": adapter.METADATA_FORMAT, "version": 1})  # must not raise


def test_store_summary_failure_is_logged_at_warn():
    # Suite rule: a dropped write is reported at warn level, not debug.
    class _NoMeta:
        def store_metadata(self, *_a, **_k):
            raise RuntimeError("no metadata")
    adapter.store_summary(_NoMeta(), {"format": adapter.METADATA_FORMAT, "version": 1})
    assert any(level == "warn" and "could not store the summary" in text for level, text, _log in bn.LOG)


def test_client_interface_gets_a_client_label_and_comment():
    spec = synthbin.InterfaceSpec(uuid="12345778-1234-abcd-ef00-0123456789ab", kind="client")
    result = synthbin.build_file("x64", [spec])
    pe = PeImage.parse(result.data)
    bv = _loaded(result)
    summary = adapter.annotate(bv, pe, inventory_records(result.data))
    assert summary.symbols == 1 and summary.comments == 1
    assert [sym.name for sym in bv._user_symbols.values()] == ["RPC_CLIENT_INTERFACE_12345778"]
    comment = next(iter(bv.comments.values()))
    assert "client interface structure" in comment and "unknown opnums" in comment


def test_server_comment_is_unchanged_and_truncated_opnums_say_at_least():
    import dataclasses

    result = synthbin.simple_file("x64")
    pe = PeImage.parse(result.data)
    bv = _loaded(result)
    record = inventory_records(result.data)[0]
    adapter.annotate(bv, pe, [record])
    comment = next(iter(bv.comments.values()))
    assert comment == (f"{adapter.COMMENT_PREFIX} RPC interface {record.interface_uuid} v2.1, 4 opnums, "
                       "flags 0x1000000")
    assert [sym.name for sym in bv._user_symbols.values()] == ["RPC_SERVER_INTERFACE_12345678"]
    clamped = dataclasses.replace(record, opnum_count=65536, opnum_count_truncated=True)
    fresh = _loaded(result)
    adapter.annotate(fresh, pe, [clamped])
    assert "at least 65536 opnums" in next(iter(fresh.comments.values()))


def _client_view():
    spec = synthbin.InterfaceSpec(uuid="12345778-1234-abcd-ef00-0123456789ab", kind="client")
    result = synthbin.build_file("x64", [spec])
    pe = PeImage.parse(result.data)
    bv = _loaded(result)
    records = inventory_records(result.data)
    return pe, bv, records, adapter.resolve_address(bv, pe, records[0].rva)


def test_reannotating_replaces_the_labels_and_comment_an_earlier_version_gave():
    # 1.0.1 labelled every structure RPC_SERVER_INTERFACE_<group> with the server comment; a client structure
    # annotated again now gets the client label and comment, and a user's own comment line is kept.
    pe, bv, records, address = _client_view()
    bv.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol, address, "RPC_SERVER_INTERFACE_12345778"))
    old = (f"{adapter.COMMENT_PREFIX} RPC interface {records[0].interface_uuid} v{records[0].interface_version}, "
           "unknown opnums, flags 0x0")
    bv.set_comment_at(address, f"user note\n{old}")
    summary = adapter.annotate(bv, pe, records)
    assert summary.symbols == 1 and summary.comments == 1 and summary.errors == 0
    assert bv.get_symbol_at(address).name == "RPC_CLIENT_INTERFACE_12345778"
    lines = bv.get_comment_at(address).split("\n")
    assert lines[0] == "user note" and len(lines) == 2
    assert lines[1].startswith(adapter.COMMENT_PREFIX) and lines[1].endswith(", client interface structure")
    # a further run changes nothing
    again = adapter.annotate(bv, pe, records)
    assert again.symbols == 0 and again.comments == 0


def test_reannotating_keeps_a_user_chosen_label():
    pe, bv, records, address = _client_view()
    bv.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol, address, "my_rpc_client"))
    summary = adapter.annotate(bv, pe, records)
    assert summary.symbols == 0
    assert bv.get_symbol_at(address).name == "my_rpc_client"
