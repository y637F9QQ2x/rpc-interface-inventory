"""Tests for the Binary Ninja adapter (file reading, address mapping, annotation, stored summary)."""

from __future__ import annotations

import pytest

import binaryninja as bn
import synthbin
from rpc_interface_inventory import bn_adapter as adapter
from rpc_interface_inventory.core import inventory_records
from rpc_interface_inventory.core.pe import PeImage


def _loaded(result):
    raw = bn.BinaryView(result.data, start=0, filename="sample.dll")
    return bn.BinaryView(bytes(0x40000), start=result.image_base, raw=raw, filename="sample.dll")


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
    bv = bn.BinaryView(bytes(0x40000), start=0x70000000, raw=bn.BinaryView(result.data, start=0))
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
