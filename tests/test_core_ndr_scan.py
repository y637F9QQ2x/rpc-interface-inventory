"""Tests for the NDR GUID scan and candidate anchoring."""

from __future__ import annotations

import pytest

import synthbin
from rpc_interface_inventory.core import ndr_scan
from rpc_interface_inventory.core.ndr_scan import (NDR32_GUID, NDR32_PATTERN, NDR64_GUID, NDR64_PATTERN,
                                                   TRANSFER_SYNTAX_FIELD_OFFSET, guid_bytes, scan)
from rpc_interface_inventory.core.pe import PeImage


def test_guid_bytes_layout():
    raw = guid_bytes("8a885d04-1ceb-11c9-9fe8-08002b104860")
    assert raw == bytes([0x04, 0x5D, 0x88, 0x8A, 0xEB, 0x1C, 0xC9, 0x11,
                         0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60])
    assert len(NDR32_PATTERN) == 16 and len(NDR64_PATTERN) == 16
    assert NDR32_PATTERN == guid_bytes(NDR32_GUID)
    assert NDR64_PATTERN == guid_bytes(NDR64_GUID)


@pytest.mark.parametrize("bad", ["", "zzzz", "8a885d04-1ceb-11c9-9fe8", "gggggggg-1ceb-11c9-9fe8-08002b104860"])
def test_guid_bytes_rejects_malformed(bad):
    with pytest.raises(ValueError):
        guid_bytes(bad)


def test_scan_finds_the_transfer_syntax_and_anchors_candidates():
    pe = PeImage.parse(synthbin.simple_file("x64").data)
    result = scan(pe)
    assert result.ndr32_offsets
    assert result.candidate_starts == tuple(o - TRANSFER_SYNTAX_FIELD_OFFSET for o in result.ndr32_offsets)
    assert result.ndr64_present is False and result.ndr64_offsets == ()


def test_scan_reports_ndr64_presence():
    pe = PeImage.parse(synthbin.build_file("x64", ndr64=True).data)
    result = scan(pe)
    assert result.ndr64_present is True and len(result.ndr64_offsets) == 1


class _FakePe:
    """A stand-in with only the ``find_all`` the scanner uses, to drive the anchoring edge cases."""

    def __init__(self, ndr32, ndr64, trunc32=False, trunc64=False):
        self._ndr32 = (ndr32, trunc32)
        self._ndr64 = (ndr64, trunc64)

    def find_all(self, needle, limit=None):
        return self._ndr32 if needle == NDR32_PATTERN else self._ndr64


def test_candidates_before_the_file_start_are_dropped():
    # an NDR32 GUID at offset 10 would put the structure start at a negative offset: dropped.
    result = scan(_FakePe(ndr32=[10, 100], ndr64=[]))
    assert result.candidate_starts == (100 - TRANSFER_SYNTAX_FIELD_OFFSET,)


def test_truncation_flags_flow_through():
    result = scan(_FakePe(ndr32=[64], ndr64=[200], trunc32=True, trunc64=True))
    assert result.ndr32_truncated is True and result.ndr64_truncated is True
    assert result.candidate_starts == (64 - TRANSFER_SYNTAX_FIELD_OFFSET,)
    assert ndr_scan.TRANSFER_SYNTAX_FIELD_OFFSET == 24
