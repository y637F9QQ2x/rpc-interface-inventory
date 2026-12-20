"""Tests for the plugin's own exception types."""

from __future__ import annotations

from rpc_interface_inventory.core.errors import LimitError, ParseError


def test_parse_error_without_offset():
    err = ParseError("broken")
    assert str(err) == "broken" and err.offset is None


def test_parse_error_with_offset():
    err = ParseError("broken", 0x40)
    assert "0x40" in str(err) and err.offset == 0x40 and err.message == "broken"


def test_limit_error_is_a_parse_error():
    err = LimitError("too big", 0x10)
    assert isinstance(err, ParseError) and err.offset == 0x10
