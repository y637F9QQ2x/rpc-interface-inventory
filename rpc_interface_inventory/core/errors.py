"""The only exception types the parser raises for bad input."""

from __future__ import annotations

from typing import Optional

__all__ = ["LimitError", "ParseError"]


class ParseError(Exception):
    """Malformed, truncated or implausible input.

    This is the only exception the PE reader and the interface walker raise
    for bad *data*; malformed input never surfaces as ``IndexError``,
    ``struct.error``, ``UnicodeDecodeError``, ``RecursionError`` or
    ``MemoryError``.  ``offset`` is the file position the problem was
    detected at, when known.
    """

    def __init__(self, message: str, offset: Optional[int] = None) -> None:
        self.message = message
        self.offset = offset
        super().__init__(message if offset is None else f"{message} (at {offset:#x})")


class LimitError(ParseError):
    """A hard cap on a count, size or nesting depth was exceeded."""
