"""Seeded fuzzing: mutated input must raise only ParseError (or parse), never crash or hang.

The PE reader and the interface walker are the parsers; both run from
:func:`inventory`.  No elapsed-time assertion runs here by default (shared CI
runners are slow): the DoS guarantee is asserted functionally in the core
(bounded reads, caps, ParseError), and each mutated run is expected to return a
bounded result or raise :class:`ParseError`.
"""

from __future__ import annotations

import os
import random

import pytest

import synthbin
from rpc_interface_inventory.core import inventory
from rpc_interface_inventory.core.errors import ParseError
from rpc_interface_inventory.core.ndr_scan import guid_bytes
from rpc_interface_inventory.core.pe import PeImage, find_all, find_bytes

#: Mutations per seed parser (>= 2000 across the seeds, as the engineering rules require).
MUTATIONS = 2600
_SEEDS = [synthbin.simple_file(arch).data for arch in ("x86", "x64", "arm64")]
_SEEDS.append(synthbin.build_file("x64", ndr64=True).data)


def _run(data: bytes) -> None:
    """``inventory`` must return a dict or raise ParseError, nothing else."""
    try:
        result = inventory(data)
    except ParseError:
        return
    assert isinstance(result, dict) and isinstance(result["interfaces"], list)
    assert result["interface_count"] == len(result["interfaces"])


def _mutate(rng: random.Random, base: bytes) -> bytes:
    data = bytearray(base)
    if not data:
        return bytes(data)
    kind = rng.randrange(5)
    if kind == 0:  # bit flips
        for _ in range(rng.randint(1, 8)):
            pos = rng.randrange(len(data))
            data[pos] ^= 1 << rng.randrange(8)
    elif kind == 1:  # truncation
        data = data[:rng.randrange(len(data) + 1)]
    elif kind == 2:  # inflate a 32-bit word (counts, sizes, offsets)
        pos = rng.randrange(max(1, len(data) - 4))
        data[pos:pos + 4] = (rng.getrandbits(32)).to_bytes(4, "little")
    elif kind == 3:  # splice a transfer-syntax GUID somewhere random
        pos = rng.randrange(max(1, len(data) - 16))
        data[pos:pos + 16] = guid_bytes("8a885d04-1ceb-11c9-9fe8-08002b104860")
    else:  # overwrite a run with random bytes
        pos = rng.randrange(len(data))
        length = rng.randint(1, min(64, len(data) - pos))
        data[pos:pos + length] = rng.randbytes(length)
    return bytes(data)


def test_mutated_pe_files_never_crash():
    rng = random.Random(0xA51C0DE)
    for seed in _SEEDS:
        for _ in range(MUTATIONS):
            _run(_mutate(rng, seed))


def test_random_bytes_are_rejected_cleanly():
    rng = random.Random(1234)
    for _ in range(MUTATIONS):
        length = rng.randrange(0, 512)
        try:
            inventory(rng.randbytes(length))
        except ParseError:
            pass


def test_find_helpers_are_robust_under_fuzz():
    rng = random.Random(777)
    for _ in range(MUTATIONS):
        data = rng.randbytes(rng.randrange(0, 256))
        needle = rng.randbytes(rng.randint(1, 4))
        offsets, _trunc = find_all(data, needle)
        assert all(data[o:o + len(needle)] == needle for o in offsets)
        single = find_bytes(data, needle, window=rng.randint(1, 32))
        assert single == data.find(needle)


@pytest.mark.skipif(not os.environ.get("RPC_INTERFACE_INVENTORY_PERF"), reason="timing checks are opt-in")
def test_bounded_work_is_fast():  # pragma: no cover - opt-in timing guard
    import time

    data = synthbin.simple_file("x64").data
    start = time.monotonic()
    for _ in range(200):
        PeImage.parse(data)
    assert time.monotonic() - start < 30
