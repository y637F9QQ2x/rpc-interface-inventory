# RPC Interface Inventory

Enumerates the RPC server interfaces (`RPC_SERVER_INTERFACE`) that a Windows PE
file embeds, entirely offline from the file bytes: it scans for the NDR
transfer-syntax GUID, validates and walks each interface structure, and records
the identifying and dispatch fields as a JSON inventory. It reads neither
symbols nor the running process, so it can run over a whole directory of DLLs
as an enumerate-before-audit first pass.

All commands are in the `Plugins > RPC Interface Inventory` menu; the settings
are under `Settings > RPC Interface Inventory` (keys
`rpc_interface_inventory.*`); log messages come from the `RPC Interface
Inventory` logger.

## Features

- **Finding interfaces.** The classic MIDL server interface stores the DCE/NDR
  transfer syntax (`8a885d04-1ceb-11c9-9fe8-08002b104860`) in the
  `TransferSyntax` field of `RPC_SERVER_INTERFACE`, 24 bytes into the structure
  on every architecture. Every occurrence of that GUID is treated as a
  candidate `TransferSyntax` field; the structure 24 bytes before it is
  accepted only when its `Length` equals the fixed size for the file's pointer
  width (`0x44` for 32-bit, `0x60` for 64-bit). The NDR64 GUID
  (`71710533-beba-4937-8319-b5dbef9ccc36`) is located too and reported as
  module-level evidence that the image negotiates NDR64.
- **Per-interface fields.** For each interface the inventory records the
  interface UUID and version, both transfer syntaxes and their versions, the
  `RPC_SERVER_INTERFACE.Flags`, the dispatch-table RVA and the opnum count from
  `RPC_DISPATCH_TABLE`, the `MIDL_SERVER_INFO` pointer, the per-opnum
  server-routine handler RVAs, and the `ProcFormatString` and `TypeFormatString`
  RVAs reached through `MIDL_SERVER_INFO` and `MIDL_STUB_DESC`. Pointer chains
  are followed only as far as they resolve to mapped file bytes; a field that
  does not resolve is left absent rather than guessed.
- **Multi-architecture.** x86 (PE32, 32-bit pointers), x64 and ARM64 (PE32+,
  64-bit pointers) are read with the correct structure layout for each.
- **JSON inventory.** The output is a module header (architecture, pointer
  size, image base, NDR64 presence, warnings) and an `interfaces` array of one
  record per interface, with RVAs as hex strings. It is designed to be produced
  for one file at a time and collected across a directory.
- **View labels.** In Binary Ninja the interface structures can be named
  (`RPC_SERVER_INTERFACE_<first UUID group>`, for example
  `RPC_SERVER_INTERFACE_12345778`) and commented in one undo step; the mapping
  from RVA to address is best-effort and an interface that cannot be mapped is
  left unlabelled rather than labelled at a wrong address.
- **Bounded and safe.** The core uses only the Python standard library, bounds
  checks every read against the file, and caps the section table, the GUID
  scan and the opnum count. Crafted input raises the plugin's own error or is
  reported, never crashes or hangs; any cap that drops data is reported as "at
  least N".

## Installation

Install it from the Extension Manager (`Plugins > Manage Extensions`) once it
is listed there, or copy (or clone) this repository into the Binary Ninja user
plugin directory (`Plugins > Open Plugin Folder...`) and restart Binary Ninja.
It needs Binary Ninja build 10601 or later with Python 3 and no other packages.

## Usage

| Command | What it does |
|---|---|
| Plugins > RPC Interface Inventory > Inventory Interfaces | Enumerates the RPC server interfaces, shows a report and stores a summary; also names and comments the interface structures when the Annotate setting is on. |
| Plugins > RPC Interface Inventory > Show Report (No Changes) | Lists the RPC server interfaces without changing the view. |
| Plugins > RPC Interface Inventory > Export Inventory (JSON)... | Writes the full JSON inventory (module header and the per-interface records) to a file. |

Notes:

- Each command reads the view's underlying file bytes (`bv.file.raw`) and runs
  as a background task with Cancel. Only Inventory Interfaces changes the view,
  and its changes are one undo step.
- Existing symbols are kept (only unnamed interface addresses get a name), and
  only one `[rpc-inventory]` comment line is added per address.
- The summary of a run is stored in the view metadata under
  `rpc_interface_inventory.state` (`format` is `rpc-interface-inventory-state`
  and `version` is `2`; treat anything else as absent).

Settings:

| Setting | Title | Default | Meaning |
|---|---|---|---|
| `rpc_interface_inventory.annotate` | Annotate the view | true | When running Inventory Interfaces, also name and comment each interface structure in the view. |
| `rpc_interface_inventory.showReport` | Show report | true | Show a Markdown report after a command. |

### Scripting

The analysis in `rpc_interface_inventory.core` works without Binary Ninja, on
the bytes of one PE file:

```python
from rpc_interface_inventory.core import inventory

report = inventory(open("example.dll", "rb").read())
print(report["arch"], report["interface_count"])
for record in report["interfaces"]:
    print(record["interface_uuid"], record["interface_version"], record["opnum_count"])
```

`inventory_records` returns the parsed records without JSON shaping. The core
is self-contained (`raw_bytes`): it takes file bytes and does no file I/O
itself, so a host can read the file and fan the analysis out over many files.

## Limitations

- This reads the classic interpreted MIDL server layout. Interfaces compiled
  without the NDR interpreter (hand-written or `/Os` mixed-mode, non-stubless
  stubs) are still listed from the `RPC_SERVER_INTERFACE` fields, but their
  interpreter-derived
  fields (proc and type format strings, per-opnum handlers) are absent and a
  note says so.
- It does not decode the NDR format strings into method signatures or IDL; it
  records the RVAs so a deeper pass (or Binary Ninja) can decode them. It is a
  triage layer, not an IDL decompiler.
- Addresses from the file are RVAs and file offsets; the mapping to view
  addresses goes from the RVA to its file offset and then through the view's
  own segment map, and leaves an interface unlabelled when no segment holds
  those file bytes.
- Endpoints, the security callback and the protocol-sequence list are not read.
- ARM64 coverage follows the same PE32+ layout as x64; NDR64-only prevalence on
  ARM64 images has not been measured, so NDR64 is reported only as GUID
  presence.

## Prior art

Static enumeration of Windows RPC interfaces from binaries is a well-worked
area, and the tools below do a great deal that this plugin does not. Many
thanks to their authors.

- [rpcpeek](https://github.com/totekuh/rpcpeek) by totekuh (MIT) is the closest:
  a static, offline command-line extractor of RPC interfaces from Windows PE
  binaries to JSON, with a batch directory scan, per-method handler RVA, proc
  number, stack size, buffer sizes and parameter count. This plugin differs by
  being a pure standard-library, dependency-free core with no external runtime
  (so a host can call it per file over a whole directory), by covering x86, x64
  and ARM64, and by recording the interface version, `RPC_SERVER_INTERFACE.Flags`,
  the `MIDL_SERVER_INFO` pointer and the proc and type format-string RVAs.
- [NtObjectManager / NtApiDotNet](https://github.com/googleprojectzero/sandbox-attacksurface-analysis-tools)
  by James Forshaw (Google Project Zero; Apache-2.0) parses RPC servers offline
  with `Get-RpcServer`, a superset that decodes the full NDR, by loading the
  image on a Windows or .NET runtime rather than parsing raw bytes.
- [RPC-Triage](https://github.com/talha-nazeef-ahmed/RPC-Triage) by
  talha-nazeef-ahmed (MIT) extracts interfaces, NDR opcodes, registration flags,
  the security callback and endpoints to JSON through Ghidra headless.
- [RPC Toolkit](https://github.com/akamai/akamai-security-research/tree/main/rpc_toolkit)
  by Akamai (Apache-2.0) scrapes PE RPC interfaces, registration flags, the
  security callback and the security descriptor, via IDA or radare2.
- [RpcView](https://github.com/silverf0x/RpcView) by J-M Borello, J Boutet,
  J Bouetard and Y Girardin (GPL-3.0) is a live-process RPC interface explorer
  and IDL decompiler.
- [RPC Investigator](https://github.com/trailofbits/RpcInvestigator) by Trail of
  Bits (Apache-2.0) is a Windows GUI over NtApiDotNet for RPC servers from PE
  files and processes.
- [TotalPE2](https://github.com/zodiacon/TotalPE2) by Pavel Yosifovich
  (zodiacon; MIT) is a Windows PE viewer with an RPC view.

No code from these projects is used; this implementation follows the public
Windows SDK ABI (`rpcdcep.h` `RPC_SERVER_INTERFACE` and `RPC_DISPATCH_TABLE`,
`rpcndr.h` `MIDL_SERVER_INFO` and `MIDL_STUB_DESC`) and Microsoft Learn. This
plugin is not affiliated with or endorsed by any of these projects or their
authors.

## Development

The core in `rpc_interface_inventory/core/` uses only the Python standard
library. The tests replace Binary Ninja with a stub of its Python API
(`tests/fake_binaryninja`), so no Binary Ninja installation is needed:

```
python -m pip install pytest "coverage[toml]"
python -m coverage run -m pytest tests/
python -m coverage report
```

The tests build their own synthetic PE files in memory (`tests/synthbin.py`)
around the RPC structures the analysis reads, so no Windows DLL ships with the
repository. Tests that need something outside the repository are skipped unless
an environment variable turns them on:

| Variable | Effect |
|---|---|
| `RPC_INTERFACE_INVENTORY_PERF` | `1`: also checks the time bounds of the fuzz test (off by default because shared CI runners are slow; the work caps are checked by counts either way). |
| `BN_PYTHON_API` | Binary Ninja's `python` directory: the API conformance test compares the stub with its sources (the usual install locations are tried without it). |
| `BN_PYTHON_DIR` | An alternative to `BN_PYTHON_API` for the same purpose. |

## License

Third-party material and credits, with thanks:

- `.github/workflows/release.yml` is the release workflow of
  [Vector35/sample_plugin](https://github.com/Vector35/sample_plugin) (MIT
  license), copied unmodified as its header invites; its notice is in
  `.github/PROVENANCE.md`.
- The stand-in in `tests/fake_binaryninja/` was written for these tests and
  contains no code of Binary Ninja, but it repeats names, signatures and
  enumeration values of the Binary Ninja Python API
  ([Vector35/binaryninja-api](https://github.com/Vector35/binaryninja-api), MIT
  license, Copyright (c) 2015-2026 Vector 35 Inc); its notice is in
  `tests/fake_binaryninja/PROVENANCE.md`.

MIT, see [LICENSE](LICENSE).
