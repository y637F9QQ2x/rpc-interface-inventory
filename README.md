# RPC Interface Inventory

Lists the RPC interface structures that a Windows PE file embeds: server
interfaces (`RPC_SERVER_INTERFACE`) and client interfaces
(`RPC_CLIENT_INTERFACE`, which has the same layout), each labelled by role.
The plugin scans the file bytes for the NDR transfer-syntax GUIDs, validates
and walks each interface structure, and records the identifying and dispatch
fields as a JSON inventory. It reads neither symbols nor the running process.

## Features

The classic MIDL interface stores the DCE/NDR transfer syntax
(`8a885d04-1ceb-11c9-9fe8-08002b104860`) in the `TransferSyntax` field of
`RPC_SERVER_INTERFACE`, 24 bytes into the structure on x86, x64 and ARM64. An
NDR64-only interface (MIDL `/protocol ndr64`) stores the NDR64 GUID
(`71710533-beba-4937-8319-b5dbef9ccc36`) there instead. Every occurrence of
either GUID is treated as a candidate `TransferSyntax` field, and the structure
24 bytes before it is accepted only when its `Length` equals the fixed size for
the file's pointer width (`0x44` for 32-bit, `0x60` for 64-bit). The NDR64
occurrences are also counted as module-level evidence that the image
negotiates NDR64.

`RPC_CLIENT_INTERFACE` has the same size and field offsets, so client
structures pass the same check. Each record has a `role`:

- `client` when the structure has no dispatch table (a server always has one);
- `server` when its interpreter information has the `MIDL_SERVER_INFO` shape
  (the second pointer leads to an array of code pointers);
- `client` when it has the `MIDL_STUBLESS_PROXY_INFO` shape instead (a client
  with callbacks);
- `unknown` when the file does not tell.

A client's interpreter information is read with the `MIDL_STUBLESS_PROXY_INFO`
layout, so the server-only fields (`server_info_dispatch_rva`, the handler
RVAs) stay empty for it.

For each interface the inventory records the interface UUID and version, both
transfer syntaxes and their versions, the `RPC_SERVER_INTERFACE.Flags`, the
dispatch-table RVA and the opnum count from `RPC_DISPATCH_TABLE`, the
`MIDL_SERVER_INFO` pointer, the per-opnum server-routine handler RVAs, and the
`ProcFormatString` and `TypeFormatString` RVAs reached through
`MIDL_SERVER_INFO` (or `MIDL_STUBLESS_PROXY_INFO`) and `MIDL_STUB_DESC`. It
also records the names of the known `Flags` bits (`RPC_INTERFACE_HAS_PIPES`,
`RPCFLG_HAS_MULTI_SYNTAXES`, `RPCFLG_HAS_CALLBACK`; other bits stay visible in
the hex value), the `MIDL_SYNTAX_INFO` entries (each transfer syntax the
interface supports, with its proc and type format-string RVAs and, for NDR64,
its `FmtStringOffset` table RVA), and the static endpoints compiled into the
structure (`RpcProtseqEndpoint`, protocol sequence and endpoint strings).
Pointer chains are followed only as far as they resolve to mapped file bytes,
and a record that cannot follow its interpreter information says so in a note.
The raw pointer fields of the structure itself (for example the dispatch-table
and interpreter-information RVAs) are printed as read, converted against the
scanned file's own image base, even when they fall outside that image (see
Limitations for the embedded-image case).

x86 files (PE32, 32-bit pointers) and x64 and ARM64 files (PE32+, 64-bit
pointers) are each read with their own structure layout.

The JSON inventory is a module header (architecture, pointer size, image base,
NDR64 presence, counts by role, warnings) and an `interfaces` array of one
record per interface, with RVAs as hex strings.

In Binary Ninja the interface structures can be named
(`RPC_SERVER_INTERFACE_<first UUID group>`, for example
`RPC_SERVER_INTERFACE_12345778`, or `RPC_CLIENT_INTERFACE_<first UUID group>`
for a client structure) and commented in one undo step. How an RVA is mapped
to a view address, and when an interface stays unlabelled, is described under
Limitations.

The core uses only the Python standard library, bounds-checks every read
against the file, and caps the section table, the GUID scan, the opnum count,
the syntax entries and the static endpoints. A cap that drops data is reported
as "at least N". A seeded fuzz test (`tests/test_core_fuzz.py`) feeds mutated
and random files to the core and accepts only a parsed result or the plugin's
own `ParseError`; its time bounds are checked only with
`RPC_INTERFACE_INVENTORY_PERF=1`.

## Installation

Install it from the Extension Manager (`Plugins > Manage Extensions`) once it
is listed there, or copy (or clone) this repository into the Binary Ninja user
plugin directory (`Plugins > Open Plugin Folder...`) and restart Binary Ninja.
It needs Binary Ninja build 10601 or later with Python 3 and no other packages.

## Usage

The commands are in the `Plugins > RPC Interface Inventory` menu:

| Command | What it does |
|---|---|
| Plugins > RPC Interface Inventory > Inventory Interfaces | Enumerates the RPC interface structures (server and client), shows a report and stores a summary; also names and comments the interface structures when the Annotate setting is on. |
| Plugins > RPC Interface Inventory > Show Report (No Changes) | Lists the RPC interface structures without changing the view. |
| Plugins > RPC Interface Inventory > Export Inventory (JSON)... | Writes the full JSON inventory (module header and the per-interface records) to a file. |

Notes:

- Each command reads the view's underlying file bytes (`bv.file.raw`) and runs
  as a background task with Cancel. Only Inventory Interfaces changes the view,
  and its changes are one undo step.
- Existing symbols are kept (only unnamed interface addresses get a name), and
  only one `[rpc-inventory]` comment line is added per address.
- The summary of a run is stored in the view metadata under
  `rpc_interface_inventory.state` (`format` is `rpc-interface-inventory-state`
  and `version` is `2`; treat anything else as absent). Each entry carries
  `uuid`, `version`, `rva`, `opnums` (absent when unknown), `opnums_at_least`
  and `role`.
- Log messages come from the `RPC Interface Inventory` logger.

### Settings

The settings are under `Settings > RPC Interface Inventory` (keys
`rpc_interface_inventory.*`):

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
takes the file's bytes and does no file I/O itself, so a script that reads the
files of a directory can call it once per file.

## Limitations

- This reads the classic interpreted MIDL layout. Interfaces compiled without
  the NDR interpreter (hand-written or `/Os` mixed-mode, non-stubless stubs)
  are still listed from the `RPC_SERVER_INTERFACE` fields, but their
  interpreter-derived fields (proc and type format strings, per-opnum
  handlers) are absent and a note says so. Such a structure with a dispatch
  table has role `unknown`, because a server and a client with callbacks look
  the same there.
- The role comes from the structure shapes described above. A client with
  callbacks whose interpreter information has the `MIDL_SERVER_INFO` shape is
  reported as a server. The report headline counts every listed structure;
  the role line under it splits the count.
- It does not decode the NDR format strings into method signatures or IDL; it
  records the RVAs so a deeper pass (or Binary Ninja) can decode them.
- Addresses from the file are RVAs and file offsets; the mapping to view
  addresses goes from the RVA to its file offset and then through the view's
  own segment map, and leaves an interface unlabelled when no segment holds
  those file bytes.
- Only the static endpoints compiled into the interface structure are read;
  endpoints a server registers at run time (`RpcServerUseProtseqEp` and
  similar) and the security callback (a registration argument, not part of
  the structure) are not in the file structures and are not reported.
  Endpoint strings are read up to 256 bytes each, and non-printable bytes are
  shown as `\xNN`; a backslash that would otherwise read as such an escape is
  shown as `\x5c`, so every `\xNN` stands for one byte. The Markdown and
  plain-text reports show at most 256 endpoint lines; the JSON export has
  every endpoint read.
- A candidate structure is accepted from the GUID and `Length` check alone; the
  scan does not check that the structure belongs to the scanned image. A PE
  file that carries other PE images as data (measured on a file with images
  embedded in its resources) can therefore yield records for the embedded
  images' interfaces, usually with role `unknown` or `client` and with RVA
  fields that lie beyond the outer file's `SizeOfImage`. Treat a record whose
  RVAs fall outside the image as belonging to embedded data.
- ARM64 coverage follows the same PE32+ layout as x64; NDR64-only prevalence on
  ARM64 images has not been measured. The checks on real Windows files were run
  on x64 images (plus x86 files without interfaces); the x86 and ARM64 interface
  layouts are covered by the synthetic test files only.

## Prior art

Static enumeration of Windows RPC interfaces from binaries is a well-worked
area, and the tools below do a great deal that this plugin does not. Many
thanks to their authors.

- [rpcpeek](https://github.com/totekuh/rpcpeek) by totekuh (MIT) is the closest:
  a static, offline command-line extractor of RPC interfaces from Windows PE
  binaries to JSON, with a batch directory scan, per-method handler RVA, proc
  number, stack size, buffer sizes and parameter count. This plugin records
  the interface version, `RPC_SERVER_INTERFACE.Flags`, the `MIDL_SERVER_INFO`
  pointer and the proc and type format-string RVAs, reads the x86, x64 and
  ARM64 layouts, and runs on a pure standard-library core that a host can call
  per file.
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

The tests replace Binary Ninja with a stub of its Python API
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
