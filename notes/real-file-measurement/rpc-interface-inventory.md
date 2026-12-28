<!-- Copy of the real-file measurement record kept with the plugin, 2026-12-29. Local paths are shortened. -->

# rpc-interface-inventory: measurement record (released 1.0.2, set A)

Date: 2026-12-29. Defensive QA of analysis tooling. Plugin code was left as released, and the binaries were only read as bytes.

## Version and route actually used

- Released source: `bn-measure/_released/rpc-interface-inventory` (already present; `plugin.json` version 1.0.2, tag 1.0.2).
- Orchestrator status (`orchestrator.status {probe_plugins:true}` via `recon/invoke/run_core.py --plugins-root bn-measure/_released`):
  plugin_search_paths `[bn-measure/_released, tools-dir/bn-extensions]`; row for `rpc-interface-inventory`:
  location `bn-measure/_released\rpc-interface-inventory`, version `1.0.2`, state `available`, tool `rpc-interface-inventory.scan`.
  The released copy was used, not the workspace checkout.
- Route A: `rpc-interface-inventory.scan --path <file> limit=1000` through the orchestrator (envelope `<name>.envelope.json`) AND the
  direct core runner `recon/invoke/run_rpc_interface_inventory.py` (full ExportTask-shape JSON `<name>.json`), both under
  `bn-measure/runs/setA/rpc-interface-inventory/`. Envelope interface_count equals core interface_count on all 16 files.
- Route B: NOT RUN for every file. The plugin is a raw-bytes tool (orchestrator `requirement raw_bytes`, `bn-sources []`): its core
  consumes only the file bytes, and the facts files carry no file bytes, so there is nothing for the core to take from facts.
  Instead the BN-derived `rpc_interfaces` section of the facts was used as an independent cross-check (below).

## Files used (set A), sha256, before-numbers

| file | kind | sha256 | plugin rows (S/C/U) | answer rows (S/C/U) | orch s | core s |
|---|---|---|---|---|---|---|
| trkwks.dll | subject | 0822558b8a449fe60db4fbd706975e9a314464de991118639e72e6687310d15d | 2 (1/1/0) | 2 (1/1/0) | 7.87 | 0.44 |
| embeddedmodesvc.dll | subject | f4b8a5dbe2dc04261b085e9d7a7dc8739756cd8ad55c9a778d919384d4063ce7 | 1 (1/0/0) | 1 (1/0/0) | 6.27 | 0.43 |
| dfsc.sys | subject | 40e463a075e4078114237ea2dae318845f893f7cb5f146a208c6aefaafeb5461 | 1 (0/1/0) | 1 (0/1/0) | 5.86 | 0.40 |
| srvsvc.dll | subject | b0a8ea88f1a43a41dfd544c2aeaa5048e0731121f5d8dea119ab89e2a99b2316 | 3 (3/0/0) | 3 (3/0/0) | 7.49 | 0.28 |
| exfat.sys | subject | 6f9a38de8dfc3fcbf95e2d34b17cc507b2299d33331406bd7b3fc25f660d2a23 | 1 (0/1/0) | 1 (0/1/0) | 6.19 | 0.21 |
| appinfo.dll | subject | 0a2256ce353e737f12fb6fa256dc929e97df011b246429363c7b075f67d958c5 | 7 (7/0/0) | 7 (7/0/0) | 6.27 | 0.45 |
| taskschd.dll | subject | 1e3292a4c58708ca4e3a73b82db0e9ca4a2c1fc640526b9a14337a1a55a36aa7 | 2 (0/2/0) | 2 (0/2/0) | 7.73 | 0.54 |
| StorSvc.dll | subject | 6be92ca57e2fdb7b070a5d64b81a28e014c61d0b97613b51043ab77fb3705f16 | 2 (2/0/0) | 2 (2/0/0) | 8.08 | 0.41 |
| mrxsmb.sys | subject | cc717c754675c537c1ff155671f7445b06331f8cc19e1d020c12360d5849f162 | 2 (0/2/0) | 2 (0/2/0) | 7.75 | 0.54 |
| localspl.dll | subject | 7a3fd7887f77030168644a740f9377f00d51e790f4c5536789673653acb1a1b8 | 1 (0/1/0) | 1 (0/1/0) | 6.51 | 0.33 |
| tcpip.sys | subject | d408057b4a9cf5a03779e44f17f4f5d527d0e645a8cb5556a3b485f56b1510d4 | 3 (0/3/0) | 3 (0/3/0) | 9.20 | 0.37 |
| combase.dll | subject | 760ac8db83a3c80bdb488068a9fe487b1446018748c5f1f8f740b4486e22bb2c | 10 (1/8/1) | 8 (1/7/0) + 2 pattern_only | 5.78 | 0.40 |
| usoapi.dll | negative | 2fdf1a6348ee83c8... (full in _runs.json) | 0 | 0 | 6.70 | 0.23 |
| Windows.System.SystemManagement.dll | negative | 10394004be7f158d... | 0 | 0 | 7.32 | 0.21 |
| acpi.sys | negative | 5de94c7819c69017... | 0 | 0 | 5.30 | 0.17 |
| zabbix_agentd.exe (x86) | negative | 8deecfa8e7e967af... | 0 | 0 | 5.59 | 0.20 |

Orchestrator wall time is dominated by registry discovery (84 plugins); core time 0.17-0.54 s. No crash, hang, empty output,
parse error, warning, or count mismatch on any file. NDR32/NDR64 occurrence counts equal the oracle's on all 16 files.
Full sha256 of every file: `runs/setA/rpc-interface-inventory/_runs.json`.

## Answer key and matching (M5)

Answer key: existing `answers/rpc-interface-inventory/A/` (MIDL_STUB_DESC back-pointer oracle, not GUID-anchored); oracle re-run now on
all 16 files reproduces the same rows and role counts. Comparison: `runs/setA/rpc-interface-inventory/_compare.json`.

- Required places found: 33 / 33 answer rows (100%). Negatives silent: 4 / 4.
- Plugin rows: 35. Rows beyond the key: 2 (combase `0x29c800` role unknown, `0x2fcbd0` role client, IID 69c09ea0-4a09-101b-ae4b-08002b349a02;
  oracle lists both as pattern_only_candidates). Adjudicated from bytes: both have Length 0x60 + NDR32 TransferSyntax; `0x29c800` has a
  dispatch table (1 entry, routine RVA 0x50c90 in a code section); each is read by code (capstone: `0x1800c5a28 movaps xmm0, [rip+0x1d6dd1]`
  -> 0x29c800, `0x1800c31f2 movaps xmm0, [rip+0x2399d7]` -> 0x2fcbd0, i.e. the structure is copied as a template). They are real
  hand-built interface structures, not coincidental byte patterns -> counted right (README: hand-written interfaces are listed with a note).
- Field differences vs key, adjudicated from bytes:
  - dfsc.sys `0x9030`, combase.dll `0x2ba1e0` (clients with callbacks layout): plugin gives proc_format_string_rva, syntax_count 2 and two
    MIDL_SYNTAX_INFO entries; key has null (oracle undecided its layout). Bytes (pefile): InterpreterInfo slot1 = 0xa0c2 / 0x304dd2,
    slot3 -> NDR32 GUID, slot4 nCount 2, syntax entries equal the plugin's. Plugin right, key incomplete.
  - combase.dll `0x31a010, 0x31a5e0, 0x31a8d0, 0x31a960, 0x31b5b0, 0x31d640` (clients, InterpreterInfo NULL): plugin type_format_string_rva
    null, key gives the stub descriptor's pFormatTypes. The plugin reaches TFS only through InterpreterInfo slot0; with no interpreter info
    the field is left absent, as the README says. Not a wrong value; a completeness gap (6 rows).
- Right rows / total: 35 / 35 (no printed field wrong).
  - by role (the only confidence-like label): server 15/15, client 19/19, unknown 1/1 (unknown is never wrong as a claim).
  - highest "confidence" rows = decided roles (server+client): 34/34 = 100%.
- Undecided share: 1 / 35 = 2.9% (combase `0x29c800`).
- Documented cases found (README behaviours present in set A): 9 / 9 exercised:
  server via MIDL_SERVER_INFO (15), client via NULL dispatch table (19), client callback-layout read with STUBLESS_PROXY_INFO (2),
  no-interpreter note (8 combase rows), role unknown for dispatch table without interpreter info (1), known Flags bits named (27 rows with named bits; 8 rows Flags 0x0),
  MIDL_SYNTAX_INFO entries (26 rows with 2 entries), NDR64 presence/count (14 files true, matches key), silent on no-interface PE (4 incl. x86).
  Not exercised on set A: static endpoints (no row has any), any cap / "at least", non-PE input, ARM64, x86 positive layout.

## Independent blind judge (all rows, fewer than 40 exist)

All 35 plugin rows judged straight from the bytes (pefile + capstone, `_judge.json`), fixed order (file order, then file_offset), role
decided before reading the plugin's role: Length 0x60, TransferSyntax NDR, InterpreterInfo slot0 -> stub desc whose slot0 points back
(true for 27/27 rows that have interpreter info), dispatch routines in code, independent role from slot1 code-pointer array vs slot3 NDR
GUID. Result: role agrees 35/35; opnum count agrees 35/35; handler RVA arrays agree 15/15 server rows.

## Route B cross-check (BN facts, `runs/factsA/`)

- Facts with matching sha256 and an `rpc_interfaces` section: trkwks, embeddedmodesvc, srvsvc, appinfo, StorSvc, usoapi.
  Interface VA sets identical to the plugin's (15 interfaces, usoapi 0). Every resolved registration-site ifspec
  (RpcServerRegisterIfEx/If3, 14 sites, 2 unresolved) is a plugin server row.
- Facts present but no rpc_interfaces section: dfsc, taskschd, localspl.
- Facts fidelity defect: `factsA/exfat.sys__5021730e.json` is a different build (10.0.26100.10248, sha 5021730e...) than the set A file
  (10.0.26100.9711, sha 6f9a38de...): not usable for this file.
- Not run (no facts): mrxsmb.sys, tcpip.sys, combase.dll, Windows.System.SystemManagement.dll, acpi.sys, zabbix_agentd.exe.
- Facts image_base / machine agree with pefile on the sampled files (trkwks 0x180000000 / 0x8664).

## Auditor read of the top 20 rows

No severity exists; top 20 = first 20 rows in output order (trkwks .. mrxsmb). 14 / 20 are worth following up: the 14 server rows,
each giving interface UUID, opnum count and the per-opnum handler RVA (srvsvc 82, StorSvc 36, appinfo 18, trkwks 13 ...), which is the
remote attack-surface map. The 6 client rows are context only. Plain views would not show the same as fast: imports show only
RpcServerRegisterIf*/NdrClientCall*, strings do not show binary GUIDs, and an xref from the register call reaches the ifspec but not
the opnum -> handler table without hand-parsing three structures; the plugin gives this in under 0.6 s per file.

## Pass line

| criterion | result | pass |
|---|---|---|
| >=95% right among highest-confidence rows | 34/34 decided-role rows | PASS |
| >=85% right among all rows | 35/35 | PASS |
| >=85% required places found | 33/33 | PASS |
| >=80% documented cases found | 9/9 exercised | PASS |
| no crash/hang/silent-cut/wrong-count | none seen (16 files, envelope count == core count, NDR counts == key) | PASS |
| >=5 of top-20 worth following, shows more than plain views | 14/20, yes | PASS |
| every README/plugin.json sentence true on real files | see below | PASS with one wording note |

Overall: PASS on set A.

## README / plugin.json

- Wording note: plugin.json `description` "List RPC server interfaces in PE files" and the report headline "N RPC server interfaces found"
  count client and unknown structures too (combase: 10 "server interfaces", 1 server). The README states the headline behaviour as a
  limitation, and the longdescription says client structures are listed, so only the short description is imprecise.
- Not verified (needs BN, not run): annotate/undo/symbol keeping, metadata `rpc_interface_inventory.state`, settings, Cancel, build 10601,
  fuzz test.

## Defects

- No plugin defect found on set A.
- Oracle gaps (answer key, not plugin): undecided client-callback layout on dfsc `0x9030` and combase `0x2ba1e0`.
- Plugin completeness gap (documented): type_format_string_rva absent for 6 combase NDR32-only client rows although the stub descriptor
  is reachable from the structure's own context.
- Facts fidelity: exfat.sys facts belong to another build.
- rpc-interface-inventory is not in the listed weak-point set, and known_weak_points is empty in claims.

## Set B decision

Date: 2026-12-29. Independent deciding judge, held-out set B. No plugin code edited; no binary executed (bytes read with the
plugin core, the frozen oracle and pefile only).

### Versions

- RELEASED: `git archive 1.0.2` exported to `bn-measure/_decideB/rpc-interface-inventory/released` (plugin_version 1.0.2).
- FIXED: workspace checkout `suite/rpc-interface-inventory`, HEAD `c207164c0ecd...` = tag `1.0.2^{commit}`;
  `git status` clean, `git diff --quiet 1.0.2 -- .` exit 0. No fix was committed, so FIXED is byte-identical to RELEASED, and every
  set B output of the two versions is identical (rows, roles, counts; MRT.exe JSON equal apart from `target`).
- Both run through the pure core (`recon/invoke/run_rpc_interface_inventory.py`); `rpc_interface_inventory/__init__.py` and `core/*`
  import only the standard library (binaryninja is imported only by `plugin.py` / `bn_adapter.py`, not loaded).
- The answer key is the frozen `oracle/rpc-interface-inventory/oracle.py` (MIDL_STUB_DESC back-pointer, pefile) re-run now on every file.
- Script and outputs: `bn-measure/_decideB/rpc-interface-inventory/decide.py`, `out/{key,released,fixed}/<name>.json`,
  `out/_decide.json`; byte adjudication `mrt_adjudicate.py`.

### Files used (set B), sha256, rows

| file | kind | sha256 | key rows (S/C/U) | plugin rows released = fixed (S/C/U) | route B facts |
|---|---|---|---|---|---|
| appidsvc.dll | subject | 0505c43da0a303f6c5a4b0f48727744a7f55d8ab88adf54c7350d6ef75cfe0f6 | 1 (1/0/0) | 1 (1/0/0) | same set 1/1, reg 1/1 in server rows |
| ksecdd.sys | subject | 631f61264914f77f07bceaafd72ac467e222184acd396864cf996875c86abb9b | 1 (0/1/0) | 1 (0/1/0) | not run (no facts) |
| bthserv.dll | subject | fb54b90661225d5c811ac9e600eef066a524bac4a3405e06a9fddd7d01eea52a | 1 (1/0/0) | 1 (1/0/0) | same set 1/1, reg 1/1 |
| srvnet.sys | subject | d921be79da39f8aab85817a0bcdb83db8b183966bd819dfcb575ec0c96c23864 | 3 (0/3/0) | 3 (0/3/0) | not run (no facts) |
| spoolsv.exe | subject | 9173a9237b82b7a2bf80d7d70ff65f09a89097cb32f04725b861d8faf6515f9a | 10 (5/5/0) | 10 (5/5/0) | same set 10/10, reg resolved 3/6, 3/3 in server rows |
| schedsvc.dll | subject | 8854c53d903aef6f3ff705156a44bf59dd4c6edc37a553ab0907e5a2033e35a4 | 3 (3/0/0) | 3 (3/0/0) | same set 3/3, reg 3/3 |
| pcasvc.dll | subject | c8c381ce2117eff77f0c1949c66c8e0ba45c7bb8eeb95f9213847c204e838395 | 2 (1/1/0) | 2 (1/1/0) | same set 2/2, reg 2 resolved, 1 in server rows |
| rpcrt4.dll | subject | ef2659839f09392846c24488d498f6cf0da8a34db433f07fc7e374d46f16f538 | 7 (1/6/0) | 7 (1/6/0) | facts present, no rpc_interfaces section |
| netio.sys | subject | 124f3d683bd481da0b14259242d29d26a253662b92465d5aad2ba56c48e9fc06 | 5 (0/5/0) | 5 (0/5/0) | not run (no facts) |
| IntelIHVRouter16.dll | subject | 9b2eeadf3c2c2a515394cbe438d2c36a5cd3bb839b0655d305472d0ce912b67c | 1 (1/0/0) | 1 (1/0/0) | not run (facts file 37578acc is another build) |
| AppXDeploymentServer.dll | subject | 91748a71fbec53f17e16402326085d9a4fcd250eafdf29a2184ccfdbd73c4e2d | 3 (2/1/0) | 3 (2/1/0) | same set 3/3, reg 4 resolved, 2 in server rows |
| ntoskrnl.exe | subject | 02dc548918fc66c71d5a614f7a9753ce92db74465af2ef16ef0ac5d612e567aa | 2 (0/2/0) | 2 (0/2/0) | not run (no facts) |
| cmlua.dll | negative | 42fc635ccde06cd2ea618be236d8113b5bfe1ef865d64a30c2e972c6179a5786 | 0 | 0 | not run (no facts) |
| MRT.exe | negative | 3ade990877a52b329dda470a2dc76f3f0775dd7e953b4aaed51a6d3f558186e5 | 0 (+5 pattern_only) | 5 (0/2/3) | not run (no facts) |
| maintenanceservice.exe (x86) | negative | 52b0289555afc35481b01ca781a82b85a4416e00465db9ba92a5996f1d2d00e0 | 0 | 0 | not run (no facts) |

All 15 sha256 equal the selection file. Route B: the core takes only file bytes, so route B is the BN facts `rpc_interfaces`
cross-check (sha-matching facts only): 6 files compared, interface VA sets identical (20 facts VAs, 20 plugin VAs); resolved
registration ifspecs that land on a plugin server row: 11 of 14 (pcasvc 1 of 2 and AppXDeploymentServer 2 of 4 land elsewhere;
which structure they name was not adjudicated). Route B not run: ksecdd, srvnet, netio, IntelIHVRouter16 (facts are another build), ntoskrnl, cmlua, MRT,
maintenanceservice; rpcrt4 facts lack the section.
Run behaviour: rc 0 on all 30 runs, per-file 0.45-5.46 s (subprocess incl.), no warning, no "at least", no parse error,
interface_count == len(interfaces) 30/30, NDR32/NDR64 occurrence counts == oracle 15/15 per version.

### Matching and adjudication

- Required places: 39 / 39 key rows found (both versions); roles agree 39/39; UUID/version/TS/dispatch/opnums/interpreter/handler
  RVAs equal on all 39.
- Two key-null field differences (ksecdd `0x137c0`, srvnet `0x2f240`, client-callback layout the oracle leaves undecided for format
  strings): plugin proc_format_string_rva and 2 MIDL_SYNTAX_INFO entries checked from bytes (InterpreterInfo slot1, slot3 NDR32 GUID,
  slot4 nCount 2, entry proc RVA) -> plugin right.
- MRT.exe (weak point): 5 rows beyond the key, all inside `.rsrc` (MRT embeds 12 PE images there). They are real 0x60-byte interface
  structures that belong to the embedded images. The 0x12e3c74 row is an interface of the embedded PE at file offset 0x12c7e34
  (base 0x180000000, stub-desc back-pointer confirmed there); the other four point to 0x180e1be98.. VAs of an image whose header
  is not intact. The plugin subtracts MRT's own base 0x140000000 and prints `interpreter_info_rva` 0x40e1be98 / 0x40f71510 /
  0x40f72150 / 0x40f737d0 / 0x4001b310 and `dispatch_table_rva` 0x40f72730 / 0x40f73560 / 0x4001c010, all beyond MRT's
  SizeOfImage 0xe0bc000, while the note says "interpreter information pointer does not resolve in this image". Judged wrong rows
  (misattributed structure, printed RVA fields that are not RVAs of this image). Negatives silent: 2 / 3 (MRT not silent).

### Numbers (released = fixed, identical)

| measure | released | fixed |
|---|---|---|
| right among highest-confidence rows (decided role server/client) | 39/41 = 95.1% | 39/41 = 95.1% |
| right among all rows | 39/44 = 88.6% | 39/44 = 88.6% |
| required places found | 39/39 = 100% | 39/39 = 100% |
| documented cases found (exercised on set B) | 8/9 = 88.9% | 8/9 = 88.9% |
| top 20 worth following up | 11/20 | 11/20 |

Documented cases exercised: server via MIDL_SERVER_INFO (15), client via NULL dispatch (24+2), client-callback with
STUBLESS_PROXY_INFO syntaxes (4), role unknown for dispatch table without usable interpreter info (3, MRT), Flags bits named (44),
MIDL_SYNTAX_INFO entries (39 rows with 2), NDR64 presence/count (14 files, == key), silent on no-interface PE incl. x86 (2/2).
These behave as documented. The sentence "a field that does not resolve is left absent rather than guessed" fails on MRT (5 rows),
so the count is 8/9. The behaviours that set A did not exercise were also absent from set B.

Top 20 (output order appidsvc .. pcasvc): 11 server rows with UUID, opnum count and per-opnum handler RVAs (spoolsv 118/75/7/4/2,
bthserv 22, schedsvc 20/7/5, pcasvc 6, appidsvc 4) are worth following; 9 client rows are context. Plain views show the same gap as on set A.

### Pass line on set B (FIXED; RELEASED identical)

| criterion | result | pass |
|---|---|---|
| >=95% right, highest-confidence rows | 39/41 = 95.1% | PASS (margin of 0.1 point) |
| >=85% right, all rows | 39/44 = 88.6% | PASS |
| >=85% required places | 39/39 | PASS |
| >=80% documented cases | 8/9 | PASS |
| no crash/hang/silent-cut/wrong-count | none on 30 runs; counts consistent; MRT count 5 is the count of misattributed rows | PASS |
| >=5 of top 20 worth following, more than plain views | 11/20, yes | PASS |
| every README/plugin.json sentence true on set B | README "a field that does not resolve is left absent rather than guessed" false on MRT.exe; plugin.json "List RPC server interfaces" counts client/unknown too (as set A) | FAIL |

Decision: weak point confirmed (pattern-anchored rows with no further validation list structures of PE images embedded in
resources, with out-of-image RVAs). Not fixed: FIXED == RELEASED. Verdict `reduced`: the numeric bars pass, but the README
sentence on unresolved fields and the short description must be narrowed (or the plugin changed) before the claims hold on set B.
Not verified: anything needing BN (annotate/undo, metadata state, settings, Cancel, build 10601), live bv.file.raw equality,
static endpoints, caps, ARM64, x86 positive layout, route B on the 9 files listed above.

## Final record summary (2026-12-29)

This summary was written from the record above and the run, fix and decide outputs on disk. No new measurement was run for it, and anything not on disk is marked not measured.

- Before numbers (set A, released version) are in "Files used (set A), sha256, before-numbers", "Answer key and matching (M5)", "Independent blind judge (all rows, fewer than 40 exist)" and "Auditor read of the top 20 rows".
- Set A has no after numbers. FIXED == RELEASED 1.0.2, so the set A numbers stand.
- After numbers for set B (released and fixed versions) are in the "Set B decision" subsections. Its last paragraph holds the decision, the verdict `reduced` and the set B items left unverified.
- The two file tables list every file with its sha256 (12 distinct values in set A, 15 in set B).
- No fix was applied. This measurement made no commit after the released tag.
- Unverified items are listed where they arise: route B in "Version and route actually used" and "Route B cross-check", the set A cases left unexercised in "Answer key and matching (M5)", the BN-only features in "README / plugin.json", and route B on set B in "Files used (set B), sha256, rows".
- 8 file-table rows above are marked not run (no facts for that file).
