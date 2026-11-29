# P3 — Execution stack: classic COFF (inline_execute), BOF-PE (execute_bofpe), CLR (execute_assembly), register_* flows

Gates (athena still down at spec time; local detonation, mock Mythic):

- G1 (COFF): inline_execute runs a real classic BOF built from the
  bof-vs template (e.g. a whoami/dir-list BOF) with big-endian packed
  args; output streams back through the task response; the loader leaves
  ZERO RWX memory (sections RW during link, RX at call).
- G2 (BOF-PE): execute_bofpe runs a real BOF-PE built from the NetSPI
  reference (c-pe sample) - imports resolve, beacon.dll IAT interception
  wires output to the task response, RtlAddFunctionTable registers
  unwind tables, first export go() executes, .discard sections never
  mapped.
- G3 (CLR): execute_assembly runs a Rubeus-class .NET assembly with
  arguments; output streams back; the AppDomain (in-process path) or the
  sacrificial host (fork_and_run path) tears down cleanly.
- G4 (regression): the P1b/P2 command set + migrate still gate green
  after the registry additions.

## Frozen contracts

### Argument packing (BOTH classic COFF and BOF-PE) - CS big-endian

```
'z' int32 BE len (strlen+1) + string bytes incl NUL
'Z' int32 BE len ((wcslen+1)*2) + UTF-16LE bytes incl NUL
'i' int32 BE
's' int16 BE
'b' int32 BE len + raw bytes
```
Source: docs/specs-v2/reference-notes/bof-pe-contract.md 2.4 / 3.
Mythic-side packing stays in the salvaged inline_execute.py (v1-arc,
bof_pack conventions already live there).

### Classic COFF loader (src/bof/)

- Parse the COFF object (x64): header, sections, symbol table,
  string table. Entry = symbol `go` (exact match; `sleep_mask` for
  sleepmask BOFs, P4).
- Symbol classes: (a) `Beacon*` + `toWideChar` -> agent callbacks
  (bof_api.cc); (b) `MODULE$Function` -> split at `$`, LoadLibraryA +
  GetProcAddress (stack-string the module name); (c) internal symbols ->
  their section+value.
- Relocations (AMD64 boflint-supported set): ADDR64, ADDR64NB,
  REL32, REL32_1..REL32_5, REL32_4; others -> loader error naming the
  type.
- Memory model: allocate the linked image RW, fix symbols/relocs,
  flip RX, call go(packed, len) on the tasking thread. Zero RWX at
  every instant. Free after go returns.
- BOF API callbacks (classic set, minimal viable first): DataParse/
  DataPtr/DataInt/DataShort/DataLength/DataExtract, FormatAlloc/Reset/
  Append/Printf/ToString/Free/FormatInt, Output/Printf (wired to the
  task response buffer, CALLBACK_OUTPUT 0x0 / CALLBACK_ERROR 0xd),
  IsAdmin, toWideChar. Unimplemented imports resolve to a generic
  failure stub (returns 0; NEVER null - a BOF calling a null pointer
  crashes the agent).
- Stack strings for every API name; no CRT.

### BOF-PE loader (src/bof/ shared + pe branch)

- Reference pipeline per bof-pe-contract.md section 2: preferred-base
  VirtualAlloc first; skip PointerToRawData==0 and `.discard*`
  sections; relocs only if base != preferred (dir64/highlow/high/low);
  imports: normal DLLs via LoadLibraryA + GetProcAddress (forwarders
  via the PEB-resolved ntdll LdrGetProcedureAddress if hit; API sets
  documented-unsupported for P3), `beacon.dll` -> IAT interception
  writing agent callbacks directly (never loaded);
  `BeaconInvokeStandalone` -> NULL (standalone-only).
- Exceptions: RtlAddFunctionTable(pdata, size/12, base) x64. The
  LdrpInvertedFunctionTables .mrdata insertion is P4 polish (the
  reference scan is heavy); x64 RtlAddFunctionTable suffices for the G2
  gate.
- TLS callbacks: call with DLL_PROCESS_ATTACH if a TLS dir exists.
- Entry: first export, go(args, len). Cleanup after go: RtlDelete
  FunctionTable, VirtualFree.
- Beacon API surface: union of the classic set above; BeaconInformation
  returns the v2 BEACON_INFO (allocatedMemory from the ud handoff);
  syscalls/BeaconGate/spawn+inject resolve to failure stubs in P3.

### execute_assembly (CLR)

- In-process, disposable-AppDomain model (Apollo inline_assembly
  pattern) using the embedded CLR bootstrap (fork_and_run) as the P3
  primary; the sacrificial-process donut path stays a P4/P5 option
  (needs a dotnet build step in the container image - not available
  there today).
- Flow: register_file/register_assembly store the assembly bytes
  (Mythic RPC file fetch on the agent side is P5 container work; P3
  gates against bytes delivered in the task payload directly).
- Host: mscoree!CLRCreateInstance -> ICLRRuntimeHost->Start ->
  AppDomain setup via ICorRuntimeHost (disposable domain), Console
  SetOut/SetError redirection into the response buffer, Assembly.Load,
  EntryPoint.Invoke with parsed args, domain unload.
- All COM interfaces via PEB-resolved mscoree (LoadLibraryA is fine:
  the mapped path is alignment-fixed and live-proven).

### Registry (serialize the appends!)

All three commands append to: include/commands.h, src/core/dispatch.cc,
mock MOCK_CMD_SCHEMAS, agent_functions/*.py. These files are SHARED -
only ONE workstream may hold them per wave. Waves: W-A (COFF + registry
lines for inline_execute), then W-B (BOF-PE + registry), then W-C (CLR +
register_* + registry).

## Waves

- W-A: src/bof/coff_loader.cc + bof_api.cc + cmd_inline_execute.cc +
  registry lines + salvaged inline_execute.py alignment (arg packing
  check). Gate G1 with a real template BOF (build one from
  bof-vs sources in the container with x86_64-w64-mingw32-g++ -c).
- W-B: BOF-PE mapping/interception (reuses W-A's bof_api.cc) +
  cmd_execute_bofpe.cc + registry. Gate G2 with the NetSPI c-pe sample
  (build in container; needs MSVC? NO - the GCC/MinGW target flags exist
  in the reference: -static with link.ld - build with the container's
  mingw toolchain).
- W-C: CLR host + cmd_execute_assembly.cc + register_file/assembly +
  registry. Gate G3 with a locally built Rubeus (needs .NET on the
  build host, NOT the container - build the assembly out-of-band, feed
  bytes to the gate).
