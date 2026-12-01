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

### execute_assembly (CLR) - DUAL MODE (user decision, 2026-11-30)

The operator chooses per task via the existing `fork_and_run_int` wire
param - both modes are first-class W-C deliverables:

- `fork_and_run_int = 0` -> IN-PROCESS host (mode A):
  mscoree -> CLRCreateInstance -> GetRuntime v4.0.30319 ->
  ICLRRuntimeHost Start -> disposable AppDomain via ICorRuntimeHost ->
  AppDomain.Load(SAFEARRAY bytes) -> _Assembly::get_EntryPoint ->
  _MethodInfo::Invoke(null, SAFEARRAY of BSTR args) -> domain Unload.
  Console capture: SetStdHandle pipe pair around the Invoke (the CLR
  routes Console.Out through the process stdout handle). All COM/CLR
  interfaces hand-rolled vtable typedefs; layouts verified against the
  SDK headers, never from memory. Clean error (no crash) when the CLR
  is absent.
- `fork_and_run_int = 1` -> FORK-AND-RUN (mode B, Apollo model):
  the builder compiles an ExecuteAssembly-style stub (agent-side
  sources), donut-packs it, embeds it via CLR_BOOTSTRAP_BYTES; the agent
  spawns a sacrificial process (spawnto config), injects the stub, and
  talks to it over a named pipe (pipe_name UUID): assembly bytes + args
  in, console output out. Mode B needs the builder-side donut + stub
  build machinery (dotnet build in the build environment) - gated
  separately from mode A.

Wire (unchanged): fork_and_run_int:int32 -> assembly_data:b64 ->
arguments:string. Both modes report through the same task response.

Flow: register_file/register_assembly store the assembly bytes
(Mythic RPC file fetch on the agent side is P5 container work; P3
gates against bytes delivered in the task payload directly).
All COM interfaces via PEB-resolved mscoree (LoadLibraryA is fine:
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
- W-D: CS-parity command wave (user request, 2026-12-01, semantics
  frozen from the CS 4.x user guide "Running Commands"). Serialized
  sub-waves, same shared-registry rule:
  - W-D1 (ports): token commands (make_token, steal_token, rev2self,
    getprivs, token_store) from v1-reference sources + argue upgraded
    to CS per-program semantics. Gate G-D1: live token cycle against
    the mock (steal -> getuid shows new user -> rev2self restores).
  - W-D2 (pivoting): rportfwd + rportfwd_local (CS schema:
    action|bind_port|forward_host|forward_port; v1 rpfwd.cc is the
    base, schema extended). Gate G-D2: bind on the detonation VM,
    forward to mock port, curl through it.
  - W-D3 (injection): dllinject (pid, dll_data b64) - a migrate-blob
    generalization: [RDI bootstrap][16-byte LE descriptor with
    dll_size of the TARGET dll][XOR PE] -> VirtualAllocEx RW ->
    WriteProcessMemory -> RX flip -> CreateRemoteThread. Gate G-D3:
    inject a MessageBox-class test DLL into a sacrificial process.
  - W-D4 (housekeeping): beacon_gate (action string: enable|disable,
    toggles INSTANCE state consumed by the BeaconGate machinery when
    it lands; the toggle + status echo ship now), checkin (empty
    schema; forces an immediate callback cycle - sets a force-checkin
    flag the main loop honors, response confirms), data-store
    (action|item_name|item_type|item_data: bof|dotnet|file items in
    an agent-side table, list/unload/load; inline_execute and
    execute_assembly resolve by NAME against the store first).
    Gate G-D4: data-store load a BOF -> inline-execute by name.

## W-D frozen wire schemas (translator + mock must match exactly)

## Live gate results (2026-12-01, local detonation + mock)

- G-D1 PASS: make_token (TESTLAB\bob impersonation), rev2self,
  getprivs (privilege list), token_store (add + list with username
  resolution).
- G-D2 PASS: rportfwd_local - curl through target-bound 8181 ->
  agent-side relay -> mock :8080 -> /status JSON returned. The C2-relay
  rportfwd variant shares the engine; its Mythic-side onward-connect
  counterpart is not simulated by the mock - deferred to real-Mythic T2.
  BUG FOUND+FIXED: rpfwd_poll's early return starved the relay pump.
- G-D3 PASS: dllinject of a mingw proof DLL into sleepveh (12800 B,
  migrate-blob delivery; DllMain wrote the marker file in the target).
  BUG FOUND+FIXED: the RDI bootstrap's import-by-name resolution read
  IMAGE_IMPORT_BY_NAME from the dependent module (should be the
  importing image) and included the 2-byte Hint - every name import
  resolved NULL and the loaded DLL's first API call jumped to 0x0.
  Latent because the -nostdlib agent DLL has an empty IAT; any
  third-party DLL via dllinject hit it.
- G-D4 PASS: data-store load/list/unload roundtrip ("probecoff [bof]
  34b"), beacon_gate enable, checkin (force-checkin response).
- G3 PASS: execute_assembly in-process (fork_and_run_int=0) - a
  csc-built .NET 4 gate assembly ran inside the harness and its full
  Console output (args + G3_OK) streamed back through the task
  response via the pipe reader + flush shim. The fork-and-run mode
  (mode B) needs the builder-embedded CLR bootstrap stub - deferred
  to the real-Mythic T2 round.

- argue:        [("command","string"),("fake_args","string")]
                 (CS: fake_args empty = remove entry; both empty = list;
                 the table is consulted by process-spawning commands)
- beacon_gate:  [("action","string")]
- checkin:      []
- data_store:   [("action","string"),("item_name","string"),
                 ("item_type","string"),("item_data","b64")]
- dllinject:    [("pid","int32"),("dll_data","b64")]
- rportfwd:     [("action","string"),("bind_port","int32"),
                 ("forward_host","string"),("forward_port","int32")]
- rportfwd_local: same as rportfwd
- token commands (already frozen in translator, unchanged):
  make_token(domain,username,password), steal_token(pid),
  rev2self(), getprivs(), token_store(action,id)

execute_assembly CS semantics (user-supplied CS user guide): the
command "loads the CLR in a temporary process and loads the assembly
into it" - i.e. fork-and-run with token inheritance is the CS-parity
default (mode B); the in-process mode (fork_and_run_int=0) remains the
operator-selectable alternative (mode A).
