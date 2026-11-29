# P2 — Delivery: in-repo RDI stage-0 (default loader), UDRL kit path, migrate

Gates (athena DOWN at spec time — detonation substitutes the local Windows
host, harness pattern proven in P1b):

- G1 (compile): container build produces the shellcode artifact
  `[bootstrap][16-byte descriptor][XOR PE]`; bootstrap links to a SINGLE
  `.text` (objdump -h check); descriptor contract asserted on BOTH sides.
- G2 (naive RWX runner): raw blob run under `VirtualAlloc(RWX)+memcpy+jump`
  → agent checkin against the mock, callback registered, `shell whoami`
  round-trips. The bootstrap only READS its own bytes, so RWX staging is
  the runner's choice, not the agent's requirement.
- G3 (RW→RX runner + zero-RWX proof): raw blob under
  `VirtualAlloc(RW)+memcpy+VirtualProtect(RX)+jump` → checkin. A
  VirtualQuery sweep of the process during steady state shows ZERO
  PAGE_EXECUTE_READWRITE pages attributable to the mapped DLL (sections
  RX/RW per characteristics; the runner's staging page is flipped RX
  before entry).
- G4 (dll artifact): the plain DLL output, LoadLibrary'd by the harness,
  checkin + shell round-trip (regression of the P1a/P1b gate on the final
  P2 build).
- G5 (migrate): `migrate <pid>` into a sacrificial local process → the
  migrated DLL checks in against the mock (same uuid, updated host/user
  metadata), responds to a queued task, and the original beacon loop
  exits after reporting success.

## Frozen contracts

### Blob format (frozen; proven in the v1 arc, T1-verified)

```
[bootstrap bytes]  entry _rdi_entry at offset 0; _rdi_stage_end == len(bootstrap)
[16-byte descriptor] LE:
  +0  u32 magic 0x53524449        ('I','D','R','S' in memory)
  +4  u32 dll_size
  +8  u8  xor_key (1..255, per-build random)
  +9  u8  version 1
  +10 u16 flags 0
  +12 4 bytes reserved zero       <- DLL starts at descriptor+16
[XOR-encrypted PE DLL] key = descriptor xor_key, whole image
```

Descriptor size is asserted on BOTH sides: `build/esbuild.py
RDI_DESCRIPTOR_SIZE == 16` and the bootstrap's constant (the v1-arc trap:
spec said 16, fields sum to 12, and the two implementers disagreed —
4-byte skew, silent PE-parse failure).

### DllMain protocol (v2 main.cc already implements; bootstrap drives)

```
(base, DLL_BEACON_USER_DATA=0x0D, &USER_DATA)   // v2 DllMain accepts+ignores
(base, DLL_PROCESS_ATTACH,        NULL)
(base, DLL_BEACON_START   =0x04,  NULL)        // blocking agent_main
```

The v2 config lives in the DLL image (rendered config.h in .data) — the
bootstrap copies the image wholesale, so USER_DATA carries no v2-required
payload. Keep the CS-struct pass-through for UDRL-kit parity.

### Artifact shapes (builder outputs)

- `shellcode` (.bin): reflective → `assemble_rdi(bootstrap, dll)`;
  udrl-vs → `kit_bin || dll` (CS contract: loader first, PE appended at
  loader end — the kit locates the PE positionally).
- `dll` (.dll): the built DLL itself, no wrapper, no bootstrap.
- (exe wrapper exists as `build_wrapper_c` — NOT in P2 gates.)

## W1 — bootstrap port (owns: agent_code/src/loader/, agent_code/scripts/, bootstrap build hook)

Port the PROVEN v1-arc sources (recovered at `docs/specs-v2/v2-port-sources/`):
`rdi_main.cc` (824 L, self-contained: own stack-string machinery, no agent
headers), `rdi_entry.asm` (59 L, includes the ___chkstk_ms probe-page
routine — rdi_main's ~5KB stack frame needs it and -nostdlib provides
nothing), `linker_rdi.ld` (12 L).

- Copy to `agent_code/src/loader/{rdi_main.cc,rdi_entry.asm}` and
  `agent_code/scripts/linker_rdi.ld`. NO behavioral edits: these are
  compile-gate-proven. Only path/include fixes allowed.
- Build integration: a `make rdi-x64` target (or direct clang/nasm
  invocation from build tooling — v1 arc did NOT use a Makefile target for
  it) producing `bin/es_rdi.x64.bin`: clang -nostdlib -DPIC, image base 0,
  linker_rdi.ld, objcopy --dump-section .text. NO -masm=intel (the v1-arc
  PIC stubs are AT&T; -masm=intel breaks them).
- Verify single `.text` via objdump -h (gate G1).
- Add `render_bootstrap_header(bootstrap: bytes) -> str` to
  `build/esbuild.py`: emits `include/es_bootstrap.h` (byte array +
  ES_BOOTSTRAP_SIZE) for W3/migrate to embed. OWNED BY W1 — W3 consumes.
- Assert the bootstrap's descriptor layout constant == esbuild
  RDI_DESCRIPTOR_SIZE (grep both; the T1 test test_descriptor_contract
  pattern from `v2-port-sources/test_esbuild_v1arc.py` ports too).

Compile-gate lessons that WILL bite if ignored (all bit in the v1 arc):
include hygiene on full-feature builds; -masm=intel vs AT&T; ___chkstk_ms;
Makefile `:=` immediate expansion ordering (object lists AFTER SRC);
jinja2+pydantic in the container requirements.

## W2 — builder/renderer wiring (owns: agent_functions/builder.py, build/esbuild.py, tests/)

The salvaged v1-arc builder.py (1258 L, already in-tree) predates the v2
layout. Port it to the v2 tree:

- Path updates: esbuild lives at `build/esbuild.py` (package level), not
  `agent_code/esbuild.py`; config.h renders through it; `agent_code/` has
  no `build.py` — the standalone CLI is `build/build.py`.
- `loader_type` choices stay `[reflective, udrl-vs]`, default reflective;
  udrl-vs is x64-only, needs the kit bin (`udrl_kit` file parameter or the
  ST11 `loader/bin/udrl.x64.bin` default) → blob = kit || dll. The
  sleepmask-COFF/CLR/BOF bootstrap paths in the builder are P3/P4 wiring —
  keep the code, keep them callable, but they are NOT P2 gates.
- `shellcode` output MUST go through `assemble_rdi` (reflective) or kit
  concat (udrl-vs). `dll` output = the built DLL.
- Mythic v4 BuildResponse wiring: filenames, update_build... use the
  existing v1-arc builder structure (it was v4-audited in the salvage
  pass); only fix what the v2 paths break.
- Port `test_esbuild.py` T1s from `v2-port-sources/test_esbuild_v1arc.py`
  (descriptor contract, config_bytes layout, command registry read from
  templates/config.h.j2) into `tests/` under the current suite layout; run
  them green in the container.

## W3 — migrate command (owns: src/commands/cmd_migrate.cc + registry)

Net-new (v1 had none; v2 decision: fresh injection re-running DllMain in
the target, NO instance copying). Deferred until W1 lands (needs
es_bootstrap.h).

- `migrate <pid>`: read own image (g_Instance base + SizeOfImage parsed
  at DllMain — verify the v2 instance carries both), build the SAME blob
  shape as the shellcode artifact (embedded ES_BOOTSTRAP_BYTES + fresh
  16-byte descriptor with a per-call random XOR key + XOR'd image),
  `VirtualAllocEx(RW)` in target → WriteProcessMemory →
  `VirtualProtectEx(RX)` → `CreateRemoteThread(blob_base)`. ZERO RWX in
  the target; the bootstrap allocates its own section-permission memory.
- The migrated DLL carries the same embedded config (same uuid) → its
  checkin updates the callback metadata at the server. The original
  beacon: post_response "Migrated to pid X", then `inst->Running = FALSE`
  (loop exits; DLL stays loaded in the old process — accepted, noted).
- Registry: commands.h prototype, dispatch registration
  (INCLUDE_CMD_MIGRATE gate), agent_functions/migrate.py (task params:
  pid int), mock schema entry (shinject's shape).
- CFG note: CreateRemoteThread on a CFG-enabled target fail-fasts
  (0xC0000409, proven live in P1b's CRT probe) — migrate is a
  documented-plain primitive like shinject/CRT; operator picks a
  non-CFG sacrificial process for the gate.

## Gate procedure (local, since athena is down)

mock on :8080 (peer-aware, P1b state) + runners:
`runner_rwx.exe` (VirtualAlloc RWX+memcpy+jmp) and `runner_rw2rx.exe`
(VirtualAlloc RW+memcpy+VirtualProtect RX+jmp) — tiny .c files in
`tests/gate/`, built in the container. VirtualQuery sweep via a powershell
or a small .exe printing all RWX pages of the target (expect: only the
runner's staging page in the RWX case, flipped RX in the RW→RX case, and
the mapped DLL with zero RWX). G5: spawn notepad, migrate into it, mock
shows the updated callback + a queued shell round-trip.
