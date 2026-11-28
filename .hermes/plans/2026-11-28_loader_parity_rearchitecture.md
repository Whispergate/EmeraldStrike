# EmeraldStrike RX/RW Re-Architecture — Loader Parity Plan

Goal: the delivered artifact executes correctly under ANY stock loader with zero
loader-side choreography (no RW/RW/RX split knowledge, no RWX requirement),
matching the Cobalt Strike delivery model. Vault 7/8 principles: bias work to
build time, small composable components, honest obfuscation, empirical
characterization matrix.

Date: 2026-11-28 · Branch: rdll-rearchitecture (off Dev) · Status: EXECUTING

## Locked decisions (user, 2026-11-28)

1. RDLL-first: default artifact = PIC reflective bootstrap + embedded agent DLL.
2. Flat PIC mode RETIRED entirely (not kept as secondary). Agent self-stomping
   goes with it; module stomping for injection (fork_and_run overload) and
   module_shift stay. Loader-side stomping is loader territory.
3. Shared renderer: standalone build.py CLI and Mythic builder.py both render
   config.h from the same templates/ via pydantic Config (user-mandated
   FrogLdrReborn pattern).
4. T2 acceptance gate: naive VirtualAlloc(RWX)+memcpy+jump runner (unmodified).
5. Feature branch rdll-rearchitecture, atomic commit per phase, merge on T2.

Additional: per-build XOR key on the embedded DLL; x64 first (x86 RDI later);
CFG-host stage-1 execution remains loader territory (documented limitation);
Ekko keeps encrypting the mapped image in place.

---

## Current state (verified against tree, commit c5bb5c3)

- Default artifact = flat PIC blob (`objcopy --dump-section .text`). INSTANCE
  (24KB `__InstanceStorage`) + `__Instance` pointer + `.pdata` link VMAs +
  ~25 writable file-scope statics live INSIDE merged .text → RWX is mandatory.
- `_wrap_in_pe` mints a wrapper that always allocates RWX.
- UDRL path (`loader_type=udrl-vs`) already ships a real PE DLL (`dll-x64`,
  relocations preserved, `-nostdlib` PEB resolution) + a loader kit that finds
  the appended DLL via egg and loads it. `main.cc` DllMain already implements
  the CS-style protocol: `DLL_BEACON_USER_DATA → DLL_PROCESS_ATTACH →
  DLL_BEACON_START`.
- Ekko sleep mask encrypts the whole image in place (flips perms itself).
- Module stomping relocates `__Instance` + pdata pointers on transfer.

## Design decision (recommended): Reflective-DLL-first, CS parity

The default `.bin` becomes a **PIC reflective bootstrap + embedded agent DLL**
(sRDI/CS-stage shape):

```
rdi.bin := [ PIC bootstrap (~3-5KB) ][ optional build-key crypto ][ agent PE DLL ]
```

- Bootstrap: PEB walk (stack-only, zero statics) → resolve
  VirtualAlloc/VirtualProtect → decrypt embedded DLL (build-time key) →
  allocate RW → map headers + sections by RVA → apply IMAGE_BASE_RELOCATION
  (DLL already built with relocs) → set section perms (RX text / RW data / RW
  headers) → optionally RtlAddFunctionTable → call DllMain with the EXISTING
  ES UDRL protocol (USER_DATA carrying ALLOCATED_MEMORY, then
  DLL_BEACON_START). DLL-side code is untouched.
- Import resolution: agent is `-nostdlib` and resolves everything via PEB at
  runtime — verify IAT is empty at build time; keep a fallback import walker
  in the bootstrap anyway (defense in depth).
- Loader compatibility contract (acceptance matrix): naive
  RWX-alloc+memcpy+jump, proper RW-alloc+memcpy+RX-flip+jump, unmodified
  EvasiveLoader/EarlyCascade, generic CreateRemoteThread/EarlyBird APC
  runners. All work because the bootstrap only READS its own bytes and
  writes to memory IT allocated.
- Post-load memory state: zero RWX anywhere in the process (verify with
  VirtualQueryEx scan in T2). PE image lives in a private RW allocation with
  RX text — identical class to a CS beacon post-load.

Secondary artifact (phase 3, optional): flat PIC mode retained for
size/stomping use, upgraded with a **self-healing entry stub**: linker script
page-aligns code|data boundary (`__es_code_end` / `__es_data_start`, VMA ==
offset under image-base 0), entry stub PEB-walks VirtualProtect BEFORE the
first data write and normalizes both directions (RWX→RX+RW, or loader-set
RX→flip data back to RW). Stock-loader compatible without any header contract.

## Builder re-architecture (FrogLdrReborn pattern)

- New shared build module: pydantic `Config` model + argparse CLI +
  jinja2 `templates/config.h.j2` (+ per-feature templates). Enums for
  `EXECUTION_METHODS` (injection), sleep mask, transport, command set —
  exactly the pattern:
  `python build.py -e CreateRemoteThread --sleep-time 1000 ...` renders
  `config.h`, then invokes make.
- `builder.py` (Mythic) imports the SAME renderer — Mythic builds and
  standalone builds produce identical stamped configs. No more `%PLACEHOLDER%`
  string-replace stamping for new code; existing placeholders migrate once.
- New injection methods / commands become cookie-cutter: enum entry + template
  fields + one `.cc` + schema entry, no builder surgery. This is the
  barrier-to-entry fix: operators build without touching Mythic internals.

## Execution phases (each = one subagent, strict file ownership)

Phase 0 — Lock the contract (no code): acceptance matrix + protocol doc
  (`documentation-payload/emeraldstrike/opsec/loader_contract.md`), the exact
  USER_DATA/ALLOCATED_MEMORY struct the bootstrap passes, and the T2 loader
  harness set (naive RWX runner, RW→RX runner, EvasiveLoader unmodified).

Phase 1 — Reflective bootstrap: `src/loader/rdi_bootstrap.{asm,cc}` (new
  files only), Makefile target `rdi-x64`, embed via existing egg/append
  pipeline. Gate: standalone T2 — bootstrap+DLL runs under all three harness
  loaders on athena, VirtualQueryEx shows zero RWX, callback registers.

Phase 2 — Builder pipeline: `templates/`, `build.py`, `builder.py` migration to
  shared renderer, new BuildParameter `loader_type=reflective` (default).
  Gate: Mythic-created payload == standalone-built payload (hash compare of
  rendered config), payload builds and detonates.

Phase 3 (optional) — Flat PIC self-heal: `linker.ld`, `entry.x64.asm`,
  ekko/stomp boundary awareness. Gate: flat blob runs under RW→RX loader.

Phase 4 — T1 test suite expansion + docs (README quickstart: "drop the .bin
  in any loader"), retire the split-permissions loader coupling in
  EvasiveLoader/EarlyCascade docs.

## Risks / open items

- CFG-enabled hosts: stage-1 execution through stock indirect calls on
  CFG processes is loader territory (existing EarlyBird APC paths unchanged).
- Module stomping + DLL-mode interplay must be tested (stomp expects blob
  layout today).
- PE image in private memory is scanner-visible (same as CS); sleep mask +
  stomping are the mitigations, unchanged.
- x86 RDI support: bootstrap written arch-conditional from the start.
- Sleep-mask contract: Ekko continues to encrypt the mapped image in place.

## Subagent discipline (glm-5.3-flash)

Every phase gets: exact file list (owned / do-not-touch), the struct/protocol
definitions inlined verbatim, the build+verify commands verbatim, and a
hard gate ("do not report success unless X"). Flash agents get mechanical
scope only — all protocol decisions stay in this plan.
