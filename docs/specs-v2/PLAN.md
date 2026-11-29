# EmeraldStrike v2 — From-Scratch RDLL/UDRL-Native Implant

Status: RECON COMPLETE — all four reference notes landed under
docs/specs-v2/reference-notes/ (1240 lines). Plan finalizes on the user's
four scoping answers (bottom).
Branch: rdll-rearchitecture (v1 history preserved beneath).
User mandate: rebuild the implant from scratch; RDLL and UDRL support as
first-class design constraints; BOF + BOF-PE + execute_assembly; Mythic
v4.0-first (v3.4 deprecated).

## Non-negotiables

1. The implant is a normal PE DLL from day one: legitimate `.data`/`.bss`
   (globals allowed — no PIC-no-statics contortions), relocations preserved,
   loaded by a reflective loader. There is no flat-blob mode, ever.
2. Two delivery paths, both native:
   - `loader_type=rdi` (default): in-repo PIC stage-0 maps the DLL
     (RX text / RW data / RW headers — zero RWX post-load) and drives the
     CS-protocol DllMain (`DLL_BEACON_USER_DATA → DLL_PROCESS_ATTACH →
     DLL_BEACON_START`).
   - `loader_type=udrl`: operator-supplied CS 4.13-contract UDRL kit ZIP;
     builder appends the DLL (+ sleepmask COFF per kit format); the kit
     loads. The in-repo DLL must be UDRL-kit compatible by construction.
3. Mythic v4.0-first: pinned `mythic_container` v4 (0.7.0rc9 per house
   convention), `semver`, `agent_type`, `build_metadata` in BuildResponse,
   `parameter_group_info` everywhere. No v3.4 fallback.
4. Builder tooling follows the user-mandated pattern: pydantic `Config` +
   argparse CLI + jinja2 `templates/config.h.j2`; Mythic `builder.py` and a
   standalone CLI render identical configs. Renderer lives at package level
   (`build/`), NOT inside the implant source tree.
5. References (recon notes under `docs/specs-v2/reference-notes/`):
   UDRL_Sleepmask_Dev + sleepmask-vs (UDRL/sleepmask kits),
   BOF-PE + bof-vs (BOF formats), Xenon (v4 RDLL-first agent), Apollo
   (execution stack). The skill's verified references (clr-hosting.md,
   bof-tasking-and-cna-schema.md, fork-and-run-architecture.md,
   mythic-v4-migration.md) carry the in-house facts.

## Wire contract (frozen — existing Python layer survives)

TLV protocol and per-command schemas stay EXACTLY as the surviving
translator `_CMD_SCHEMAS` defines (all ints big-endian; TLV types
UUID/TASKID/COMMAND/DATA/STATUS/OUTPUT/ERROR/FILEID/FILEDATA; delegate
bytes for P2P). The new C++ implements that wire — the Mythic-side Python
(agent_functions/, translator/, browser_scripts/, bof_files/) is the
contract, not something to rebuild. Command-by-command arg order comes
from `_CMD_SCHEMAS`.

## File tree (v2)

```
Payload_Type/emeraldstrike/emeraldstrike/
  agent_code/                    # the implant, from scratch
    include/                     # core, tlvl, parser, package, instance,
                                 # beacon.h (CS ABI), config.h (rendered)
    src/core/                    # main.cc (DllMain protocol, agent_main,
                                 # beacon loop), config.cc, dispatch.cc,
                                 # sleep.cc, crypto.cc, allocator.cc
    src/transport/               # http.cc (wininet+winhttp), smb.cc,
                                 # azure_blob.cc
    src/commands/                # one .cc per command
    src/bof/                     # coff loader (classic BOF) + bof_pe.cc
                                 # (BOF-PE: beacon.dll import interception)
    src/clr/                     # execute_assembly hosting (+ flush shim)
    src/evasion/                 # amsi_etw, callstack_spoof, hellshall,
                                 # ekko, guardrails, module overload,
                                 # fork_and_run, injection_*
    src/loader/                  # in-repo RDI stage-0 (nasm + C)
    templates/config.h.j2
    Makefile                     # dll-x64 + rdi stage targets
  build/                         # package-level build tooling
    esbuild.py                   # pydantic Config, render_config,
                                 # assemble_rdi, evasion defines
    build.py                     # standalone CLI (FrogLdrReborn pattern)
  agent_functions/  translator/  browser_scripts/  bof_files/  # unchanged
  tests/                         # v2 T1 suite (rebuilt)
```

## Phases (each: spec → parallel subagents with strict file ownership →
## parent compile-gate in the build container → commit)

P0  Recon distillations (4 in flight) + this plan + wire-contract freeze
    doc extracted from translator `_CMD_SCHEMAS`.

P1  Skeleton → FIRST CALLBACK (the critical path, parent-owned architecture):
    DllMain protocol entry, INSTANCE (real .data globals now), config parse,
    TLV parser/packager, dispatch, HTTP transport (wininet first),
    checkin/get_tasking/post_response loop, core commands
    (shell, ls, cat, cd, pwd, upload, download, sleep, exit, getuid, ps).
    Gate: EKE checkin against mock Mythic server (tests/mock_mythic_server.py
    survives), callback visible, `shell whoami` round-trips.

P2  Delivery: in-repo RDI stage-0 (fresh: descriptor contract, ___chkstk_ms,
    PEB walk, section perms) + `loader_type=udrl` kit loader (egg format,
    sleepmask COFF assembly, BeaconGate interop) + builder/renderer wiring.
    Gate: payload builds all three artifact shapes; naive RWX runner
    detonation on athena (zero-RWX verified by VirtualQueryEx).

P3  Execution stack: inline_execute (classic COFF), execute_bofpe
    (BOF-PE loader: beacon.dll IAT interception, RUNTIME_FUNCTION
    registration for C++ exceptions, zsZi packing), execute_assembly
    (CLR hosting per skill reference), register_* flows, injection
    techniques (apc/crt/early-bird), fork_and_run bootstraps.
    Gate: BOF + BOF-PE + Rubeus-class assembly all execute and stream
    output against the mock server.

P4  Evasion suite + full command port (remaining commands from the
    registry), SMB P2P + azure_blob transports, sleep masks (ekko
    in-image + sleepmask-vs kit COFF), guardrails, module overload.

P5  T1 suite v2 + v4 container (pinned mythic_container, semver,
    build_metadata) + T2 full sweep on athena against the live Mythic
    (Mythic server powered on), including the previously-reported bug
    regressions (execute_assembly FileSearch fix, sleep floor, shell
    terminator via the new cmd_shell).

## Open questions for the user

1. Python layer: keep the surviving agent_functions/translator as the
   frozen contract (v2 implements its wire), or rebuild the Mythic side
   too? (Recommend: keep + v4-pin the container deps.)
2. Day-one command scope: core set first (P1 list above) with the rest
   ported in P4, or full 68-command parity from the start? (Recommend:
   core first.)
3. Transports: http-only until P4, or all three from P1? (Recommend:
   http first; the transport layer is designed multi-transport from the
   start but only http implements in P1.)
4. x86: skip entirely for v2 (x64-only like CS 4.13 UDRLs) or plan a
   dll-x86 target? (Recommend: x64-only v2.)

## Frozen decisions (verified against sources)

- **BOF arg packing is CS big-endian** (BOF-PE common/standalone.cpp
  Reverse32 before every int/len write; CS bof_pack convention; classic
  BOFs byteswap in BeaconDataInt). v1's little-endian `_bof_pack` was an
  internal deviation. v2 adopts big-endian for BOTH classic BOF and
  BOF-PE args — CS-ecosystem BOFs and Forge/Armory BOFs then execute
  unmodified. v1 payloads are not wire-compatible (new implant, new
  contract — acceptable).
- **Normal-DLL architecture** (Xenon-validated): RDLL is a packaging
  step, never a code constraint. Runtime state behind one config/instance
  pointer; raw config blob lives in .data and is zeroed after first
  parse; globals are legitimate.
- **UDRL-kit artifact shape** (CS contract): `loader_shellcode ||
  beacon_PE` with StRipStart/End markers; loader passes USER_DATA
  (version, SYSCALL_API, custom[32] → requires the agent to expose
  BeaconGetCustomUserData, RTL_API, 6-region ALLOCATED_MEMORY).
  DllMain reasons 0x0D / ATTACH / 0x04 as v1 had. Reconcile
  COBALT_STRIKE_VERSION encoding (refs say 0x041200; v1 stamped
  0x041300) against the kit's actual checks when implementing.
- **Idle path must be hookable**: the agent sleeps via alertable
  SleepEx (Xenon pattern) so kit sleepmasks/UDRLs can hook or mask it;
  the in-agent Ekko mask remains a build-time option, complementary to
  kit-side sleepmask-via-COFF (`sleep_mask(PBEACON_INFO, PFUNCTION_CALL)`
  entry contract).
- **BOF-PE support rides inline_execute**: one command, magic-dispatched —
  COFF machine magic routes to the classic COFF loader, `MZ` routes to the
  BOF-PE loader (beacon.dll IAT interception over the 33-function surface,
  `.discard` sections skipped, RtlAddFunctionTable + LdrpInvertedFunctionTables
  for exceptions, BEACON_INIT CRT bootstrap, same big-endian zsZi args).
- **execute_assembly stays inline CLR + optional fork_and_run** (the v1
  T2-verified facts in skill references clr-hosting.md and
  fork-and-run-architecture.md: Load_3/EntryPoint/Invoke_3 slots,
  EsAttach console-reattach bootstrap, flush shim). Apollo's donut
  spawn-IPC and Xenon's Crystal-Palace subtask chain are rejected as
  heavy dependencies; Apollo's tasking-time technique selection
  (set/get injection technique) is adopted as an override on top of the
  build-time default.
- **Injection techniques** (from Apollo + BOF-PE lessons): apc (Early
  Bird, CFG-safe) default; crt/section/custom options; technique
  override at tasking time.
- **v4 Python**: pinned mythic_container v4, semver, agent_type,
  build_metadata in BuildResponse (Xenon omits it — flagged UNKNOWN
  there; we include it per the v4 migration reference).
