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

## Open questions — ANSWERED (user, 2026-11-29)

1. Python layer: **salvage** — audit the surviving agent_functions/
   translator; keep what is v4-clean, patch what is close, rebuild what is
   not. (Audit dispatched; wire contract frozen to translator
   `_CMD_SCHEMAS`.)
2. Command scope: **core first + migrate and shinject**. Core set:
   shell, ls, cd, cat, upload, download, sleep, exit, getuid, ps,
   shinject (NEW), migrate (NEW — inject self into a remote process and
   hand over, injection-engine dependent). Remaining commands port in P4.
   Note: the surviving wire contract has `inject` (pid + shellcode_data);
   shinject is the new canonical name, `inject` remains as alias or is
   folded in.
3. Transports: **HTTP and SMB first** (both in P1; SMB pulls in the P2P
   link/unlink + delegate path early). azure_blob ports in P4.
4. **x64 only** for v2.

## Phase plan (locked)

P0  DONE — recon notes (4) + plan + user scoping.

P1  Skeleton → first callback + injection core, split:
    P1a — DllMain protocol entry, INSTANCE, config parse, TLV
    parser/packager, dispatch, HTTP transport (wininet), EKE checkin +
    get_tasking/post_response loop, core commands (shell, ls, cd, cat,
    upload, download, sleep, exit, getuid, ps). Gate: callback against
    the mock Mythic server, `shell whoami` round-trips.
    P1b — SMB transport (server + client halves), link/unlink + delegate
    routing, injection engine (apc default, crt option), shinject,
    migrate. Gate: link two agents over SMB; migrate to a sacrificial
    process and confirm the new callback.

P2  Delivery: in-repo RDI stage-0 + `loader_type=udrl` kit loader +
    builder/renderer wiring (salvaged builder + new agent_code layout).

P3  Execution stack: inline_execute (classic COFF, big-endian args) +
    BOF-PE magic-dispatch + execute_assembly (inline CLR + fork_and_run)
    + register_* flows + tasking-time technique override.

P4  Evasion suite + remaining command port + azure_blob + sleep masks
    (in-agent Ekko option + kit sleepmask COFF interop).

P5  T1 suite v2 + v4 container (pinned) + T2 full sweep.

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
