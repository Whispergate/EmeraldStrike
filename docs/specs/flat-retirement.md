# Workstream C — Flat PIC Mode Retirement (agent_code only)

Repo: D:\CyberSecurity\SharedDisk\MALDEV\Mythic Development\Agents\EmeraldStrike
Branch: rdll-rearchitecture. Work in the tree; commit nothing (parent commits).

## Mission

The agent becomes DLL-only: the reflective bootstrap (sibling workstream)
maps the PE DLL and drives DllMain. The flat PIC blob mode — entry asm,
flat linker scripts, `main_entry`, self-stomping, x86 flat support — is
retired. Module stomping for INJECTION (fork_and_run sacrifice overload) and
module_shift STAY.

## File ownership

DELETE:
- `src/asm/entry.x64.asm`
- `src/asm/entry.x86.asm`
- `scripts/linker.ld`
- `scripts/linker_probe.ld`

MODIFY:
- `Makefile`
- `src/main.cc`
- `include/common.h`

DO NOT TOUCH: `src/loader/**` (sibling workstream A owns it),
`scripts/linker_rdi.ld`, `templates/**`, `esbuild.py`, `build.py`,
`agent_functions/**`, `include/config.h` (dead to the build now; another pass
retires it), `tests/**` (sibling workstream B owns them).

RULE: if you find flat-mode references OUTSIDE your ownership (e.g. a test
that greps entry.x64.asm, a build param in builder.py), DO NOT edit them —
list them in your report for the parent.

## Step 1 — Makefile

Current targets: `release, debug, x64-debug, x86-debug, x64, x86, dll-x64,
nasm64, nasm86, clean` plus PICFLAG_X86 / probe / GCC_X86 bits and the
`LDSCRIPT` flat scripts.

Target end state:
- Keep: `dll-x64` (unchanged flags), `clean`, the `%.dll64.obj` pattern, the
  MSYS2/sysroot x64 detection, `CCX64`, `CCACHE`.
- `nasm64` keeps ONLY the ghost_spoof compile (delete the entry.x64.asm
  line). dll-x64 currently links `bin/obj/*.dll64.obj` +
  `ghost_spoof.x64.obj` — verify the DLL link does NOT reference
  entry.x64.obj (it must not; confirm and note in report).
- Delete: `x64`, `x86`, `x64-debug`, `x86-debug`, `release`, `debug`,
  `nasm86`, `PICFLAG_X86`, `LDSCRIPT`, `LDSCRIPT_PR`, the x86 GCC/MSYS2
  detection blocks, `OBJ86`, `OBJ64` (flat objects), the `%.x64.obj`/
  `%.x86.obj` patterns, the flat `x64`/`x86` link+objcopy rules.
- Add `all: dll-x64` so a bare `make` still works.
- `clean` updated for remaining artifacts only.

## Step 2 — src/main.cc (read the whole file first)

The flat path is everything under `#ifndef DLL_MODE`:

1. `main_entry()` — DELETE the entire function (the `#ifndef DLL_MODE`
   block from `EXTERN_C VOID main_entry(PVOID base_addr)` through its closing
   brace), including the pdata-registration block, the self-stomp
   `module_stomp_init` invocation, and the cleanup NOTE comment.
2. Make DLL mode unconditional:
   - `_agent_thread` loses its `#ifdef DLL_MODE` guard.
   - `DllMain` loses `#ifdef DLL_MODE / #else /
     __attribute__((section(".text$A"))) / #endif` — the extern "C" block
     becomes unconditional.
   - Inside `DllMain`, `#ifdef DLL_MODE` nested guards (the CreateThread
     branch) become unconditional code.
   - Every `#ifdef DLL_MODE ... #else <flat alternative> #endif` in the
     file: keep the DLL side, delete the flat side, keep guards ONLY where
     they gate something other than flat-vs-dll (grep each occurrence and
     classify — there are ~15; list them in your report).
   - Line ~87: `EXTERN_C PVOID __Instance = NULL;` — DELETE (flat instance
     pointer; DLL mode uses g_DllInstance).
   - `EMERALDSTRIKE_INSTANCE` macro uses (if any remain in main.cc after
     main_entry deletion) — replace with `&g_DllInstance`.
3. `agent_init(inst, hDll)` in DLL flow: today main_entry computed
   `inst->Base.Length` from `__InstanceStorage` math. In DLL mode
   `Base.Buffer/Length` must describe the mapped image: in `agent_init`
   (DLL path), set `inst->Base.Buffer = (PVOID)hDll;` and
   `inst->Base.Length = OptionalHeader.SizeOfImage` parsed from the PE
   headers at hDll (DOS e_lfanew -> NT headers -> FileHeader/OptionalHeader).
   Find where DLL-mode agent_init currently sets Base and fix it there.
   READ how `Base.Length` is consumed (grep `Base.Length` across src/) and
   confirm SizeOfImage satisfies each consumer (sleep mask region sizing,
   ekko, exit cleanup) — report your findings per consumer.
4. `include/common.h`:
   - DELETE the `INSTANCE_STORAGE_SIZE` define + static_assert block +
     `EXTERN_C ULONG __Instance_offset;` + `EXTERN_C PVOID __Instance;` +
     `EMERALDSTRIKE_INSTANCE` macro (lines ~493-509) and the storage-budget
     comment block.
   - Check for `_get_instance` extern declarations in common.h — delete if
     present.
   - Grep `include/` for other references to `__Instance`,
     `EMERALDSTRIKE_INSTANCE`, `INSTANCE_STORAGE_SIZE`, `_get_instance` —
     fix header-level references ONLY if the file is in your ownership list
     (common.h, main.cc); otherwise report.
5. Self-stomp retirement: `module_stomp_init` was called ONLY from
   main_entry (verify: `grep -rn "module_stomp_init" src/` — expect only
   module_stomp.cc/h definitions + the deleted main.cc call). After main_entry
   is gone:
   - In module_stomp.cc/h: keep everything used by injection-side overload
     and module_shift (ms_find_section, sacrifice loading, VEH) — those
     callers stay. DELETE only functions that are provably dead now (call
     grep must show zero remaining callers). If `module_stomp_init` becomes
     dead, delete it and its header prototype. `bEntryPatched` in main.cc
     ~1353 cleanup block: classify — if it only ever gets set on the
     self-stomp transfer path, that cleanup block retires too; verify with
     grep before deleting anything and report the evidence.
6. `resolve_apis` and everything else stays.
7. `TRACE`/`DBG` paths that reference base_addr/blob semantics stay harmless
   — leave them, but do not add new flat references.

## Step 3 — downstream grep audit (report, mostly no edits)

Run and include results in your report:
```
grep -rn "DLL_MODE" agent_code/src agent_code/include
grep -rn "__Instance\|EMERALDSTRIKE_INSTANCE\|INSTANCE_STORAGE_SIZE\|_get_instance" agent_code/src agent_code/include
grep -rn "entry.x64\|entry.x86\|linker.ld\|linker_probe" agent_code --include=*.cc --include=*.h --include=Makefile
grep -rn "text\$A\|text\$B\|text\$C" agent_code/src agent_code/include
```
Every remaining `DLL_MODE` after your edit should be either deleted (flat
side gone, guard removed entirely) or justified in the report. `.text$A/$B`
section attributes in main.cc (the `__attribute__((section(".text$A")))` on
flat DllMain) disappear with step 2. ghost_spoof section attributes in its
own asm stay.

## Constraints

- The DLL build (`make dll-x64`) must remain semantically identical where
  possible: same flags, same sources list. The SRC wildcard currently
  includes `src/asm` nasm products and all src/*.cc — your Makefile edit must
  not accidentally exclude sources.
- Do not delete `src/evasion/module_shift.cc`, `module_stomp.cc`, or any
  command file.
- No new features. No refactors beyond deletion of flat machinery.

## Verification before reporting done

1. `grep -c "DLL_MODE"` in main.cc = 0 (or every remaining occurrence
   justified).
2. `grep -rn "main_entry" agent_code/src` = 0 hits.
3. `grep -rn "__Instance" agent_code/src agent_code/include` = 0 hits
   (except your report notes).
4. Makefile: `make -n dll-x64` (if make exists on this host; else
   `make -n` dry parse) — reports no missing-file errors for entry asm /
   linker.ld.
5. Report: per-file deletion/addition stats, the DLL_MODE occurrence
   classification table, Base.Length consumer findings, module_stomp dead
   code evidence, out-of-ownership references found. Do NOT claim
   compilation — the parent gates that in the build container.
