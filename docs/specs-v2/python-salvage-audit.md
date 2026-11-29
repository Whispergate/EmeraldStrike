# EmeraldStrike v2 — Python Salvage Audit (per-file verdicts)

Audited read-only: `translator/translator.py`, all `emeraldstrike/agent_functions/*.py`,
`emeraldstrike/__init__.py`, `main.py`, `Dockerfile`, `requirements.txt`, `rabbitmq_config.json`,
plus `browser_scripts/` + `bof_files/` inventories. Agent-side facts recovered from git history
(`4960140^`) where noted. Checklist baseline: mythic_container **0.6.16** (PyPI latest at audit
time; `PayloadType` in `mythic_container/PayloadBuilder.py:678+` has `agent_type: AgentType =
AgentType.Agent` default and `semver: str = ""`; there is **no `build_metadata` attribute in
0.6.16** — that checklist item is N/A).

## Global findings (apply across files)

- **Every command class has `version`, `cmd`, `needs_admin`, `author`, `attackmapping`,
  `argument_class`, `attributes=CommandAttributes(builtin=False, supported_os=[SupportedOS.Windows])`.**
  No bare `required=` on any `CommandParameter` — all `required=` occurrences are inside
  `ParameterGroupInfo(...)` blocks (verified by grep). v4-clean.
- **No `MythicCommandBase.`-prefixed names** except `screenshot.py:29–30`
  (`MythicCommandBase.PTTaskMessageAllData`), which still resolves via the star import — cosmetic.
- **BOF argument packing is LITTLE-ENDIAN today** in `bof_utils.py:44–52` and
  `inline_execute.py:65–84` (`struct.pack("<I"/"<H", ...)`). v2 adopts CS big-endian BOF args ⇒
  **both files are P3 repack items.** No other file packs BOF args.
- **Filename shadowing:** `exit.py` shadows the `site` builtin `exit`. The package
  `emeraldstrike/__init__.py:12–17` glob-imports every `agent_functions/*.py` module and splats
  its members into globals, so the rename must happen before P1 (rename file + class import in
  `agent_functions/__init__.py:9`).
- **Import-fatality:** `emeraldstrike/__init__.py` glob-imports all modules, including
  `builder.py`, which does `import esbuild` (builder.py:24–25) from the **deleted**
  `emeraldstrike/agent_code/` tree (removed in commit `4960140`). The whole container fails to
  start until builder.py is re-pointed. **This is the #1 P1 blocker.**

## Per-file verdicts

### Helpers and build

| File | Verdict | Details |
|---|---|---|
| `translator/translator.py` | **KEEP** (wire contract) + PATCH | v4 pattern correct: subclasses `TranslationContainer` from `mythic_container.TranslationBase` with `name`/`description`/`author` class attrs (translator.py:326–329), implements `generate_keys`/`translate_to_c2_format`/`translate_from_c2_format`; gRPC plumbing is mythic_container's (main.py:5). No EKE/staging (generate_keys returns empty keys, :331–337). Patches: (a) duplicate `"argue"` key (:153 vs :192); (b) `TLV_TYPE_DELEGATES`/`FILEID`/`FILEDATA`/`STATUS` defined but unhandled — decide implement-or-remove for 0x1B; (c) `tasking_size: 10` hardcoded (:476) — comment says -1 returns the full queue; (d) hardcoded `/Mythic/file_id_map.json` path (:37) shared by screenshot.py — fine in-container, document it; (e) 10 fallback-packed commands rely on dict-ordered string packing (:319–323); (f) link.py:48–49 claims the translator extracts host+pipename from `connection_info` — no such code exists (UNKNOWN/gap). |
| `bof_utils.py` | **PATCH** | Correct BOF-redirect core (bof_tasking → inline_execute, bof_utils.py:17–65). Fixes: (1) **repack to big-endian** in P3 (:44–52); (2) module-level `from mythic_container.MythicCommandBase import *` (:4) — helper should not import mythic_container at module level per checklist; only `ParameterType`/`PTTaskCreateTaskingMessageResponse` needed — import them lazily or from `mythic_container.MythicCommandBase` inside functions. |
| `bof_cna.py` | **KEEP** | Pure stdlib (`re` only), no mythic_container import, no endianness. Verdict caveat: **currently dead code** — no file imports it (grep: 0 importers), and its docstring claims "register_bof can persist a schema next to the .o file" (bof_cna.py:6–8), but `register_bof.py:50–96` registers only the `.o` (no .cna parse, no `.json` schema write). UNKNOWN intended consumer (forge? future register_bof rewrite). Keep for v2 BOF UX; wire the schema persistence or drop it. |
| `builder.py` | **PATCH (major)** — see inventory below | Class attrs OK for 0.6.16: `name`, `semver="2.3.0"` (:56), `mythic_encrypts=True` (:54), `translation_container="EmeraldStrikeTranslator"` (:55), `c2_profiles` (:53), `agent_type` default Agent (fine), `build_metadata` N/A (not in 0.6.16). BuildParameter `required=False` at :107/:227 is the BuildParameter field — correct usage, not a v1-ism. **Patches:** `sys.path.insert` + `import esbuild` (:24–25) points at the deleted `emeraldstrike/agent_code/` — fatal at container boot; `_wrap_shellcode_in_dll_stub` (:1230–1258) is unreferenced dead code; per-build OBF defines (:498–504) duplicate what esbuild.Config owns (`obf_xk/xm/salt`, recovered esbuild.py) — pick one owner. |

### builder.py — exact inventory of what it needs from the NEW tree

Recovered from the deleted tree (`git:4960140^:.../emeraldstrike/agent_code/`), i.e. what P1 must
re-provide (or builder.py must be rewritten against):

1. **`esbuild.py` API** (module at `<new-tree>/esbuild.py`, importable without mythic_container):
   - `Config(BaseModel)` fields (recovered esbuild.py:103–143): `uuid` (36-char str),
     `aes_key` (exactly 32 bytes), `host`, `port`, `use_ssl`, `headers: list[str]`, `user_agent`,
     `get_uri`, `post_uri`, `query_param`, `proxy_host/port/user/pass`, `smb_pipename`,
     `azure_endpoint/azure_container/azure_sas`, `interval_s`, `jitter_pct`, `killdate`,
     **`pre_sleep`** (guardrails delay seconds before first C2 contact), `transport`
     (Literal http/smb/azure_blob), `commands: list[str]` (lowercase), `injection_technique`
     (crt/apc/section/cascade/custom), `sleep_mask` (none/default/ekko/udrl),
     `evasion: EvasionFlags`, `debug`, `obf_xk/obf_xm/obf_salt` (Optional[int], None ⇒ randomize),
     `loader_type` (reflective/udrl-vs), `sleepmask_coff_define`, `clr_bootstrap_define`,
     `bof_bootstrap_define`.
   - `EvasionFlags` fields (recovered esbuild.py:70–101): `amsi, etw, cleanup`,
     **guardrails: `guardrail_pre_sleep, guardrail_computational_delay, guardrail_anti_debug,
     guardrail_domain_joined, guardrail_anti_sandbox, guardrail_anti_emulation`**,
     `hellshall, indirect_syscalls, callstack_spoof, module_stomp, module_shift (accepted,
     ignored), beacon_gate, fork_and_run, stomppe, obfuscate, userwx, smartinject,
     hash_resolution (dynamic/static), http_library (wininet/winhttp), spoof_mode
     (none/wmi/rpc/custom), spoof_module, module_overload`.
   - Functions: `render_config(cfg) -> str` (jinja2 + `templates/config.h.j2`),
     `assemble_rdi(bootstrap, dll) -> bytes` (`bootstrap ‖ 16-byte descriptor ‖ XOR(dll)`;
     `RDI_DESCRIPTOR_SIZE=16`, magic 0x53524449 "IDRS", version 1 — recovered :36–42, :355+),
     `build_wrapper_c(shellcode, output_type) -> str` (zero-RWX PE wrapper source; used by
     `_wrap_in_pe` builder.py:786), `config_bytes(cfg)`.
   - Builder.py callsites: :474 (`esbuild.render_config(cfg)`), :595 (`esbuild.assemble_rdi`),
     :598 (`esbuild.RDI_DESCRIPTOR_SIZE`), :680–736 (`esbuild.Config(...)` full field map incl.
     `pre_sleep` :701 and all six guardrail flags :724–729), :786 (`esbuild.build_wrapper_c`).
2. **Templates:** `templates/config.h.j2` next to esbuild.py (renderer resolves
   `<dir>/templates`, recovered esbuild.py:29); output written to `<tree>/include/config.h`
   (builder.py:398, :476–477).
3. **Makefile targets:** `make dll-x64` (and `dll-x86`) producing
   `bin/emeraldstrike.<arch>.dll` (builder.py:490, :508–515, :541, :579); agent expects
   `DEFINES=` injection incl. `-DOBF_XK/XM/SALT` (:501–510) and `-DDEBUG` (:510).
4. **RDI bootstrap sources:** `src/loader/rdi_main.cc` + `src/loader/rdi_entry.asm`
   (win64 nasm) + `scripts/linker_rdi.ld`, entry `_rdi_entry`, image base 0, `.text` objcopy
   extraction (builder.py:830–942). x64-only (builder.py:421–425, :840–842).
5. **Fork-and-run bootstraps:** `src/evasion/clr_bootstrap.cc` (entry
   `clr_entry`/`_clr_entry`, builder.py:944–1011) and `src/evasion/bof_bootstrap.cc`
   (entry `bof_entry`/`_bof_entry`, builder.py:1013–1078); both compiled clang
   `-target x86_64/i686-w64-mingw32` with `-nostdlib -mno-sse -fpack-struct=8 -masm=intel`,
   `.text` objcopy → PIC bytes, embedded as `CLR_BOOTSTRAP_BYTES`/`BOF_BOOTSTRAP_BYTES`
   hex defines (:442–465).
6. **Sleepmask COFF (udrl mode):** kit `mask/` dir built via `make all|debug`, expect
   `mask/dist/*.<arch>.o` (builder.py:1134–1169), embedded as `SLEEPMASK_COFF[]` +
   `SLEEPMASK_COFF_SIZE` (:430–436). UDRL kit loader: `loader/` built via `make <arch>`,
   `bin/*.<arch>.bin`, concatenated `loader_sc + dll`, page-padded, egg `AB CD EF AB CD EF`
   (builder.py:1171–1228).
7. **PE wrap:** mingw `x86_64-w64-mingw32-gcc` / `i686-w64-mingw32-gcc` (Dockerfile already
   installs mingw-w64); exe = import-free `-nostdlib -e mainCRTStartup`, dll = `-lkernel32 -shared`
   (builder.py:775–828).

### Command files (82; agent_functions holds 86 .py total: 82 commands + __init__ + bof_utils + bof_cna + builder)

**KEEP, v4-clean, no changes required (71 of 82):**
`arp, blockdlls, cat, cd, clipboard, config, cp, curl, dcomexec, defender, dns, domaininfo,
download, drivers, env, execute, find, getprivs, getuid, grep, inject, jobkill, jobs, kill,
localgroup, ls, make_token, mkdir, mv, netstat, ping, portscan, powershell_import, ppid,
procinfo, ps, psexec, psexec_psh, psgrep, pwd, quser, register_assembly, rev2self, rm, route,
rportfwd, run, runu, services, share, sleep, socks, software, spawn, spawnas, spooftest,
stat, steal_token, tasks, timestomp, token_store, tree, uac, unlink, upload, uptime, wget,
whoami, windowlist, winrm, wmiexec` (bucket math verified programmatically: 71 clean + 3 must-patch
+ 5 cosmetic + 3 keep-with-notes = 82).

**KEEP with fix-verification (the recent fixes survived):**
- `execute_assembly.py` — **v1** (:105). Fixes present: broad FileSearch + `LimitByCallback=False`
  (:126–130), client-side exact match (:152), recency-preferring `max(..., key=_file_recency_key)`
  (:158, helper :5–14). Schema fallback note: none — has proper `_CMD_SCHEMAS` row.
- `inline_execute.py` — **v5** (:264). Fixes present: broad FileSearch (:313–317), exact-name BOF
  match (:339–344), `<bof>.json` schema auto-format (:361–373), `coff_arguments` TypedArray folding
  through `_normalize_coff_entry`/`_bof_pack` (:396–416, :105–136), bof_entrypoint loud-fail
  (:300–308), COFF machine-magic validation (:274–288, :18). **PATCH (P3): `_bof_pack` packs
  little-endian (:65, :68, :71, :76, :84) — repack to big-endian.**

**KEEP with small PATCHes (cosmetic/optional):**
- `exit.py` — **rename file** (shadows builtin `exit`; package __init__ glob-imports it,
  `emeraldstrike/__init__.py:12–17`); update import at `agent_functions/__init__.py:9`. v2
  semantics documented (thread/process, :13, :28).
- `shell.py` (`command` param lacks `parameter_group_info`, :8–12), `link.py`
  (`connection_info`, :8–13), `spawnto_x64.py`/`spawnto_x86.py` (`application`, :8–14),
  `argue.py` (`action`, :9–15), `exit.py` (`method`, :8–15) — add group info for UI
  consistency; not blocking.
- `screenshot.py` — blocking `time.sleep(1)`×10 poll in process_response (:51–60) blocks the
  container's async loop (should be `await asyncio.sleep`); depends on translator's
  `/Mythic/file_id_map.json` side channel (:42–58). PATCH in P2.
- `powerpick.py` — `get_imported_script` FileSearch uses the `Filename="psimport_active.ps1"`
  filter (:16–19) that inline_execute's fix comments call untrustworthy for exact matching
  (inline_execute.py:278–281); acceptable here because the name is unique and this container
  creates it (powershell_import.py:101–107), but note it.
- `bof_utils.py`, `bof_cna.py`, `builder.py`, `translator.py` — see tables above.

**No command file is a REBUILD** — the v4 scaffolding is uniform (all 82 command classes carry
`version`, `cmd`, correct attributes; BOF redirects all use relative imports
`from .bof_utils import bof_tasking` — verified in all 11 redirect files, e.g. env.py:3,
psgrep.py:3, dns.py:3).

### Container plumbing

| File | Verdict | Details |
|---|---|---|
| `main.py` | **KEEP** | Standard v4: `import mythic_container` + package glob-import + `start_and_run_forever()` (main.py:1–5). |
| `emeraldstrike/__init__.py` | **KEEP (fragile)** | Glob-imports all agent_functions modules (:10–17) — this is what turns builder.py's dead `import esbuild` into a total container-boot failure. Consider explicit imports or a guarded builder import. |
| `agent_functions/__init__.py` | **KEEP** | Explicit 24 imports (:1–24); redundant with the glob but harmless. |
| `requirements.txt` | **PATCH** | `mythic_container` **unpinned** (:1) — pin it (PyPI line: 0.6.16 latest; 0.5.x/0.4.x older). Also `pefile` (:2) — no Python file in scope imports it; verify or drop. `jinja2`/`pydantic` (:3–4, added in commit bffb1cc) required by the esbuild renderer — keep. |
| `Dockerfile` | **PATCH** | Base `itsafeaturemythic/mythic_python_dotnet:latest` (:1) — unpinned tag; the dotnet runtime is unused by the C++ build path (CLR hosting is agent-side). Bullseye archive.debian.org workaround (:4–9) needed until the base is refreshed. Toolchain already correct for the new tree: clang, nasm, mingw-w64 (x86-64 + i686), binutils, make, ccache (:16–18). **Dead line:** `mkdir -p emeraldstrike/agent_code/bin/obj` (:31) references the deleted tree — remove/re-point. |
| `rabbitmq_config.json` | **PATCH** | Hardcoded lab infra: `10.5.99.6` host + RabbitMQ password in plaintext (:2–4). Move to env/compose secrets before any shared-disk use. |

### Inventory (names + count)

- `browser_scripts/` — **40 files**, all `.js` (arp.js … windowlist.js; full list on disk).
- `bof_files/` — **11 BOFs**, all x64 `.o`: `es_arp, es_clipdump, es_env, es_ldapsearch,
  es_netlocalgroup, es_nslookup, es_pslist_handles, es_routeprint, es_sc_enum, es_uptime,
  es_windowlist`. Every one is consumed by exactly one BOF-replaced command (matches
  builder.py `_BOF_REPLACED`, builder.py:406–411). Note `dns`→es_nslookup, `domaininfo`→
  es_ldapsearch, `psgrep`→es_pslist_handles.
- `tests/` (out of scope but noted): `test_esbuild.py` is orphaned (esbuild.py deleted with
  agent_code) and will fail collection; `mock_mythic_server.py`, `test_azure_blob_transport.py`,
  `test_fork_and_run.py`, `test_hellshall_ekko.py`, `test_module_shifting.py`,
  `test_parity_audit.py` reference the deleted tree too — schedule deletion/repoint in P1.

## Prioritized PATCH list (must land before P1 builds)

1. **builder.py esbuild import (fatal):** re-point `sys.path.insert`/`import esbuild`
   (builder.py:24–25) at the new tree (or vendor esbuild.py beside builder.py). Until then the
   entire container fails to boot via `emeraldstrike/__init__.py` glob import.
2. **Dockerfile:** remove dead `mkdir -p emeraldstrike/agent_code/bin/obj` (:31); decide base
   image (pin tag; drop the python_dotnet base for a plain python one if dotnet stays unused).
3. **requirements.txt:** pin `mythic_container` (≥0.6.16 or ==0.6.16); verify `pefile`.
4. **exit.py rename** (builtin shadow; update `agent_functions/__init__.py:9`).
5. **Wire schemas for fallback-packed commands:** add explicit `_CMD_SCHEMAS` rows (or drop the
   commands) for `link, unlink, dcomexec, winrm, wmiexec, psexec, psexec_psh, runu, spawnas,
   jobkill` — today they ride dict-ordered string packing (translator.py:319–323); `link`'s
   promised host+pipename extraction does not exist (link.py:48–49 vs translator.py).
6. **Decide `TLV_DELEGATES` (0x1B):** implement in translator or remove the delegate action bytes
   (0x05/0x06/0x07) from the v2 agent — currently the v1 translator silently drops them.
7. (P3) **Big-endian BOF args:** repack `_bof_pack` (inline_execute.py:47–89) and
   `bof_tasking` (bof_utils.py:40–52) to CS big-endian; drop the module-level
   mythic_container import in bof_utils.py:4.
8. (P2) **screenshot.py async sleep** (:51–60) + document/encapsulate the
   `/Mythic/file_id_map.json` side channel shared with translator.py:37.
9. (P2) **bof_cna.py wiring:** register_bof.py does not persist `.cna`-derived schemas despite
   bof_cna.py:6–8 claiming so — wire it or delete the module.
10. (hygiene) duplicate `"argue"` key (translator.py:153/:192); `tasking_size` decision
    (translator.py:476); rabbitmq_config.json secrets (:2–4); dead `_wrap_shellcode_in_dll_stub`
    (builder.py:1230); orphaned tests referencing the deleted tree.

## Salvage verdict summary

| Layer | Files | KEEP | PATCH | REBUILD |
|---|---|---|---|---|
| translator | 1 | 1 (contract of record) | 1 (same file — small fixes) | 0 |
| helpers | 2 | 1 (bof_cna) | 1 (bof_utils: endianness + import) | 0 |
| builder | 1 | 0 | 1 (major: esbuild re-point) | 0 |
| command files | 82 | 79 (71 clean + 5 cosmetic + 3 w/ notes) | 3 (exit rename, screenshot async, inline_execute P3 endianness) | 0 |
| plumbing | 4 (+pkg __init__ ×2) | 3 | 2 (requirements pin, Dockerfile) + rabbitmq secrets | 0 |

\* exit.py rename is mechanical; content is KEEP. No file warrants REBUILD — the v4 scaffolding
is uniform and the recent execute_assembly/inline_execute fixes are intact.
