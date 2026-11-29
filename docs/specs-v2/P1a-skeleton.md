# P1a Spec — Skeleton → First Callback (HTTP, core commands)

Status: **PASSED (2026-11-29)** — stock-LoadLibrary harness → encrypted
checkin → callback adoption → `shell whoami` → `post_response "user\n"`
with correct task_id. Implant needed only two compile-level fixes
(missing TLV constants 0x18/0x19, a `&resp_len` call-site slip); every
runtime failure during the gate was mock-harness drift (see
tests/mock_mythic_server.py fix commit). Next: P1b (SMB + injection
engine + shinject + migrate).

## Mission

Build the v2 implant skeleton from scratch as a normal x64 PE DLL
(mingw-w64 via clang, `-nostdlib`): DllMain CS-protocol entry, config
parse, TLV wire layer, dispatch, WinINet HTTP transport, EKE-less
mythic_encrypts checkin, get_tasking/post_response loop, and the core
commands. Gate: against the mock Mythic server
(tests/mock_mythic_server.py — survives from v1), the agent registers a
callback and `shell whoami` round-trips output.

## Hard constraints (frozen)

1. `-nostdlib`, no CRT (manually mapped DLLs never run CRT init).
   Utility layer (es_malloc/es_free/es_memcpy/es_strlen/es_strcpy/
   es_memset + AES-256-CBC + HMAC-SHA256 + base64) ports from
   v1-reference/src/{allocator? in common, crypto.cc} — behavior kept,
   PIC-era contortions dropped (globals in .data are fine now).
2. Wire format: EXACTLY per docs/specs-v2/wire-contract.md — TLV
   (type:1 + BE-u32 len + data), outer envelope base64(uuid36-raw +
   IV16|AES-CBC|HMAC(IV||ct)), framing, response magics, per-command
   schemas. NO deviation, byte-exact. When wire-contract.md and any
   other doc disagree, wire-contract.md wins.
3. Config blob = v1 layout (so the salvaged builder packing carries
   over unchanged). Exact layout below.
4. DllMain protocol: reason 0x0D (DLL_BEACON_USER_DATA, lpReserved =
   PUSER_DATA) → 1 (DLL_PROCESS_ATTACH) → 0x04 (DLL_BEACON_START,
   blocking agent_main). USER_DATA struct = the full CS shape from
   reference-notes/udrl-kit-contract.md §1.4 (version, SYSCALL_API*,
   custom[32], RTL_API*, ALLOCATED_MEMORY*) — v1-reference/include/
   beacon.h is the starting point; extend to the full shape (P2 kits
   depend on it).
5. Idle: SleepEx(interval + jitter, TRUE) — alertable, hookable.
6. Every string that would be a plaintext API/config literal in .rdata
   gets the XSTR/xstr stack-string treatment (port v1 include/stackstr.h
   + obf pattern; v1-reference has the proven macros).

## Config blob layout (v1, byte-exact; all ints BE)

```
[0:36]    uuid, NUL-padded
[36:68]   aes_key 32B (zero = mythic_encrypts at profile layer)
[68:72]   interval ms
[72:76]   jitter %
[76:80]   killdate (YYYYMMDD int, 0 = none)
[80:84]   pre_sleep seconds (guardrails delay)
http tail:
  str host; u32 port; u8 use_ssl; str user_agent; str get_uri;
  str post_uri; str query_param; u8 proxy_flag;
  if flag: str proxy_host; u32 proxy_port; str proxy_user; str proxy_pass
smb tail: str pipename
(str = BE u32 length + raw bytes, no NUL)
```

Renderer: agent_code/templates/config.h.j2 + package-level build/
{esbuild.py, build.py} — port from v1-reference/{esbuild.py, build.py,
templates/config.h.j2} (they were deleted with agent_code; v1-reference
holds the last state). builder.py's import surface stays identical.

## P1a file tree (all under Payload_Type/emeraldstrike/emeraldstrike/)

```
agent_code/
  include/  core.h types.h instance.h config.h beacon.h stackstr.h
            tlv.h parser.h package.h crypto.h commands.h winapi.h
  src/core/ main.cc config.cc dispatch.cc parser.cc package.cc
            crypto.cc utils.cc sleep.cc
  src/transport/ http.cc
  src/commands/ cmd_{shell,ls,cd,cat,upload,download,sleep,exit,
                       getuid,ps}.cc
  templates/config.h.j2
  Makefile          # dll-x64 only, -nostdlib, -e DllMain, relocs kept
build/  esbuild.py build.py   # package level, outside agent_code
```

## Core command wire schemas (from wire-contract.md — parse IN ORDER)

shell(command str) · ls(path str) · cd(path str) · cat(path str) ·
upload(remote_path str, file_data b64) · download(path str) ·
sleep(interval i32, jitter i32) · exit(method_int i32) · getuid() · ps()

Command behaviors: v1-reference/src/commands/cmd_*.cc is the
BEHAVIORAL reference (output formats must match so browser_scripts keep
working: ps emits the TSV the translator converts, download emits the
ESDL: single-chunk magic, etc.). Port the behavior, not the PIC
machinery. cmd_shell: keep the null-terminated wide-command path (the
c5bb5c3 fix). cmd_sleep: keep the 1s floor.

## Dispatch order (parent-authored contract)

1. PARENT authors include/*.h (all headers: types, instance, winapi
   table, tlv/parser/package/crypto signatures, beacon.h, config.h
   template) — the subagent contracts. DONE BEFORE DISPATCH.
2. W1 core-wire: src/core/{parser.cc, package.cc, crypto.cc, utils.cc}
   + tlv wire conformance. Reference: wire-contract.md + v1-reference.
3. W2 entry+loop: src/core/{main.cc, config.cc, dispatch.cc, sleep.cc}
   — DllMain, parse_config, agent_main loop, dispatch table.
4. W3 transport: src/transport/http.cc — WinINet client, POST checkin /
   get_tasking / post_response envelope handling, retry budget.
5. W4 commands: src/commands/*.cc per schemas above.
   W2–W4 run PARALLEL after W1 + parent headers land (they consume
   headers + W1 signatures; conflicts impossible — disjoint files).

## Verification (parent-gated, in the emeraldstrike build container)

make dll-x64 → link → docker-run mock server test → callback + shell
whoami round-trip → commit.
```
