# Workstream B — Shared Renderer + Reflective Builder Pipeline

Repo: D:\CyberSecurity\SharedDisk\MALDEV\Mythic Development\Agents\EmeraldStrike
Branch: rdll-rearchitecture. Work in the tree; commit nothing (parent commits).

## Mission

1. Replace Mythic `builder.py`'s `%PLACEHOLDER%` string-stamping with a shared
   jinja2+pydantic renderer, and add a standalone `build.py` CLI that uses the
   SAME renderer (operators build without Mythic — lower barrier to entry).
2. Make `loader_type=reflective` (RDI bootstrap + embedded DLL) the DEFAULT
   and remove the flat PIC `default` loader entirely.
3. The wrapped exe/dll outputs become zero-RWX (RW alloc, copy, RX flip).

## File ownership

CREATE:
- `Payload_Type/emeraldstrike/emeraldstrike/agent_code/templates/config.h.j2`
- `Payload_Type/emeraldstrike/emeraldstrike/agent_code/esbuild.py`
- `Payload_Type/emeraldstrike/emeraldstrike/agent_code/build.py`

MODIFY:
- `Payload_Type/emeraldstrike/emeraldstrike/agent_functions/builder.py`
- `Payload_Type/emeraldstrike/emeraldstrike/tests/` (only tests that assert
  builder/loader_type/config-stamping facts)

DO NOT TOUCH: `agent_code/src/**`, `agent_code/include/**`,
`agent_code/scripts/**`, `agent_code/Makefile`, `translator/**`, any
`agent_functions/*.py` command file. Those belong to sibling workstreams.

## Part 1 — esbuild.py (single source of truth for config + assembly)

Pydantic `Config` model, fields (all with sane defaults so partial CLI builds
work):

```
uuid: str                       # 36 chars, zero-padded by renderer
aes_key: bytes                  # exactly 32 bytes
host: str; port: int; use_ssl: bool
headers: list[str]             # raw header strings
post_uri: str
proxy_host: str; proxy_port: int; proxy_user: str; proxy_pass: str
smb_pipename: str               # SMB transport
azure_endpoint/container/sas: str   # Azure blob transport
interval_s: int = 10; jitter_pct: int = 23; killdate: int = 0
transport: Literal["http","smb","azure_blob"] = "http"
commands: list[str]            # lowercase cmd names to compile in
injection_technique: Literal["crt","apc","cascade","custom","hellshall"] = "apc"
sleep_mask: Literal["none","ekko","udrl"] = "none"
evasion: EvasionFlags          # pydantic model of booleans, one per knob:
                               # amsi, etw, cleanup, guardrails, hellshall,
                               # indirect_syscalls, callstack_spoof,
                               # module_stomp, module_shift, beacon_gate,
                               # fork_and_run
debug: bool = False
obf_xk: int|None; obf_xm: int|None; obf_salt: int|None   # None => randomize
sleeaskmask_coff / clr_bootstrap / bof_bootstrap bytes: passed through as
  pre-rendered define strings (the builder computes them; the CLI can too)
```

Functions (pure, no mythic imports — this module must import cleanly with
only `pydantic`, `jinja2`, `struct`, `secrets`):

- `COMMANDS: dict[str,str]` — registry of every command name -> its
  `INCLUDE_CMD_X` macro name. Build it by reading the current
  `agent_code/include/config.h` `INCLUDE_CMD_*` defines (READ the file; this
  becomes the single source of truth; config.h.j2 iterates this registry).
- `render_config(cfg: Config) -> str` — jinja2 Environment with
  `FileSystemLoader(templates_dir)`, template `config.h.j2`, returns the
  complete stamped config.h content. Semantics must match today's
  `_serialize_config` (READ it in builder.py — big-endian packing, uuid
  36-byte, host/port/ssl/headers, transport tail per profile). The config
  BYTES array is rendered as `0x..,` hex list exactly like today.
- `assemble_rdi(bootstrap: bytes, dll: bytes) -> bytes` — builds the stage-0
  blob per the frozen contract: `bootstrap || descriptor || xor(dll)`.
  Descriptor (little-endian): magic 0x53524449, u32 dll_size, u8 xor_key
  (random 1..255 per build), u8 version=1, u16 flags=0. `xor(dll)` =
  every byte XOR'd with the key. The bootstrap is used as-is (it must be
  compiled such that its last byte is exactly where the descriptor goes —
  that is the builder's linkage of `_rdi_stage_end`; you just concatenate).
- `build_wrapper_c(shellcode: bytes, ...) -> str` — the zero-RWX PE wrapper
  source generator, replacing `_wrap_in_pe`'s RWX variant (Part 4).

The renderer MUST keep T1-test compatibility: `render_config` output contains
one line per registered command, either `#define INCLUDE_CMD_X` or
`// #undef INCLUDE_CMD_X` — same shape as today so existing regex-based tests
keep working.

## Part 2 — templates/config.h.j2

Port `agent_code/include/config.h` to jinja2. Read it first; keep the same
file structure, includes, guards — replace:
- `%TRANSPORT_DEFINE%` -> `{{ transport_define }}`
- `%CONFIG_BYTES%` -> rendered byte array from cfg
- `%COMMAND_DEFINES%` -> `{% for cmd in commands %}` emit define/undef lines
  from the COMMANDS registry (all commands, selected vs not)
- `%EVASION_DEFINES%` -> `{{ evasion_defines }}` block built from cfg
- `%SLEEPMASK_COFF_DEFINE%` / `%CLR_BOOTSTRAP_DEFINE%` / `%BOF_BOOTSTRAP_DEFINE%`
  -> optional pre-rendered strings (empty default)

After your change, `include/config.h` in the repo stays AS-IS (do not modify
it — it is now dead to the build; the sibling workstream retires it). The
renderer always writes the rendered output to the COPIED build tree's
`include/config.h` (builder copies agent_code to a temp dir first — keep that
pattern).

## Part 3 — build.py standalone CLI (user's mandated pattern)

Follow this EXACT structure (FrogLdrReborn pattern — argparse + pydantic +
jinja2 Environment(FileSystemLoader)):

```python
import argparse
from pathlib import Path
from jinja2 import Environment, FileSystemLoader
from pydantic import BaseModel
from esbuild import Config, render_config, assemble_rdi   # same renderer

EXECUTION_METHODS: list[str] = ["CreateRemoteThread", "CreateFibre", "ApcQueue"]

def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="EmeraldStrike standalone builder")
    p.add_argument("-e", "--execution-method", default="CreateRemoteThread",
                   choices=EXECUTION_METHODS, help="Injection execution method")
    p.add_argument("--sleep-time", default=10000, type=int,
                   help="Initial sleep time in ms")
    p.add_argument("--host", required=True)
    p.add_argument("--port", type=int, default=80)
    p.add_argument("--uuid", required=True)
    p.add_argument("--aes-key", default=None,
                   help="base64 32-byte AESPSK; default zero-key (mythic_encrypts at profile)")
    p.add_argument("-c", "--commands", nargs="*", default=[...all...])
    p.add_argument("--transport", choices=["http","smb","azure_blob"], default="http")
    p.add_argument("--output", choices=["bin","exe","dll"], default="bin")
    p.add_argument("--debug", action="store_true")
    ...evasion toggles as flags...
    return p.parse_args()
```

Flow: build `Config` from args -> `render_config` -> write to
`include/config.h` (after backing up any existing one to config.h.bak and
restoring after build) -> run `make dll-x64 DEFINES="-DOBF_XK=.. ..."` via
subprocess -> compile the RDI bootstrap (same compile command as
`_build_clr_bootstrap` in builder.py, but for `src/loader/rdi_main.cc`:
clang -target x86_64-w64-mingw32, -Os -nostdlib -fno-exceptions
-fno-stack-protector -fno-asynchronous-unwind-tables -fpack-struct=8
-mno-sse -masm=intel -std=c++20, nasm -f win64 src/loader/rdi_entry.asm,
link both with `-Wl,-Tscripts/linker_rdi.ld,--image-base,0,-e,_rdi_entry,-s`
then `objcopy --dump-section .text=bootstrap.bin`) -> `assemble_rdi` -> emit
`emeraldstrike.bin` (or wrap exe/dll via Part 4). Print the output path and
SHA256. NEVER modify the tree's config.h permanently.

The execution-method/-e flag maps to the agent's injection_technique enum for
FUTURE injection methods (document the mapping in --help); today it stamps
nothing extra into the agent build beyond the technique define the builder
already supports. --sleep-time maps to interval_s.

## Part 4 — builder.py migration

In `build()`:
1. Replace the whole config-stamping block (lines ~349-427, the
   `%X%`.replace chain) with: construct `esbuild.Config` from the Mythic
   params (same data sources as today: `self.uuid`, `self.c2info`, commands,
   evasion params), call `esbuild.render_config(cfg)`, write to the copied
   tree's include/config.h. Keep the sleepmask COFF / CLR / BOF bootstrap
   builds EXACTLY as they are; pass their define strings through Config.
2. `loader_type` BuildParameter: `choices=["reflective", "udrl-vs"]`,
   `default="reflective"`, description updated. Remove the "default" raw-PIC
   option.
3. New build branch `reflective`:
   - make target `dll-x64`
   - read `bin/emeraldstrike.x64.dll`
   - NEW `_build_rdi_bootstrap(arch, dst_path)`: copy the exact pattern of
     `_build_clr_bootstrap` (READ it — clang subprocess, sysroot detection,
     objcopy .text dump, size sanity checks) but for `src/loader/rdi_main.cc`
     + `src/loader/rdi_entry.asm` (nasm -f win64) linked together with
     `-Wl,-Tscripts/linker_rdi.ld` `--image-base,0` `-e,_rdi_entry`
     `-nostdlib` then `objcopy --dump-section .text=`. Output
     `bin/emeraldstrike.rdi.x64.bin`. Guard: refuse a bootstrap smaller than
     256 bytes.
   - `resp.payload = esbuild.assemble_rdi(bootstrap_bytes, dll_bytes)`
   - for output_type exe/dll: `_wrap_in_pe(rdi_blob, ...)` — but with the NEW
     wrapper source (Part 4b).
4. Part 4b — zero-RWX wrapper: in `_wrap_in_pe`, change the minted loader
   stub: `VirtualAlloc(..., PAGE_READWRITE)` -> memcpy_ -> xor_decrypt_ ->
   `VirtualProtect(mem, size, PAGE_EXECUTE_READ (0x20), &old)` -> call `mem`.
   Delete the RWX comment/justification and the `exec_prot=0x40`. This is
   valid BECAUSE the RDI blob never writes its own pages (agent data lives
   in the mapped DLL image the bootstrap allocates separately). The x86
   reloc-offset machinery (`_x86_reloc_offsets`, probe bins, reloc_code in
   the wrapper) is DELETED — flat x86 PIC mode is retired.
5. Delete the flat `else` PIC branch (read .bin, probe relocs, etc.) and
   `is_dll` returning raw DLL stays (output_type=dll on reflective now means
   "wrap the RDI blob in a DLL", consistent with udrl-vs behavior — keep the
   current is_udrl/is_dll logic shape, applied to reflective).
6. Keep `udrl-vs` path 100% unchanged.
7. Evasion defines (`_build_evasion_defines`): remove now-dead defines only if
   a define maps to a retired feature (the sibling workstream will tell the
   parent; you do NOT remove evasion defines in this workstream — only
   loader_type choice, stamping, wrapping, and the reflective branch).

## Part 5 — tests

Update `Payload_Type/emeraldstrike/emeraldstrike/tests/`:
- Any test asserting `loader_type` choices/default -> expect
  ["reflective","udrl-vs"], default "reflective".
- Any test asserting `%TRANSPORT_DEFINE%` etc. in config.h -> now assert on
  `templates/config.h.j2` OR on esbuild.render_config output (better).
- Add `test_esbuild.py`: imports esbuild (no mythic deps), asserts:
  render_config produces all INCLUDE_CMD_ define/undef lines; assemble_rdi
  round-trips (magic at len(bootstrap), dll_size correct, XOR reverses to the
  original dll bytes); random keys differ across two calls.
- Run the suite: `cd Payload_Type/emeraldstrike/emeraldstrike && python -m
  pytest tests/ -q --rootdir=tests` (host Python; tests must not import
  mythic_container). Fix what your changes broke; do not fix unrelated
  pre-existing failures — report them instead. You may need `pip install
  pydantic jinja2` — try import first, they are usually present.

## Verification before reporting done

1. `python -c "import sys; sys.path.insert(0, '<agent_code dir>'); import
   esbuild; print(len(esbuild.COMMANDS))"` — prints the command count.
2. render_config smoke: construct a default Config, render, assert the
   string contains `INCLUDE_CMD_` defines and no `%` placeholders remain.
3. pytest suite passes (or pre-existing failures itemized).
4. Report: files changed with line counts, command registry size, pytest
   result, deviations, open questions. Do NOT claim a container build —
   the parent gates that.
