# Workstream A — RDI Reflective Bootstrap (new stage-0 loader)

Repo: D:\CyberSecurity\SharedDisk\MALDEV\Mythic Development\Agents\EmeraldStrike
Branch: rdll-rearchitecture. Work in the tree; commit nothing (parent commits).

## Mission

Write the position-independent stage-0 "reflective loader" that becomes the
front of every default EmeraldStrike payload. It manually maps the agent PE
DLL with correct section permissions and enters it through the existing
DllMain protocol. After this lands, ANY stock loader works:
`VirtualAlloc(RWX)+memcpy+jump`, `RW+memcpy+RX-flip+jump`, injection runners,
etc. The bootstrap never writes to its own pages — it only reads itself and
writes to a fresh allocation IT creates.

## File ownership — create ONLY these files

- `Payload_Type/emeraldstrike/emeraldstrike/agent_code/src/loader/rdi_entry.asm`
- `Payload_Type/emeraldstrike/emeraldstrike/agent_code/src/loader/rdi_main.cc`
- `Payload_Type/emeraldstrike/emeraldstrike/agent_code/scripts/linker_rdi.ld`

DO NOT touch any other file. Not the Makefile, not builder.py, not main.cc.
The builder wiring is done by a sibling workstream against the contract below.
If a fact you need (e.g. a struct layout) lives in another file, READ it —
do not modify it. `include/beacon.h` contains the CS 4.13 `USER_DATA` /
`ALLOCATED_MEMORY` structs you must copy VERBATIM (read them first).

## Stage-0 blob contract (frozen — builder side implements the same)

Final payload layout: `[bootstrap.bin][16-byte descriptor][XOR-encrypted DLL]`

Descriptor, immediately after the bootstrap's last byte (all little-endian):

```
+0  u32 magic     = 0x53524449   ; bytes 'I','D','R','S' in memory
+4  u32 dll_size                ; length of the encrypted DLL byte stream
+8  u8  xor_key                 ; per-build random 1..255
+9  u8  version   = 1
+10 u16 flags     = 0
```

The bootstrap locates the descriptor via a link-time symbol `_rdi_stage_end`
whose address (link VMA, image base 0) equals its offset from the blob start.
Entry point of the blob is offset 0, symbol `_rdi_entry` (nasm x64, win64).

## linker_rdi.ld

One flat output section, code only, entry stub first:

```
SECTIONS
{
    .text :
    {
        *(.text$A);        /* rdi_entry */
        *(.text$B);        /* rdi_main helper ordering if needed */
        *(.text*);
        *(.rodata*);
        *(.rdata*);
        . = ALIGN(16);
        _rdi_stage_end = .;
    }
}
```

No `.data`, no `.bss` may exist in the output. The bootstrap keeps ALL
mutable state on the stack. If the compiler tries to emit `.data`, you have a
writable static — find it and remove it. `objcopy --dump-section .text=` must
dump the whole program.

## rdi_entry.asm (x64, nasm -f win64, DEFAULT REL)

```
section .text$A
global _rdi_entry
extern rdi_main

_rdi_entry:
    push    rsi
    push    rdi
    push    rbx
    push    rbp
    push    r15
    sub     rsp, 0x28          ; shadow space + alignment
    call    _rip_tag
_rip_tag:
    pop     rbx                ; rbx = runtime base of the blob
    sub     rbx, (_rip_tag - _rdi_entry)
    mov     rcx, rbx           ; arg0 = base
    call    rdi_main
    add     rsp, 0x28
    pop     r15
    pop     rbp
    pop     rbx
    pop     rdi
    pop     rsi
    ret
```

`rdi_main` never returns in practice (DLL_BEACON_START blocks in agent_main);
if it does return, `ret` back to the loader is correct behavior.

## rdi_main.cc — algorithm (implement exactly, in this order)

Compile style: same family as `src/evasion/clr_bootstrap.cc` — self-contained
PIC C++, no CRT, no imports, all strings stack-local via the `xstr(var, "s")`
pattern from `include/stackstr.h` (READ it; copy the macro into rdi_main.cc —
do NOT #include agent headers that pull in INSTANCE machinery). Hand-declared
typedefs only; no windows.h.

1. **Parse descriptor**: `desc = base + (u32)&_rdi_stage_end` — take the
   address of the extern symbol `_rdi_stage_end` (declared
   `extern "C" unsigned char _rdi_stage_end[];` its link VMA equals its
   offset). Validate `magic == 0x53524449`, `version == 1`, `dll_size > 0x400`.
   Bail (return) on mismatch — silent exit, no crash.

2. **Resolve kernel32**: PEB walk. Copy the exact proven pattern from
   `builder.py::_wrap_in_pe`'s import-free resolver (PEB -> Ldr ->
   InMemoryOrderModuleList -> match module name by djb2-wide hash, folded
   case). BaseDllName at entry+0x58/Buffer+0x60, DllBase at +0x30, links at
   +0x10, list head at ldr+0x20, entry = link-0x10. Inline it; don't share
   code with other files.

3. **Resolve by hash** (djb2, key 5381, over the name string):
   - `VirtualAlloc`, `VirtualProtect` from kernel32
   - `LoadLibraryA`, `GetProcAddress` from kernel32 (for imports step)
   - `RtlAddFunctionTable` from ntdll (second PEB-list entry; optional —
     continue without it if not found)
   Hash the names at runtime from stack strings (xstr + a djb2 loop) — the
   bootstrap must contain no plaintext API names. Do NOT hardcode djb2
   values; compute them (keeps the spec honest and reviewable).

4. **Parse the PE** at `desc + 16` (still encrypted — parse headers by
   reading; headers are NOT encrypted? The DLL is XOR-encrypted INCLUDING
   headers; you need e_lfanew etc. Simplest correct approach: decrypt
   headers into a stack buffer first: copy first 0x400 bytes XOR'd into a
   `unsigned char hdr[0x400]` stack array, parse DOS+NT+section headers from
   there.) Extract: `SizeOfImage`, `SizeOfHeaders`, `ImageBase`,
   section count, section table (copy the section header array to a stack
   buffer, max 16 sections), DataDirectory[5] (Basereloc RVA/size),
   DataDirectory[1] (Import RVA/size), DataDirectory[3] (Exception RVA/size).

5. **Allocate**: `mem = VirtualAlloc(NULL, SizeOfImage, MEM_RESERVE|MEM_COMMIT
   (0x3000), PAGE_READWRITE (0x04))`. Bail if NULL.

6. **Map headers**: copy `SizeOfHeaders` bytes from DLL source (desc+16),
   XOR-decrypting per byte, into `mem`.

7. **Map sections**: for each section with `PointerToRawData != 0`, copy
   `min(VirtualSize, SizeOfRawData)` bytes XOR-decrypting per byte, to
   `mem + VirtualAddress`. Cap sections at 16; ignore more.

8. **Imports** (DataDirectory[1]): if the import descriptor RVA is non-zero,
   walk it generically: for each thunk, resolve the DLL by trying the PEB
   loaded-module list by hash first, else `LoadLibraryA(stackstring)`;
   resolve each function via your export-dir walker using
   `GetProcAddress` ONLY as a fallback — primary path is your own
   export-directory hash walk (GetProcAddress on a hash-built name is
   impossible; you have the NAME from the thunk table, so build a stack
   buffer for it and use GetProcAddress — that is fine, names are transient
   on stack). Write resolved pointers into the IAT slot in the mapped image.
   The agent DLL is built -nostdlib and should have an empty import table —
   this loop must simply no-op then. Keep it anyway (defense in depth).

9. **Relocations** (DataDirectory[5]): `delta = mem - ImageBase`. Walk
   IMAGE_BASE_RELOCATION blocks: `PageRVA`, `BlockSize`; entries are u16
   `type<<12 | offset`. Apply type 10 (IMAGE_REL_BASED_DIR64, x64):
   `*(u64*)(mem + PageRVA + offset) += delta`. Skip type 0 (ABSOLUTE pad).
   Ignore other types.

10. **Permissions**: walk the section headers:
    - `MEM_EXECUTE|MEM_READ` (0x20000000|0x40000000) -> PAGE_EXECUTE_READ (0x20)
    - `MEM_EXECUTE|MEM_READ|MEM_WRITE` -> PAGE_EXECUTE_READWRITE should NOT
      exist; if encountered, use PAGE_EXECUTE_READWRITE (0x40) anyway
    - `MEM_READ|MEM_WRITE` -> PAGE_READWRITE (0x04)
    - `MEM_READ` only -> PAGE_READONLY (0x02)
    - none -> PAGE_NOACCESS... do NOT protect; leave RW.
    Round each region start DOWN and size UP to 4096 alignment before
    calling VirtualProtect. Headers region [0, first section VA) stays RW.
    Handle `VirtualProtect` failure gracefully (continue — better a
    suboptimal permission map than a dead implant).

11. **Unwind table** (optional): if Exception directory RVA is non-zero and
    RtlAddFunctionTable resolved: call it with
    `(mem + exception_rva, count = size/12, (u64)mem)`.

12. **USER_DATA**: define the struct by copying VERBATIM from
    `include/beacon.h` — the `USER_DATA` struct and every nested struct it
    references (`ALLOCATED_MEMORY`, `ALLOCATED_MEMORY_SECTION`,
    `ALLOCATED_MEMORY_REGION`, purpose/label/method enums). Zero a stack
    `USER_DATA`, fill one section/region describing the image allocation:
    allocation method `METHOD_VIRTUALALLOC`, labels per section purpose you
    mapped (or `LABEL_USER_DEFINED` if unsure), size = SizeOfImage,
    base = mem. `allocatedMemory` points at your stack `ALLOCATED_MEMORY`.
    Read beacon.h carefully — field names and nesting come from there, not
    from this spec.

13. **DllMain call sequence** — the DLL entry symbol is `DllMain` (the DLL is
    linked with `-e DllMain`). Call through one resolved prototype
    `BOOL (WINAPI*)(HINSTANCE, DWORD, LPVOID)`:
    ```
    DllMain(mem, DLL_BEACON_USER_DATA /*0x0D*/, &user_data);
    DllMain(mem, DLL_PROCESS_ATTACH /*0x01*/, NULL);
    DllMain(mem, DLL_BEACON_START    /*0x04*/, NULL);   // blocks forever
    ```
    (The values 0x0D and 0x04 are confirmed against include/beacon.h and
    include/common.h — re-verify by grepping them; if the headers disagree
    with this spec, the HEADERS win and you must report the discrepancy.)

## Constraints (hard)

- Zero writable statics: no file-scope mutable variables anywhere. All state
  on the stack. `rdi_main`'s stack use must stay under 16KB (headers 0x400 +
  section table 16*40 + USER_DATA ~ few hundred bytes — fine).
- No `.data`/`.bss` in the linked output (verifiable: `objcopy -h` shows only
  .text after link).
- No plaintext strings: API names via stack strings XOR'd at rest. The xstr
  pattern from stackstr.h compiles the string obfuscated; use it verbatim.
- x64 only in v1. Guard nothing for x86 — this file is only compiled for
  x64 (builder decides).
- `rdi_main` must be `extern "C"`.

## Self-verification before reporting done

You cannot run Windows here. Verify instead:
1. Re-read your own file against EVERY numbered step above; state in your
   report which steps you verified line-by-line.
2. `grep -n "static .*=" rdi_main.cc` — must show zero mutable statics.
3. `grep -n "VirtualAlloc\|VirtualProtect\|LoadLibraryA\|GetProcAddress\|RtlAddFunctionTable"` —
   each occurrence must be either a typedef name, a hash-computed stack
   string, or a call through a resolved pointer — never a plaintext literal
   string argument.
4. Report: files created, LOC, any deviation from the spec with reason,
   any open question. Do NOT claim compilation — the parent gates that in
   the build container.
