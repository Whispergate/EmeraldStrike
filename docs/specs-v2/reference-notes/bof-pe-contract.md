# BOF-PE + Classic BOF Contract — Reference Notes (v2)

Distilled from reference sources for the EmeraldStrike v2 agent (RDLL/UDRL-native, Mythic v4.0-first).
Every fact carries a source path. Items not verifiable in the sources are marked **UNKNOWN**.

Sources (all READ-ONLY, unmodified):
- `D:/CyberSecurity/SharedDisk/MALDEV/BOFs/BOF-PE/` (NetSPI BOF-PE reference design)
- `D:/CyberSecurity/SharedDisk/MALDEV/BOFs/bof-vs/` (Cobalt Strike bof-vs VS template)

---

## 1. BOF-PE FORMAT (what makes a PE a BOF-PE)

- A BOF-PE is a **fully linked, normal PE executable** (EXE, not COFF object file). It is executed from memory by the C2 agent's reflective loader or standalone via a compatibility DLL.
  - `BOF-PE/README.md` (whole doc; esp. "How would it work?")
- Entry contract: the BOF-PE **exports exactly one (or at least one) function** — conventionally `void go(const char* args, int len)` (`extern "C" __declspec(dllexport)`). The loader uses the **first export in the export table**, the name is not important.
  - `BOF-PE/c-pe/main.cpp` (L11–L15), `BOF-PE/cpp-pe/main.cpp` (L32), `BOF-PE/loader/main.cpp` (L88–L92: `exports().begin()->address()`), `BOF-PE/README.md` L138–L140
- Windows API imports are **standard imports** (`kernel32.lib`, `user32.lib`, ...) — no `KERNEL32$Foo` BOF-style mangling required.
  - `BOF-PE/README.md` L67–L74, `BOF-PE/tiny-pe/main.cpp` (L8–L10)
- Beacon API is imported via a normal import-table dependency on **`beacon.dll`** (linked against `beacon.lib`, produced by `beacon/CMakeLists.txt`). The DLL is *never loaded from disk* under C2; its imports are intercepted by the agent loader and wired to agent-internal callbacks.
  - `BOF-PE/README.md` L21–L24, `BOF-PE/beacon/CMakeLists.txt` (L2–L5), `BOF-PE/loader/mappedmodule.cpp` `ProcessImports` (L67–L106)
- `beacon.h` marks the API `__declspec(dllimport)` for BOF-PE consumers (`BEACON_IMPEX`, unless `BUILD_BEACON` is defined, which flips it to `dllexport` for building the compatibility DLL itself).
  - `BOF-PE/beacon/beacon.h` (L31–L35)
- **`.discard` / `.discard_data` sections**: the standalone `main()` (from `BEACON_MAIN`) and the arg-format string are placed in `.discard`/`.discard_data`. The C2 loader **skips these sections when mapping** (never copied into memory), so standalone-only code costs nothing under C2. Loader skips any section named `.discard` or with `PointerToRawData == 0`.
  - `BOF-PE/beacon/beacon.h` (L190–L214), `BOF-PE/loader/mappedmodule.cpp` (L424–L433)
- `BEACON_MAIN(fmt, entry)` macro: declares `main` inside `.discard`, stores `fmt` (the packed-args definition string, e.g. `"zs"`) in `.discard_data`, sets `__beacon_init_crt = false`, then calls `BeaconInvokeStandalone(argc, argv, arg_fmt, entry)`.
  - `BOF-PE/beacon/beacon.h` (L206–L214)
- `BEACON_INIT` macro (called at the top of `go` under C2, since the PE's real entry point / CRT init never ran):
  - GCC/MinGW (`!_MSC_VER && !__clang__`): `if(__beacon_init_crt) __main()` — required for GCC DWARF2/sjlj exception models that need runtime init.
  - MSVC/Clang: `if(__beacon_init_crt) __scrt_initialize_crt(1)` — required for x86 SEH.
  - `__beacon_init_crt` is a `bool` set false by standalone `main` so the init is skipped when running standalone.
  - `BOF-PE/beacon/beacon.h` (L190–L204), `BOF-PE/README.md` L61–L65
- **`BeaconInvokeStandalone`** — the new API enabling standalone execution:
  `int BeaconInvokeStandalone(int argc, const char* argv[], const char* bof_args_def, BeaconEntryPtr entry);`
  `BeaconEntryPtr = void(*)(const char* data, int len)`.
  `bof_args_def` is the packed-arg format string (e.g. `"zs"` = string + short). The compatibility layer converts argv into beacon's internal packed format and calls `entry`.
  - `BOF-PE/beacon/beacon.h` (L186–L188), `BOF-PE/README.md` L40–L46
- **Subsystem**: normal EXE (console). The samples do not override the linker subsystem — **UNKNOWN** (no explicit subsystem statement in any source; the MSVC link options shown below don't set `/SUBSYSTEM`).
- **TLS**: BOF-PEs may carry a `.tls` section with TLS callbacks (the linker script lays out `.tls$AAA ... .tls$ZZZ` and `.CRT$XL*`); the reference loader calls TLS callbacks manually with `DLL_PROCESS_ATTACH` after import/reloc processing — but notes it is "not a true TLS callback implementation" (does not insert into ntdll's TLS table).
  - `BOF-PE/link.ld` (L158–L171, L149), `BOF-PE/loader/mappedmodule.cpp` `TlsCallbacks` (L387–L394, comment L462–L463)
- **Exceptions/unwind data**: full SEH/C++ exception support is a core feature. x64 unwind data lives in `.pdata`/`.xdata` (exception directory in the data directories); x86 uses SAFESEH (SE handler table in the load-config directory). See §2 for loader side.
  - `BOF-PE/README.md` L48–L65, `BOF-PE/loader/mappedmodule.cpp` `GetExceptionTables` (L169–L199)
- **Relocations**: BOF-PEs carry a normal `.reloc`; loader applies them only if mapped base != preferred base. Note the sample loader's log shows "Skipped relocations" when the preferred base was granted.
  - `BOF-PE/loader/mappedmodule.cpp` (L441–L447), `BOF-PE/README.md` L210–L211

### Size profile (reference builds)
| Name | Description | Size |
|---|---|---|
| tiny-pe | No CRT dependency at all; overrides entry (`/ENTRY:entry`); ~3KB |
| c-pe | C, static CRT (`/MT`) | ~180KB |
| cpp-pe | C++ STL + exceptions (`/EHa`), ~400KB (80KB with just `std::exception`) |
- `BOF-PE/README.md` L92–L101, `BOF-PE/tiny-pe/CMakeLists.txt`, `BOF-PE/c-pe/CMakeLists.txt`, `BOF-PE/cpp-pe/CMakeLists.txt`

---

## 2. AGENT-SIDE LOADER REQUIREMENTS (executing a BOF-PE)

Reference implementation: `BOF-PE/loader/mappedmodule.cpp` (class `MappedModule`, `BOF-PE/loader/mappedmodule.h`). Pipeline (constructor, L396–L475):

1. Parse PE from the raw file bytes (formatPE-based `Pe::PeNative::fromFile`).
2. `VirtualAlloc` at **preferred ImageBase** first (avoids relocations); fall back to any base. Reserve+commit RW, size = `pe.imageSize()`.
3. Zero the whole image, `memcpy` headers (`SizeOfHeaders`).
4. Map each section at its RVA — **skip** sections with `PointerToRawData == 0` and any section named `.discard` (first 8 chars compare).
5. Re-parse PE from memory (`PeNative::fromModule`).
6. If mapped base != preferred base: apply `.reloc` (delta = mapped − preferred). Supported reloc types: `dir64` (add uintptr delta), `highlow` (add uint32), `high` (add HIWORD to 16-bit), `low` (add LOWORD), `absolute` (skip); anything else → error.
   - `mappedmodule.cpp` `ProcessRelocations` (L108–L133)
7. **Process imports with beacon interception** (below).
8. Update section permissions via `VirtualProtect` on each section's raw-data span: code/exec+write → `PAGE_EXECUTE_WRITECOPY`; code/exec → `PAGE_EXECUTE_READ`; write-only → `PAGE_READWRITE`; else stays `PAGE_READONLY` (untouched if `PAGE_READWRITE`).
   - `UpdateSectionPermissions` (L135–L157)
9. **Register exception support** (below).
10. Call TLS callbacks (`DLL_PROCESS_ATTACH`, base, reserved=nullptr).
11. If the image is a DLL (`IMAGE_FILE_DLL`), call DllMain(`DLL_PROCESS_ATTACH`). BOF-PE samples are EXEs, so this is skipped for them.
    - (L466–L469)
12. Resolve the entry: **first export** in the export directory; call as `void entry(const char* args, int len)`. No args → `entry(nullptr, 0)`.
    - `BOF-PE/loader/main.cpp` (L88–L108)
13. Cleanup (destructor, L477–L486): DLL → DllMain(`DLL_PROCESS_DETACH`); `RemoveExceptionSupport`; `VirtualFree`.

### 2.1 Import-table interception of `beacon.dll`

- During import processing, when the imported module name is exactly `beacon.dll`, the loader must **not** `LoadLibrary` it; each imported function name is resolved through the C2 agent's own callback table and the resolved pointer is written directly into the **IAT entry** (`*imp.importAddressTableEntry()`).
  - `mappedmodule.cpp` `ProcessImports` (L72–L105), `BOF-PE/README.md` L24
- Special case: **`BeaconInvokeStandalone` resolves to `nullptr`** under C2 — it is only ever called when running standalone.
  - `mappedmodule.cpp` `ResolveBeaconFunction` (L59–L64)
- All other DLLs resolve as normal imports (`LoadLibraryA` + `GetProcAddress`, by name or ordinal). The POC does not support forwarders or API sets — **left for the C2 implementation** (EmeraldStrike must handle these).
  - `mappedmodule.cpp` (L68–L70 comment), (L88–L98)
- **Complete enumerated list of `beacon.dll` named imports** (from `BOF-PE/beacon/beacon.h`, all declared `BEACON_IMPEX` = dllimport — this is the full surface an agent must be able to wire):

  Data API (unpack packed args):
  - `void BeaconDataParse(datap*, char* buffer, int size)`
  - `char* BeaconDataPtr(datap*, int size)`
  - `int BeaconDataInt(datap*)`
  - `short BeaconDataShort(datap*)`
  - `int BeaconDataLength(datap*)`
  - `char* BeaconDataExtract(datap*, int* size)` — length-prefixed blob (uint32 BE length, then bytes)

  Format API (build output buffers):
  - `void BeaconFormatAlloc(formatp*, int maxsz)`
  - `void BeaconFormatReset(formatp*)`
  - `void BeaconFormatAppend(formatp*, const char* text, int len)`
  - `void BeaconFormatPrintf(formatp*, const char* fmt, ...)`
  - `char* BeaconFormatToString(formatp*, int* size)`
  - `void BeaconFormatFree(formatp*)`
  - `void BeaconFormatInt(formatp*, int value)`

  Output:
  - `void BeaconOutput(int type, char* data, int len)` — types: `CALLBACK_OUTPUT 0x0`, `CALLBACK_OUTPUT_OEM 0x1e`, `CALLBACK_OUTPUT_UTF8 0x20`, `CALLBACK_ERROR 0x0d`
  - `void BeaconPrintf(int type, const char* fmt, ...)`

  Token:
  - `BOOL BeaconUseToken(HANDLE)`, `void BeaconRevertToken()`, `BOOL BeaconIsAdmin()`

  Spawn+Inject:
  - `void BeaconGetSpawnTo(BOOL x86, char* buffer, int length)`
  - `void BeaconInjectProcess(HANDLE hProc, int pid, char* payload, int p_len, int p_offset, char* arg, int a_len)`
  - `void BeaconInjectTemporaryProcess(PROCESS_INFORMATION*, char* payload, int p_len, int p_offset, char* arg, int a_len)`
  - `BOOL BeaconSpawnTemporaryProcess(BOOL x86, BOOL ignoreToken, STARTUPINFO*, PROCESS_INFORMATION*)`
  - `void BeaconCleanupProcess(PROCESS_INFORMATION*)`

  Utility / info / K-V / data store / user data:
  - `BOOL toWideChar(char* src, wchar_t* dst, int max)`
  - `void BeaconInformation(BEACON_INFO* info)` — BOF-PE header variant returns void (CS 4.9-era struct); classic `bof-vs` variant returns BOOL with a richer struct (see §3)
  - `BOOL BeaconAddValue(const char* key, void* ptr)`, `void* BeaconGetValue(const char* key)`, `BOOL BeaconRemoveValue(const char* key)`
  - `PDATA_STORE_OBJECT BeaconDataStoreGetItem(size_t index)`, `void BeaconDataStoreProtectItem(size_t)`, `void BeaconDataStoreUnprotectItem(size_t)`, `size_t BeaconDataStoreMaxEntries()`
  - `char* BeaconGetCustomUserData()`

  Standalone bridge:
  - `int BeaconInvokeStandalone(int argc, const char* argv[], const char* bof_args_def, BeaconEntryPtr entry)` → resolve to **nullptr** under C2.

  - Source for all signatures: `BOF-PE/beacon/beacon.h` (L45–L188). Reference (stdout) implementations: `BOF-PE/beacon/beacon.cpp`.
- **Note for EmeraldStrike**: the classic `bof-vs` beacon.h (§3) declares additional APIs (BeaconDownload, syscall wrappers, BeaconGate) that the BOF-PE reference `beacon.h` does **not** declare. A v2 agent intercepting `beacon.dll` imports should decide its supported set explicitly; a BOF-PE importing an unlisted beacon import will fail IAT resolution.

### 2.2 Output capture

- There is **no output-capture machinery**: the BOF-PE writes its output exclusively through `BeaconOutput`/`BeaconPrintf`, which the agent wires to its C2 task-response path. The compatibility DLL's versions just `vprintf`/`fwrite` to stdout.
  - `BOF-PE/README.md` L17–L19, `BOF-PE/beacon/beacon.cpp` (L187–L196)
- `datap` / `formatp` structs (identical layout): `{ char* original; char* buffer; int length; int size; }`.
  - `BOF-PE/beacon/beacon.h` (L38–L58)

### 2.3 Exceptions: `RUNTIME_FUNCTION` tables and `LdrpInvertedFunctionTables`

- **x64**: call `RtlAddFunctionTable((PRUNTIME_FUNCTION)exceptionDir.ptr, exceptionDir.size / sizeof(RUNTIME_FUNCTION), base)` — one call is sufficient for SEH/C++ exceptions in a reflectively loaded PE. Exception directory comes straight from the PE's exception data directory (`.pdata`, referenced unwind info in `.text`).
  - `BOF-PE/README.md` L57–L58, `mappedmodule.cpp` `AddExceptionSupport` (L359–L370)
- **Additionally** (both arches) the reference design inserts an entry into ntdll's non-exported **`LdrpInvertedFunctionTables`** (in ntdll's `.mrdata` section), mirroring what `LdrpLoadDll` does — this is what makes the loader robust for SAFESEH'd hosts and x86:
  - Discovery without signatures (RiskInsight-derived, hardened): byte-scan ntdll's `.mrdata` for a candidate `RTL_INVERTED_FUNCTION_TABLE` where `0 < MaxCount <= 512`, `0 < Count <= MaxCount`; verify entry[0] is ntdll itself (FunctionTable within [ImageBase, ImageBase+SizeOfImage), ImageBase committed, `AllocationProtect == PAGE_EXECUTE_WRITECOPY`, and re-parsing that base as a PE matches imageSize/exception-table size+address).
    - `mappedmodule.cpp` `FindLdrpInvertedFunctionTable` (L201–L260), `BOF-PE/README.md` L53–L55
  - Insertion: `VirtualProtect(.mrdata → RW)`, sorted insert by ImageBase (entry[0] reserved for the main EXE; insert at index ≥1), set `FunctionTable`, `ImageBase`, `SizeOfImage`, `SizeOfTable`, `Count++`, bump `Epoch` via `InterlockedIncrement`; if full, set `Overflow = 1` instead. On **x86** the FunctionTable pointer must be masked with **`RtlEncodeSystemPointer`**.
    - `RtlpInsertInvertedFunctionTableEntry` (L266–L318); struct (L36–L43): `{ ULONG Count; ULONG MaxCount; ULONG Epoch; ULONG Overflow; INVERTED_FUNCTION_TABLE_ENTRY Entries[0x200]; }`, entry = `{ PIMAGE_RUNTIME_FUNCTION_ENTRY FunctionTable; VOID* ImageBase; ULONG SizeOfImage; ULONG SizeOfTable; }`
    - Loader POC structs differ slightly between `main.cpp` (`Pad[2]`, Windows 8+ note) and `mappedmodule.cpp` (`Epoch`/`Overflow`) — `mappedmodule.cpp` is the operative one.
  - Removal (cleanup): mirrored delete — find by ImageBase, memmove entries down, `Count--`, `Overflow = 0`, decrement `Epoch`. Also `RtlDeleteFunctionTable` on x64.
    - `RtlpDeleteInvertedFunctionTableEntry` (L320–L357), `RemoveExceptionSupport` (L374–L385)
  - Only works on **Windows 8+**; x86 layout differs on older platforms (per source comment, L264–L265).
- **x86 exception tables**: use the PE **load-config directory**: skip if `IMAGE_DLLCHARACTERISTICS_NO_SEH`; otherwise take `loadConfig->SEHandlerTable` (RVA-resolved) and `SEHandlerCount` as the "exception table"/size for the inverted-function-table entry (`size = sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY) * SEHandlerCount`).
  - `GetExceptionTables` (L174–L189), `BOF-PE/README.md` L61–L65
- **Stack for C++ exceptions**: the sources describe no special stack provisioning for exceptions (unwind runs on the current thread's stack). Any requirement beyond a normal thread stack — **UNKNOWN** (not addressed in sources).
- GCC x86 exception models (DWARF2/sjlj) need `__main()` called before exceptions can be thrown; the `BEACON_INIT` macro in `go` covers this. MinGW cannot be used for x86 SEH builds at all.
  - `BOF-PE/README.md` L63–L65, L167, `BOF-PE/beacon/beacon.h` (L190–L195)

### 2.4 Argument packing format (zsZi/b)

Packing is performed **outside** the BOF-PE (by the operator tooling / agent, like cna/python in classic BOFs); the loader just passes the packed blob to `go(data, len)`. Reference packer: `GetPackedArguments` in `BOF-PE/common/standalone.cpp` (L96–L142).

Byte format — **all multi-byte scalars are BIG-ENDIAN** (network order; `Reverse16`/`Reverse32` in `BOF-PE/common/standalone.h` L5–L11):

| Type char | Encoding |
|---|---|
| `z` | int32 BE length (strlen+1, includes NUL) + string bytes incl. NUL |
| `Z` | int32 BE length ((wcslen+1)*2) + UTF-16LE wstring bytes incl. NUL (standalone packer converts UTF-8 argv → UTF-16) |
| `i` | int32 BE |
| `s` | int16 BE |
| `b` | int32 BE length + raw bytes |

- Packer quirks (standalone layer only): for `z`/`Z`, if the argv value is a path to an existing regular file, the **file contents** are packed instead of the literal string.
  - `standalone.cpp` (L109–L137)
- Consumer side (`BeaconDataExtract`) reads: int32 BE length, then that many bytes in-place (no copy); `BeaconDataInt` reads int32 BE; `BeaconDataShort` reads int16 BE.
  - `BOF-PE/beacon/beacon.cpp` (L52–L101); identical semantics in `bof-vs/BOF-Template/base/mock.cpp` (L453–L464)
- Format string example: BOF needing (string, short) → `"zs"`; the loader POC CLI takes the format string as its first packed arg (`loader.exe cpp-pe.exe z CCob`).
  - `BOF-PE/README.md` L46, L199–L205, `BOF-PE/loader/main.cpp` (L98–L107)
- Ordering/count check: packer errors out if `argc-1 > strlen(bof_args_def)` (too many args for the definition) and on unknown type char (returns -2).
  - `standalone.cpp` (L98–L101, L133–L136)

### 2.5 Entry invocation & cleanup summary

- Entry = first export, signature `void(const char* args, int len)`; called on the calling thread, no new thread created by the reference loader.
  - `BOF-PE/loader/main.cpp` (L46, L88–L108)
- Cleanup: inverted-function-table removal (+`RtlDeleteFunctionTable` x64), optional DllMain detach, `VirtualFree`. Reference loader keeps the mapping alive until process exit; an agent should free after `go` returns — exact lifetime policy is agent-defined (**UNKNOWN** in sources beyond the destructor order).
  - `mappedmodule.cpp` (L477–L486)
- If the BOF-PE has **no exports**, the loader aborts ("don't know what to call").
  - `loader/main.cpp` (L111–L113)

---

## 3. TRADITIONAL BOF FACTS (bof-vs template — classic COFF BOF contract)

- Classic BOF = **single COFF object file** (`.o`), compiled `/c` (no link), entry function `void go(char* args, int len)` (or `sleep_mask` for sleepmask BOFs). Loader validates presence of `go`/`sleep_mask`.
  - `bof-vs/BOF-Template/Makefile` (L1, L26–L32), `bof-vs/BOF-Template/bof.cpp` (L25), `bof-vs/README.md` L247 ("Entry point validation")
- Release flags (MSVC): `/c /GS- /std:c++20 /D_HAS_EXCEPTIONS=0 /GR-` — **exceptions and RTTI are disabled**; boflint flags exception use as an error.
  - `bof-vs/BOF-Template/Makefile` (L1), `bof-vs/README.md` L250
- **Dynamic Function Resolution (DFR)**: Windows APIs are imported as COFF symbols named `MODULE$Function`, e.g. `__declspec(dllimport) KERNEL32$GetLastError` (via `DECLSPEC_IMPORT`). The agent's COFF loader resolves `MODULE$Function` by parsing the module name and function name around `$`, loading the DLL, and patching the symbol address. `DFR`/`DFR_LOCAL` macros (base/helpers.h) declare these; a `#define GetLastError KERNEL32$GetLastError` restores the natural call syntax.
  - `bof-vs/BOF-Template/base/helpers.h` (L1–L14), `bof-vs/BOF-Template/bof.cpp` (L20–L32), `bof-vs/README.md` L48–L107
- **Symbol resolution by the agent**: the COFF loader must resolve (a) `Beacon*`/`toWideChar` symbols to agent callbacks, (b) `MODULE$Function` symbols to real Windows APIs, (c) internal symbols at link/execute time; then call `go(packedArgs, len)`. boflint enforces: supported relocation types only, resolvable imports, no large stack variables (stack-probe import), no exception handling.
  - `bof-vs/README.md` L239–L250 (boflint checks list)
- **COFF argument packing byte format**: identical to §2.4 — big-endian scalars, length-prefixed strings/blobs (mock packer `bof::mock::BofData`: int/short byte-swapped; `const char*` → int32 BE length (strlen+1) + NUL-terminated bytes; `const wchar_t*` → int32 BE length ((wcslen+1)*2) + UTF-16 bytes; raw buffer → int32 BE length + bytes). This replicates Cobalt Strike's `bof_pack` aggressor function.
  - `bof-vs/BOF-Template/base/mock.cpp` (L25–L29, L59–L97), `bof-vs/README.md` L129–L148
- **Classic Beacon API surface** (every function a classic BOF may import, `bof-vs/BOF-Template/beacon.h`, CS 4.x through 4.12):
  - Data: `BeaconDataParse`, `BeaconDataPtr`, `BeaconDataInt`, `BeaconDataShort`, `BeaconDataLength`, `BeaconDataExtract` (L46–L51)
  - Format: `BeaconFormatAlloc`, `BeaconFormatReset`, `BeaconFormatAppend`, `BeaconFormatPrintf`, `BeaconFormatToString`, `BeaconFormatFree`, `BeaconFormatInt` (L61–L67)
  - Output: `BeaconOutput`, `BeaconPrintf`, **`BeaconDownload`** (not in BOF-PE header) (L78–L80); types incl. `CALLBACK_CUSTOM 0x1000` … `CALLBACK_CUSTOM_LAST 0x13ff` (L70–L75)
  - Token: `BeaconUseToken`, `BeaconRevertToken`, `BeaconIsAdmin` (L84–L86)
  - Spawn+Inject: `BeaconGetSpawnTo`, `BeaconInjectProcess`, `BeaconInjectTemporaryProcess`, `BeaconSpawnTemporaryProcess`, `BeaconCleanupProcess` (L89–L93)
  - Utility: `toWideChar` (L96)
  - Info: `BeaconInformation` (returns **BOOL**, `PBEACON_INFO` with `version`, sleep-mask ptr/sizes, `beacon_ptr`, `heap_records`, `mask[13]`, and `ALLOCATED_MEMORY allocatedMemory` regions/sections/cleanup structs — UDRL/sleepmask-oriented) (L218–L231)
  - Key/Value: `BeaconAddValue`, `BeaconGetValue`, `BeaconRemoveValue` (L248–L250)
  - Data store: `BeaconDataStoreGetItem`, `BeaconDataStoreProtectItem`, `BeaconDataStoreUnprotectItem`, `BeaconDataStoreMaxEntries` (L273–L276)
  - User data: `BeaconGetCustomUserData` (L279)
  - Syscalls (4.10+): `BeaconGetSyscallInformation(PBEACON_SYSCALLS, SIZE_T, BOOL)` plus wrappers `BeaconVirtualAlloc`, `BeaconVirtualAllocEx`, `BeaconVirtualProtect`, `BeaconVirtualProtectEx`, `BeaconVirtualFree`, `BeaconGetThreadContext`, `BeaconSetThreadContext`, `BeaconResumeThread`, `BeaconOpenProcess`, `BeaconOpenThread`, `BeaconCloseHandle`, `BeaconUnmapViewOfFile`, `BeaconVirtualQuery`, `BeaconDuplicateHandle`, `BeaconReadProcessMemory`, `BeaconWriteProcessMemory` (L355–L373); `SYSCALL_API` struct lists 36 supported nt* syscalls (L283–L328), `RTL_API` helper addresses (L337–L342)
  - BeaconGate (4.x): `BeaconDisableBeaconGate`, `BeaconEnableBeaconGate`, `BeaconDisableBeaconGateMasking`, `BeaconEnableBeaconGateMasking` (L376–L380)
  - UDRL user-data block: `DLL_BEACON_USER_DATA 0x0d`, `USER_DATA { version; PSYSCALL_API syscalls; char custom[32]; PRTL_API rtls; PALLOCATED_MEMORY allocatedMemory; }` (L389–L398)
- Debug/standalone story for classic BOFs: mocked Beacon API linked into a debug EXE (`#undef DECLSPEC_IMPORT` + `base/mock.h`); `bof::runMocked<>(go)` packs args and captures output. This is debug-only tooling, not an agent contract.
  - `bof-vs/BOF-Template/bof.cpp` (L10–L14, L51–L78), `bof-vs/README.md` L122–L160

---

## 4. BUILD TOOLCHAIN FACTS (produce/consume BOF-PEs in the v2 kit)

Top level (`BOF-PE/CMakeLists.txt`): CMake ≥ 3.18, C++20 required; `link.ld` for x64, `link32.ld` for x86 (`CMAKE_SIZEOF_VOID_P`); includes `beacon/`; builds `beacon loader tiny-pe c-pe cpp-pe`.
- `BOF-PE/CMakeLists.txt` (L1–L23)

**beacon.lib / beacon.dll** (compat layer): `add_library(beacon SHARED beacon.cpp beacon.h ../common/standalone.cpp)`, no prefix, `-DBUILD_BEACON` (flips `BEACON_IMPEX` to dllexport), MSVC: `/GS- /MT`, else `-static`.
- `BOF-PE/beacon/CMakeLists.txt` (L2–L12)

**MSVC/Clang target flags**:
- c-pe: compile `/GS- /MT`; link `/MERGE:.gfids=. /MERGE:_RDATA=. /MERGE:.data=. /MERGE:.rdata=. /MERGE:.pdata=. /SECTION:.,RW /MERGE:.discard_data=.discard`; x86 adds `/SAFESEH`.
  - `BOF-PE/c-pe/CMakeLists.txt` (L7–L13)
- cpp-pe: compile `/GS- /MT /EHa` (async exception handling); same link merges + `/SAFESEH` on x86.
  - `BOF-PE/cpp-pe/CMakeLists.txt` (L7–L13)
- tiny-pe: compile `/GS- /MT` (with `/RTC*` stripped from flags); link `/ENTRY:entry /NODEFAULTLIB /MERGE:.data=. /MERGE:.rdata=. /MERGE:.pdata=. /SECTION:.,RW /GUARD:NO`.
  - `BOF-PE/tiny-pe/CMakeLists.txt` (L7–L13)
- Loader: links `ntdll_x64.lib` / `ntdll_x86.lib` (for `NtQueryVirtualMemory`, `RtlEncodeSystemPointer`), `-static` unless MSVC.
  - `BOF-PE/loader/CMakeLists.txt` (L6–L13), `mappedmodule.cpp` (L14–L27)

**GCC/MinGW target flags** (custom linker script path):
- c-pe: `-static -fno-unwind-tables -fno-asynchronous-unwind-tables -falign-functions=1 -fno-exceptions -fno-rtti -T${LINK_SCRIPT} -Wl,--strip-all`
- cpp-pe: `-fexceptions -static -T${LINK_SCRIPT} -Wl,--strip-debug`
- tiny-pe: `-nostdlib -eentry -fno-unwind-tables -fno-asynchronous-unwind-tables -falign-functions=1 -fno-exceptions -fno-rtti -T${LINK_SCRIPT} -Wl,--strip-all`
  - `BOF-PE/c-pe/CMakeLists.txt` (L16–L17), `BOF-PE/cpp-pe/CMakeLists.txt` (L16), `BOF-PE/tiny-pe/CMakeLists.txt` (L15)

**link.ld — the PE linking tricks (verbatim, key parts; x64 variant)** — purpose: produce a minimal PE with synced VMA/file offsets, merged-away junk, and a `.discard` section the C2 loader skips:

```ld
SECTIONS
{

    /DISCARD/ : {
      *(.comment .comment.*)
      *(.rdata$zzz)
    }

  /* Make the virtual address and file offset synced if the alignment is
     lower than the target page size. */
  . = SIZEOF_HEADERS;
  . = ALIGN(__section_alignment__);
  .text  __image_base__ + ( __section_alignment__ < 0x1000 ? . : __section_alignment__ ) :
  {
    KEEP (*(SORT_NONE(.init)))
    *(.text)
    *(SORT(.text$*))
     *(.text.*)
     *(.gnu.linkonce.t.*)
    *(.glue_7t)
    *(.glue_7)
    . = ALIGN(8);
       /* ... __CTOR_LIST__/__DTOR_LIST__ ctors/dtors KEEP blocks ... */
    KEEP (*(SORT_NONE(.fini)))
     *(.gcc_exc)
    PROVIDE (etext = .);
     KEEP (*(.gcc_except_table))
  }
  /* ... .data, .rdata (with runtime pseudo-reloc lists), ... */
  .eh_frame BLOCK(__section_alignment__) :
  {
    KEEP (*(.eh_frame*))
  }
  .pdata BLOCK(__section_alignment__) :
  {
    KEEP(*(.pdata*))
  }
  .xdata BLOCK(__section_alignment__) :
  {
    KEEP(*(.xdata*))
  }
  /* ... .bss, .edata ... */
  /DISCARD/ :
  {
    *(.debug$S)
    *(.debug$T)
    *(.debug$F)
     *(.drectve)
     *(.note.GNU-stack)
     *(.gnu.lto_*)
  }
  /* ... .idata (import tables; zeros terminate import list; __IAT_start__/__IAT_end__), .CRT ($XC/$XI/$XL/$XP/$XT init/TLS callback lists), .tls (.tls$AAA ... .tls$ZZZ with ___tls_start__/___tls_end__), .endjunk, .rsrc ... */
  .discard BLOCK(__section_alignment__)  :
  {
    *(.discard)
	*(.discard_data)
  }
  .reloc BLOCK(__section_alignment__) :
  {
    *(.reloc)
  }
  /* ... NOLOAD DWARF debug sections ... */
}
```
- Full verbatim source: `BOF-PE/link.ld` (1–408; `.idata` L124–L139, `.CRT` L140–L157, `.tls` L158–L171, `.discard` L184–L188). `link32.ld` differs only trivially (no `.xdata` output section, minor formatting/KEEPs) — `diff link.ld link32.ld` shows no substantive contract difference.
- Sample loader CLI shape (what the v2 agent's runner must accept): `loader <pefile> [fmt [arg1] ...]` where the first arg after the file is the packed-arg format string.
  - `BOF-PE/loader/main.cpp` (L80–L81), `BOF-PE/README.md` L205
- Compiler support: MSVC, Clang, or MinGW; MSVC/Clang recommended because **MinGW does not support SEH on x86**. Clang cross-compile via Linux Docker targeting the MSVC runtime (`.github/workflow` in upstream repo).
  - `BOF-PE/README.md` L165–L183

---

## 5. Open / UNKNOWN items

- PE subsystem choice for BOF-PEs: **UNKNOWN** (no explicit `/SUBSYSTEM` in any build file; defaults apply).
- Loader support for **import forwarders and API sets**: explicitly deferred by the POC ("left for the C2 implementation") — EmeraldStrike must implement. (`mappedmodule.cpp` L68–L70)
- True TLS-slot initialization (real `__tls_index__`/ntdll TLS table insertion): **UNKNOWN / not implemented** by the reference loader ("not a true TLS callback implementation", L462–L463). TLS callbacks are invoked, but TLS variable access in a BOF-PE is not guaranteed by the reference design.
- Mapping allocation strategy beyond `VirtualAlloc` at preferred base (e.g., module stomping, RWX-vs-RW→RX transitions during relocation): not specified — agent-defined.
- Whether `go`'s args buffer must remain valid for the callee's lifetime (the loaders pass a pointer into their own buffer): implied yes by `BeaconDataExtract` returning in-place pointers; no explicit contract statement.
- `RTL_INVERTED_FUNCTION_TABLE` exact layout pre-Windows 8: **UNKNOWN** (source comment: different on older x86 platforms, L265).
