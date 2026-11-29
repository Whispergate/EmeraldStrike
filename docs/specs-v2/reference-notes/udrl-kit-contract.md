# UDRL + Sleepmask-Kit Contracts (EmeraldStrike v2 reference notes)

Distilled from two read-only reference trees:
- `D:/CyberSecurity/SharedDisk/MALDEV/UDRL_Sleepmask_Dev/` — CS 4.x UDRL/sleepmask lesson series. Most complete stage: `11-udrl_sleepmask_dev_expose_timers/udrl_sleepmask_dev/` (abbreviated **ST11** below = that directory). BeaconGate settings BOF stage: `2-udrl_sleepmask_dev_lw_bg_settings_bof/udrl_sleepmask_dev/` (**LWBG**).
- `D:/CyberSecurity/SharedDisk/MALDEV/BOFs/sleepmask-vs/` — the official-style Sleepmask-VS kit (abbreviated **SVS** = repo root).

Everything below is imperative contract/fact. No narrative. Items not verifiable from the sources are marked **UNKNOWN**.

---

## 1. THE UDRL KIT CONTRACT (CS 4.1x User-Defined Reflective Loader)

### 1.1 Delivered artifact format (how the loader and the DLL are combined)

- The kit registers Aggressor hooks `BEACON_RDLL_GENERATE` and `BEACON_RDLL_GENERATE_LOCAL` (ST11 `udrl_sleepmask_dev.cna`). Both call the same `GetReflectiveLoader($artifactname, $beacon, $arch)`:
  1. Load the prebuilt PIC loader blob from `loader/bin/udrl.x64.bin` (x64 only; other arches return `$null`).
  2. `$beacon = setup_strings($beacon);` then `$beacon = setup_transformations($beacon, $arch);` (profile string/transform support applied to the raw Beacon DLL).
  3. **Return `$ldr.$beacon`** — the delivered artifact is `loader_shellcode || beacon_PE_bytes` (simple concatenation, loader first). Source: ST11 `udrl_sleepmask_dev.cna` lines 1–50.
- **There is NO egg / egg-hunter in the artifact format.** The appended DLL is located purely by position: the loader is position-independent shellcode that captures its own start (`StRipStart`) and end (`StRipEnd`) via RIP-return-address tricks in `loader/asm/x64/Stardust.asm`; the Beacon PE therefore begins at `Instance()->Base.Buffer + Instance()->Base.Length` and is parsed as a normal `IMAGE_DOS_HEADER`/`IMAGE_NT_HEADERS`. Sources: ST11 `loader/asm/x64/Stardust.asm` (`Start` aligns stack, `call PreMain`; `StRipStart` = `call`+`mov rax,[rsp]`+`sub rax,0x1b`; `StRipEnd` in `.text$E` = `add rax,0xb`; sentinel string `STARDUST-END` in `.text$P`), ST11 `loader/src/PreMain.c` (Base.Buffer=StRipStart(), Base.Length=StRipEnd()-StRipStart()), ST11 `loader/src/Main.c` (`DOS_Beacon = PADD(Instance()->Base.Buffer, Instance()->Base.Length)`).
- A separate TLS "egghunter" exists but is **for the loader's own global instance**, not for finding the payload: `PreMain` allocates up to 20 `TlsAlloc` slots until it gets two consecutive indices, frees the extras, stores the PEB pointer in slot i (the "egg") and the heap-allocated `INSTANCE` struct pointer in slot i+1. `ResolveInstanceAddr()` walks `Teb->TlsSlots[0..63]` then `TlsExpansionSlots[0..1023]`, finds the slot whose value equals the PEB, and returns the *next* slot's value. Sources: ST11 `loader/src/PreMain.c`, `loader/include/Defs.h` (`BUFFER` struct).
- Loader build contract (what `udrl.x64.bin` is): MinGW-w64 g++, `-Os -fno-asynchronous-unwind-tables -nostdlib -fno-ident -fpack-struct=8 -ffunction-sections -fPIC -Wl,-Tscripts/Linker.ld -Wl,-s,--noseh,--enable-stdcall-fixup -DPIC`, plus nasm for `Stardust.asm`; `scripts/build.py` extracts shellcode from the linked exe. Source: ST11 `loader/makefile`.

### 1.2 The loader's mandatory runtime obligations (order matters)

From ST11 `loader/src/Main.c` (`Main(PVOID Param)`), ST11 `loader/src/Ldr.c`, ST11 `common/src/*.c`:

1. **API resolution from PEB only** (no imports in the loader): `LdrModulePeb(hash)` walks `NtCurrentPeb()->Ldr->InLoadOrderModuleList` matching compile-time djb2-style hashes (`H_MODULE_NTDLL 0x70e61753`, `H_MODULE_KERNEL32 0xadd31df0`, key 5381/seed 5); `LdrFunction(module, fnHash)` parses the export directory, handles forwarded exports (including `api-`/`ext-` API-set forwards via `LdrGetProcedureAddress`), recurses through `LdrLoadDll` otherwise. Full required API list is `API_LIST`/`DLL_LIST` in ST11 `common/include/common.h` (ntdll: RtlAllocateHeap, NtProtectVirtualMemory, LdrLoadDll, LdrGetProcedureAddress, NtFlushInstructionCache, RtlRandomEx, RtlCreateTimerQueue, NtCreateEvent, RtlDeleteTimerQueueEx, NtClose, RtlCreateTimer, RtlCaptureContext, NtContinue, NtSignalAndWaitForSingleObject, NtCreateSection, NtMapViewOfSection, RtlImageNtHeaderEx; kernel32: LoadLibraryA/W/ExW, VirtualAlloc/Protect/Query, Sleep, (WaitFor)SingleObject(Ex), SetEvent, TlsAlloc/SetValue/Free, GetFileAttributesW, DuplicateHandle, Add/RemoveVectoredExceptionHandler, MapViewOfFile, UnmapViewOfFile, GetProcessMitigationPolicy, ResumeThread, HeapAlloc, GetCurrentThreadStackLimits, AllocConsole…; msvcrt: calloc/free/memcpy/memset/memchr/strcmp/srand/rand/time; user32; cryptsp `SystemFunction032`; kernelbase `SetProcessValidCallTargets`). Hash-based resolution must match `HASH_STR` in ST11 `loader/include/Constexpr.h` (UNKNOWN — not re-verified here, but the macro is defined there).
2. **Gadget resolution** for >4-arg gate calls, searched in ntdll `.text` (ST11 `Main.c` `ResolveGadgets`/`FindGadget`):
   - StackArgs: bytes `48 83 C4 58 C3` (`add rsp, 0x58; ret`).
   - AddRsp: `48 81 C4` + imm32 (`add rsp, imm32; ret`, requires a `C3` following, imm > 0x200).
   - MovRbxPtr: `48 89 03 33 C0 48 83 C4 F1(wildcard) 5B C3` (`mov [rbx], rax; xor eax,eax; add rsp, imm8; pop rbx; ret`) — wildcard byte `0xF1`, captures the imm8.
   - A single-byte 16-byte-aligned `RET` (`C3`) gadget is also located for entry-point patching.
3. **CFG handling**: `GetCfgPolicy()` via `GetProcessMitigationPolicy(ProcessControlFlowGuardPolicy)`; if enabled, `AddCfgAddress(imageBase, fn)` (wraps `SetProcessValidCallTargets` with `CFG_CALL_TARGET_VALID`) must be called for `NtContinue`, `RtlCaptureContext`, `SetEvent` before first timer use, and later for the (patched) sacrificial-DLL entry point. Source: ST11 `common/src/Cfg.c`, `Main.c`.
4. **Sacrificial-DLL module stomping** (the memory source for everything):
   - `FindLibrary()` picks a random existing candidate from `C:\Windows\System32\{HostNetSvc.dll, WsmSvc.dll, localspl.dll, gpsvc.dll}` (ST11 `Main.c`).
   - `AddVectoredExceptionHandler(1, ExceptionHandler)` + inline `pushfq; or dword ptr [rsp], 0x100; popfq` (trap flag) around `LoadLibraryW`:
     - `NtCreateSection` single-step BP → set `Rdx = SECTION_ALL_ACCESS`.
     - `NtMapViewOfSection` BP → `DuplicateHandle` the section handle into `cData->hSacSection` (for the Ekko unmap/remap trick).
     - `RtlImageNtHeaderEx` BP → locate the `LDR_DATA_TABLE_ENTRY` by scanning CONTEXT registers for a heap pointer whose entry has `DllBase == Rdx` and empty `EntryPoint`; after Ldr fills `EntryPoint`, replace it with the 16-byte-aligned `ret` gadget (`pSacDllEntryRet`), add it to the CFG bitmap, and set `TlsIndex = -1` to skip `LdrpHandleTlsData`.
   - Source: ST11 `loader/src/Main.c` (`ExceptionHandler`, `FindLibrary`).
5. **Memory layout created by the loader** (ST11 `Main.c`):
   - `cData->szBeacon = NT->OptionalHeader.SizeOfImage`; `cData->szStomp = szBeacon + SZ_SLEEPMASK + SZ_BOF` where `SZ_SLEEPMASK = PAGE_SIZE*10` (0xA000) and `SZ_BOF = PAGE_SIZE*20` (0x14000). Source: ST11 `common/include/common.h` lines 110–112.
   - `pStompBeacon = pSacDllBase`; `pStompSleepmask = pStompBeacon + szBeacon`; `pStompBof = pStompSleepmask + SZ_SLEEPMASK`.
   - Sac DLL `.text` is made RW, zeroed for `szStomp` bytes; Beacon sections are copied in; Beacon `.pdata` is copied over the sac DLL's `.pdata` (pre-filled with `0xFF` so RUNTIME_FUNCTION walks stay monotonic); `.text` set `PAGE_EXECUTE_READ`.
   - Loader also splits Beacon `.text` into exec part (`pStompBeaconExec`, `szBeaconExec`) and the remainder as "RW" region, and keeps a heap backup buffer `pBackup` of the whole stomped region + `.pdata`.
6. **IAT processing** (ST11 `Ldr.c` `ResolveIAT(ImageBase, pImportDir)`): iterate `IMAGE_IMPORT_DESCRIPTOR`s until `Name==0`; load each DLL via `KLoadLibrary`→`LdrLoadDll`; for each ILT/IAT pair resolve by ordinal (`LdrGetProcedureAddress` with `IMAGE_ORDINAL`) or by name (`LdrFunction` + `HashString`), writing the resolved pointer into the IAT slot.
7. **Relocations** (ST11 `Ldr.c` `ProcessRelocations(ActualBase, PreferredBase, RelocDir)`): delta = `ActualBase - PreferredBase`; walk `IMAGE_BASE_RELOCATION` blocks until `VirtualAddress==0`; apply only `IMAGE_REL_BASED_DIR64` (x64); type 0 skipped; anything else is unsupported (printed in DEBUG).
8. **Instruction-cache flush** via `NtFlushInstructionCache((HANDLE)-1, NULL, 0)` after making Beacon RX (ST11 `Main.c`).

### 1.3 Execution transfer to the implant (the DllMain reason-code contract)

ST11 `Main.c` end (exact calls, `API(DllMain)` = Beacon's `AddressOfEntryPoint` relocated to `pStompBeacon`):

```c
API( DllMain )(0, DLL_BEACON_USER_DATA, &userData);              // reason 0x0d
API( DllMain )(cData->pStompBeacon, DLL_PROCESS_ATTACH, NULL);   // reason 1
API( DllMain )(StRipStart(), DLL_BEACON_START, NULL);            // reason 0x04 — arg0 is the loader's own start address (disguises the return address / re-entry), NOT the beacon base
```

Constants (ST11 `common/include/beacon.h` lines 389–401):
```c
#define COBALT_STRIKE_VERSION      0x041200   // CS 4.12 (the newest the references encode; 4.13 facts: UNKNOWN from these sources)
#define DLL_BEACON_START           0x04
#define DLL_BEACON_USER_DATA       0x0d
#define BEACON_USER_DATA_CUSTOM_SIZE 32
```

### 1.4 USER_DATA / ALLOCATED_MEMORY structs — COPIED FIELD BY FIELD

Source: ST11 `common/include/beacon.h` (identical copy ships in SVS `bof-vs/BOF-Template/beacon.h`). Reproduce these byte-for-byte (incl. enum values):

```c
typedef struct
{
    unsigned int version;                       // 0xMMmmPP, e.g. 0x041200 -> CS 4.12
    PSYSCALL_API syscalls;                      // optional syscall table pointer
    char         custom[BEACON_USER_DATA_CUSTOM_SIZE];  // 32 bytes of loader-private data
    PRTL_API     rtls;                         // optional RTL addresses (ntCreateFile support)
    PALLOCATED_MEMORY allocatedMemory;         // memory-layout contract (below)
} USER_DATA, *PUSER_DATA;
```

```c
typedef enum {  // ALLOCATED_MEMORY_PURPOSE
    PURPOSE_EMPTY, PURPOSE_GENERIC_BUFFER, PURPOSE_BEACON_MEMORY,
    PURPOSE_SLEEPMASK_MEMORY, PURPOSE_BOF_MEMORY, PURPOSE_UDC2_MEMORY,
    PURPOSE_USER_DEFINED_MEMORY = 1000
} ALLOCATED_MEMORY_PURPOSE;

typedef enum {  // ALLOCATED_MEMORY_LABEL
    LABEL_EMPTY, LABEL_BUFFER, LABEL_PEHEADER, LABEL_TEXT, LABEL_RDATA,
    LABEL_DATA, LABEL_PDATA, LABEL_RELOC, LABEL_USER_DEFINED = 1000
} ALLOCATED_MEMORY_LABEL;

typedef enum {  // ALLOCATED_MEMORY_ALLOCATION_METHOD
    METHOD_UNKNOWN, METHOD_VIRTUALALLOC, METHOD_HEAPALLOC,
    METHOD_MODULESTOMP, METHOD_NTMAPVIEW, METHOD_USER_DEFINED = 1000,
} ALLOCATED_MEMORY_ALLOCATION_METHOD;

typedef struct _HEAPALLOC_INFO {
    PVOID HeapHandle;
    BOOL  DestroyHeap;         // TRUE: cleanup destroys the heap; FALSE: just free pages
} HEAPALLOC_INFO, *PHEAPALLOC_INFO;

typedef struct _MODULESTOMP_INFO {
    HMODULE ModuleHandle;      // the sacrificial module the agent was stomped into
} MODULESTOMP_INFO, *PMODULESTOMP_INFO;

typedef union _ALLOCATED_MEMORY_ADDITIONAL_CLEANUP_INFORMATION {
    HEAPALLOC_INFO HeapAllocInfo;
    MODULESTOMP_INFO ModuleStompInfo;
    PVOID Custom;
} ALLOCATED_MEMORY_ADDITIONAL_CLEANUP_INFORMATION, *PALLOCATED_MEMORY_ADDITIONAL_CLEANUP_INFORMATION;

typedef struct _ALLOCATED_MEMORY_CLEANUP_INFORMATION {
    BOOL Cleanup;              // whether cleanup code should act at all
    ALLOCATED_MEMORY_ALLOCATION_METHOD AllocationMethod;
    ALLOCATED_MEMORY_ADDITIONAL_CLEANUP_INFORMATION AdditionalCleanupInformation;
} ALLOCATED_MEMORY_CLEANUP_INFORMATION, *PALLOCATED_MEMORY_CLEANUP_INFORMATION;

typedef struct _ALLOCATED_MEMORY_SECTION {
    ALLOCATED_MEMORY_LABEL Label;    // label to simplify sleepmask development
    PVOID  BaseAddress;
    SIZE_T VirtualSize;
    DWORD  CurrentProtect;            // current protection
    DWORD  PreviousProtect;           // protection prior to masking (used on unmask)
    BOOL   MaskSection;               // should the sleepmask mask this section
    DWORD  DripLoadPageSize;          // page size used when committing during drip-loading
} ALLOCATED_MEMORY_SECTION, *PALLOCATED_MEMORY_SECTION;

typedef struct _ALLOCATED_MEMORY_REGION {
    ALLOCATED_MEMORY_PURPOSE Purpose;
    PVOID  AllocationBase;
    SIZE_T RegionSize;
    DWORD Type;                       // MEM_IMAGE / MEM_PRIVATE / MEM_MAPPED
    DWORD DripLoadAllocationGranularity; // granularity used when reserving for drip-loading
    ALLOCATED_MEMORY_SECTION Sections[8];
    ALLOCATED_MEMORY_CLEANUP_INFORMATION CleanupInformation;
} ALLOCATED_MEMORY_REGION, *PALLOCATED_MEMORY_REGION;

typedef struct {
    ALLOCATED_MEMORY_REGION AllocatedMemoryRegions[6];
} ALLOCATED_MEMORY, *PALLOCATED_MEMORY;
```

How the loader fills it (ST11 `Main.c`):
- `userData.version = COBALT_STRIKE_VERSION`; `MmCopy(userData.custom, &cData, sizeof(PVOID))` — the pointer to the loader's `CUSTOM_DATA` is stored in the first 8 bytes of `custom[]`; `userData.allocatedMemory = &allocatedMemory` (stack struct — implant copies it).
- Region[0] `PURPOSE_BEACON_MEMORY`: AllocationBase = `pStompBeacon`, `Type = MEM_IMAGE`, `CleanupInformation.AllocationMethod = METHOD_MODULESTOMP`, `Sections[0] = {LABEL_TEXT, pStompBeaconExec, szBeaconExec, PAGE_EXECUTE_READ}`.
- Region[1] `PURPOSE_SLEEPMASK_MEMORY`: AllocationBase = `pStompSleepmask`, RegionSize = `SZ_SLEEPMASK`, `Sections[0] = {LABEL_BUFFER, pStompSleepmask, SZ_SLEEPMASK, PAGE_READWRITE}`.
- Region[2] `PURPOSE_BOF_MEMORY`: AllocationBase = `pStompBof`, RegionSize = `SZ_BOF`, `Sections[0] = {LABEL_BUFFER, pStompBof, SZ_BOF, PAGE_READWRITE}`.

Supporting struct the implant ALSO receives indirectly (sleepmask passes it on every call):

```c
#define MASK_SIZE 13
typedef struct { char *ptr; size_t size; } HEAP_RECORD;  // heap_records list terminated by ptr == NULL

typedef struct {
    unsigned int version;
    char  * sleep_mask_ptr;             // base address of the loaded sleepmask BOF
    DWORD   sleep_mask_text_size;       // its text (executable) size
    DWORD   sleep_mask_total_size;      // its total size
    char  * beacon_ptr;                 // for a UDRL: the 1st DllMain arg when reason == DLL_PROCESS_ATTACH
    HEAP_RECORD * heap_records;         // NULL-terminated list of heap chunks to mask
    char    mask[MASK_SIZE];            // 13-byte random XOR key
    ALLOCATED_MEMORY allocatedMemory;
} BEACON_INFO, *PBEACON_INFO;          // filled by the implant via BeaconInformation()
```
Source: ST11 `common/include/beacon.h` lines 103–229 (comments preserved above).

The loader-side private struct handed through `userData.custom` (ST11 `common/include/common.h` `CUSTOM_DATA`, lines 143–187) — fields used by the sleepmask: `pStompBeacon, pStompSleepmask, pStompBof, pStompBeaconExec, pStompBeaconRw, pSacDllBase, pBackup, pBackupPdata, szBeacon, szStomp, szBeaconExec, szBeaconRw, szSleepmaskExec, szBeaconPdata, szSleepmaskPdata, szBackup, key[16], bFirstSleep, pContexts, pApiArgs, pApiResults, SI_SacDllText, SI_SacDllPdata, hSacSection, pSacDllLdrDataTableEntry, bBofMapped, bCfg, pBeaconCfgAddress, EvntStart, EvntEnd, Queue, pCorrectRsp, iCtx`, gadget pointers/values, `bFullBG` (LWBG variant only). NOTE for EmeraldStrike: any operator UDRL kit may store its own private struct in `custom[32]`; do NOT hard-assume this layout — treat `custom` as opaque bytes the sleepmask kit and its loader agree on.

### 1.5 BeaconGate — the gate API surface

- **No `gate_`-prefixed functions exist in either reference tree.** (grep for `gate_` across both trees: zero hits.) The gate surface in these references is the **`FUNCTION_CALL` protocol** plus **`BEACON_GATE_00..10` cast typedefs**. If CS 4.13 exposes literal `gate_*` exports elsewhere: **UNKNOWN — not in these sources.**
- Contract structs (ST11 `mask/include/beacon_gate.h` == SVS `bof-vs/BOF-Template/beacon_gate.h`, byte-identical modulo line endings):

```c
#define MAX_BEACON_GATE_ARGUMENTS 10
#define beaconGate(i) ((BEACON_GATE_##i)gateFunction->functionPtr)
#define arg(i) (ULONG_PTR)gateFunction->args[i]

typedef enum _WinApi {   // 27 gated APIs, values 0..26 in this order:
    INTERNETOPENA, INTERNETCONNECTA, VIRTUALALLOC, VIRTUALALLOCEX,
    VIRTUALPROTECT, VIRTUALPROTECTEX, VIRTUALFREE, GETTHREADCONTEXT,
    SETTHREADCONTEXT, RESUMETHREAD, CREATETHREAD, CREATEREMOTETHREAD,
    OPENPROCESS, OPENTHREAD, CLOSEHANDLE, CREATEFILEMAPPING,
    MAPVIEWOFFILE, UNMAPVIEWOFFILE, VIRTUALQUERY, DUPLICATEHANDLE,
    READPROCESSMEMORY, WRITEPROCESSMEMORY, EXITTHREAD, VIRTUALFREEEX,
    VIRTUALQUERYEX, WAITFORSINGLEOBJECT, SLEEP
} WinApi;

typedef struct {
    PVOID    functionPtr;   // target function to call
    WinApi   function;      // enum representing the target WinAPI
    int      numOfArgs;     // 0..10
    ULONG_PTR args[MAX_BEACON_GATE_ARGUMENTS];
    BOOL     bMask;         // whether Beacon should be masked during the call
    ULONG_PTR retValue;     // out: return value of the atomic call (gate MUST set it)
} FUNCTION_CALL, *PFUNCTION_CALL;

/* Max 10 args; x86 uses __stdcall (Win32 convention). */
typedef ULONG_PTR(__stdcall* BEACON_GATE_00)(VOID);
typedef ULONG_PTR(__stdcall* BEACON_GATE_01)(ULONG_PTR);
/* ... one typedef per arity ... */
typedef ULONG_PTR(__stdcall* BEACON_GATE_10)(ULONG_PTR x10);
```

- Implant-side (BOF/agent) API that routes through the gate — signatures from ST11/SVS `beacon.h` lines 358–380 (implement all if you claim BeaconGate support):
  `LPVOID BeaconVirtualAlloc(LPVOID,SIZE_T,DWORD,DWORD); LPVOID BeaconVirtualAllocEx(HANDLE,LPVOID,SIZE_T,DWORD,DWORD); BOOL BeaconVirtualProtect(LPVOID,SIZE_T,DWORD,PDWORD); BOOL BeaconVirtualProtectEx(HANDLE,LPVOID,SIZE_T,DWORD,PDWORD); BOOL BeaconVirtualFree(LPVOID,SIZE_T,DWORD); BOOL BeaconGetThreadContext(HANDLE,PCONTEXT); BOOL BeaconSetThreadContext(HANDLE,PCONTEXT); DWORD BeaconResumeThread(HANDLE); HANDLE BeaconOpenProcess(DWORD,BOOL,DWORD); HANDLE BeaconOpenThread(DWORD,BOOL,DWORD); BOOL BeaconCloseHandle(HANDLE); BOOL BeaconUnmapViewOfFile(LPCVOID); SIZE_T BeaconVirtualQuery(LPCVOID,PMEMORY_BASIC_INFORMATION,SIZE_T); BOOL BeaconDuplicateHandle(HANDLE,HANDLE,HANDLE,LPHANDLE,DWORD,BOOL,DWORD); BOOL BeaconReadProcessMemory(HANDLE,LPCVOID,LPVOID,SIZE_T,SIZE_T*); BOOL BeaconWriteProcessMemory(HANDLE,LPVOID,LPCVOID,SIZE_T,SIZE_T*);`
  Toggle APIs: `VOID BeaconDisableBeaconGate(); VOID BeaconEnableBeaconGate(); VOID BeaconDisableBeaconGateMasking(); VOID BeaconEnableBeaconGateMasking();`
- Syscall surface the implant may hand the loader/gate (same `beacon.h`): `SYSCALL_API_ENTRY {PVOID fnAddr; PVOID jmpAddr; DWORD sysnum;}`, `SYSCALL_API` (35 named entries: ntAllocateVirtualMemory, ntProtectVirtualMemory, ntFreeVirtualMemory, ntGetContextThread, ntSetContextThread, ntResumeThread, ntCreateThreadEx, ntOpenProcess, ntOpenThread, ntClose, ntCreateSection, ntMapViewOfSection, ntUnmapViewOfSection, ntQueryVirtualMemory, ntDuplicateObject, ntReadVirtualMemory, ntWriteVirtualMemory, ntReadFile, ntWriteFile, ntCreateFile, ntQueueApcThread, ntCreateProcess, ntOpenProcessToken, ntTestAlert, ntSuspendProcess, ntResumeProcess, ntQuerySystemInformation, ntQueryDirectoryFile, ntSetInformationProcess, ntSetInformationThread, ntQueryInformationProcess, ntQueryInformationThread, ntOpenSection, ntAdjustPrivilegesToken, ntDeviceIoControlFile, ntWaitForMultipleObjects), `RTL_API {rtlDosPathNameToNtPathNameUWithStatusAddr, rtlFreeHeapAddr, rtlGetProcessHeapAddr}`, `BEACON_SYSCALLS {SYSCALL_API syscalls; RTL_API rtls;}`, `BOOL BeaconGetSyscallInformation(PBEACON_SYSCALLS info, SIZE_T infoSize, BOOL resolveIfNotInitialized)` (infoSize must equal `sizeof(BEACON_SYSCALLS)`).
- **BeaconGate settings BOF** (LWBG `bof/src/main.c`): standard BOF `VOID go(IN PCHAR Buffer, IN ULONG Length)`; retrieves the loader private struct with `*(PCUSTOM_DATA*)BeaconGetCustomUserData()`; parses one int: `0` → `cData->bFullBG = FALSE` (minimal gate), `1` → `TRUE` (full obfuscation chain), `10` → status print. Contract: the implant must expose `BeaconGetCustomUserData()` returning `char*` to the first 32 bytes handed in `USER_DATA.custom`, and BOFs must be able to reach the same storage.

### 1.6 Sleepmask COFF integration (loader <-> sleepmask BOF <-> implant)

- **Kit side (build)**: the sleepmask is a COFF object compiled with `x86_64-w64-mingw32-gcc -c -O0` from `mask/src/main.c` → `dist/sleepmask.x64.o`. The Makefile (ST11 `mask/Makefile`):
  1. Counts `SETUP_CONTEXT` uses in `main.c` and rewrites `NUM_TIMER_CONTEXTS` in `common.h` to match.
  2. Compiles the single TU (`sleepmask.h` includes `Print.c`, `Cfg.c`, `Timers.c` and declares `API_LIST` as `__declspec(dllimport)` entries).
  3. `scripts/genimports.py` regenerates `sleepmask_symbols.txt` from `API_LIST`: one line per API, `__imp_<api> __imp_<MODULE>$<api>`.
  4. `objcopy --redefine-syms=sleepmask_symbols.txt` renames every import symbol `__imp_X` → **`__imp_<MODULE>$X`** (e.g. `__imp_NTDLL$RtlAllocateHeap`). Full 65-symbol list: ST11 `mask/include/sleepmask_symbols.txt`.
- **C2 side (delivery)**: the `BEACON_SLEEP_MASK` hook reads `mask/dist/sleepmask.x64.o`, then `bof_extract($data, "sleep_mask")` and returns the extracted BOF bytes to the implant (ST11 `udrl_sleepmask_dev.cna`; SVS variant returns a status map instead, see §2). The implant (Beacon) loads the sleepmask BOF itself into the `PURPOSE_SLEEPMASK_MEMORY` region and calls its `sleep_mask` export. **Which component resolves the `__imp_<MODULE>$<API>` symbols at runtime: not shown in these sources — it is the implant's sleepmask/BOF loader (Beacon), not the UDRL loader. Exact resolver semantics: UNKNOWN from these files; the `MODULE$Function` convention matches the CS BOF DFR convention (SVS `bof-vs/BOF-Template/base/helpers.h`: `DFR(module, function)` expands to `DECLSPEC_IMPORT decltype(function) module##$##function;`).**
- **Sleepmask entry-point signature** (the one symbol the implant must resolve and call):
  ```c
  typedef void(* SLEEPMASK_FUNC)(PBEACON_INFO, PFUNCTION_CALL);
  void sleep_mask(PBEACON_INFO beaconInfo, PFUNCTION_CALL functionCall);
  ```
  Source: ST11 `mask/include/sleepmask.h`, SVS `bof-vs/BOF-Template/sleepmask.h` (identical), SVS README "Entry point contract".
- **Call semantics** (ST11 `mask/src/main.c` `sleep_mask`):
  - Recover loader context first: `cData = *(PCUSTOM_DATA*)BeaconGetCustomUserData();`
  - First invocation (`cData->bFirstSleep`): map the sleepmask's own `.pdata` into the sacrificial DLL's `.pdata` (`MapBofUnwindInfo(TRUE)`), generate a 16-byte key (`RtlRandomEx` on tick-derived seeds), record `szSleepmaskExec = beaconInfo->sleep_mask_text_size`, clear the flag.
  - `functionCall == NULL`-equivalent dispatch: if `functionPtr == Sleep` → normal sleep `Ekko(args[0], NULL)`; if `functionPtr == WaitForSingleObject` → pivot sleep `Ekko(0, functionCall)`; anything else → BeaconGate API call through the masked window.
  - Heap records XOR-masked with `beaconInfo->mask` (13-byte) before and after every sleep (`mask_heap_records`, NULL-terminated list).
  - BeaconGate virtual-BOF trick: a gate `VIRTUALPROTECT` whose arg0 == `pStompBof` means the implant is mapping (first VP: map BOF `.pdata` via `MapBofUnwindInfo(FALSE)`, set `bBofMapped`) or unmapping (cleanup VP: wipe BOF `.pdata` with 0xFF) a BOF; the VP is deferred to the end of the timer chain (`bBofVpCall`).
  - CFG thread-hijack helper: gate `SETTHREADCONTEXT` targeting an address inside Beacon memory stores `pBeaconCfgAddress`; the following gate `RESUMETHREAD` adds that address to the CFG bitmap and calls `ResumeThread` directly.
- **`.pdata`/unwind contract for BOFs** (ST11 `MapBofUnwindInfo`): the sleepmask/BOF memory layout keeps `.pdata` entries as 12-byte RUNTIME_FUNCTION-shaped triples with negative offsets; the sleepmask scans the BOF region after the first page for the `xx xx FF FF` pattern, rebuilds offsets relative to `cData->pSacDllBase`, and writes them into the sacrificial DLL's `.pdata` at `SacDllPdata + szBeaconPdata [+ szSleepmaskPdata]`. Implant must therefore place BOF `.pdata` in-module-adjacent memory with that exact 0xFF-padding shape for this sleepmask family (kit-specific, not a CS requirement).
- There is **no `UDRL_SLEEPMASK_*` symbol/contract anywhere in these trees** (grep: zero hits). The coupling mechanism is `USER_DATA.custom` → `CUSTOM_DATA*` + `ALLOCATED_MEMORY` regions. Anything labeled `UDRL_SLEEPMASK_*`: **UNKNOWN**.

### 1.7 Timer-queue execution trick (stage 11 "expose timers")

The loader/sleepmask never call sensitive APIs on the main thread's stack; each call is executed on a dedicated timer-queue thread via forged `CONTEXT`s. Contract (ST11 `common/src/Timers.c`, ST11 `Main.c`):

1. `InitializeTimers()`: `RtlCreateTimerQueue(&Queue)`; create `NtCreateEvent` notification events; queue a timer on the queue with `WT_EXECUTEINTIMERTHREAD` calling `RtlCaptureContext(&CtxInit)` (delay += 100 ms each), then one calling `SetEvent(EvntTimer)`; wait on the event. The captured `CtxInit` (Rsp adjusted by one pointer, `ContextFlags = CONTEXT_FULL`) becomes the template for all contexts; `cData->pCorrectRsp` = its Rsp.
2. `SETUP_CONTEXT(fn, a1..a10)` (macro in ST11 `common/include/Macros.h` → `SetupTimerContext`): fills `pContexts[i]` with `Rip=fn`, `Rcx..R9 = a1..a4`, `Rbx = &pApiResults[i]` (return-value slot), args 5–10 into `pApiArgs[i]`; `iCtx++`.
3. `QueueAndExecuteTimers()`: `SetupTimerStack()` forges the timer-thread stack: for each context, places the StackArgs gadget (`add rsp,0x58; ret`) with the `API_ARGS` block at `rsp+0x28` so args 5–10 land in shadow/stack space, chains AddRsp and MovRbxPtr gadgets (`mov [rbx],rax` stores the return value) below; queues one `RtlCreateTimer(Queue, &Timer, NtContinue, &pContexts[i], +=100, 0, WT_EXECUTEINTIMERTHREAD)` per context; `NtSignalAndWaitForSingleObject(EvntStart, EvntEnd, ...)`, then deletes the queue (`RtlDeleteTimerQueueEx(Queue, INVALID_HANDLE_VALUE)`) and zeroes context/args buffers.
4. **Ekko-style sleep obfuscation** (ST11 `mask/src/main.c` `Ekko(dwSleeptime, functionCall)`): backup the stomped region + `.pdata` to heap; timer queue: `SystemFunction032(&backup, &key16)` (RC4) → `UnmapViewOfFile(pSacDllBase)` → `MapViewOfFile(hSacSection, FILE_MAP_ALL_ACCESS, ...)` (restores pristine DLL bytes / SharedOriginal) → [CFG: re-add `pSacDllEntryRet` via `SetProcessValidCallTargets`] → either the queued BeaconGate call (all 10 args) or `WaitForSingleObjectEx(NtCurrentProcess(), dwSleeptime, FALSE)` → decrypt with `SystemFunction032` → `VirtualProtect`+`memcpy` the implant back into the sacrificial DLL → restore `.text`/sleepmask/`.pdata` protections → re-backup. If gate call: `functionCall->retValue` is read from `pApiResults[BgIndex]`.

### 1.8 Numbered stage notes (what each stage adds — one line each, for provenance)

Stage dirs at `D:/CyberSecurity/SharedDisk/MALDEV/UDRL_Sleepmask_Dev/` (only unzipped dirs readable; zip-only stages below were not opened): 2 `integrate_beacongate`, 2 `lw_bg_settings_bof`, 2 (zips) `process_relocations`, `resolve_iat`, `transfer_execution`; 3 `alpharius`, `bof_bg_support`, `cleanup_bug_fixes`, `custom_data`, `stack_args`, `store_return_vals`, (zips) `manip_section_handles`, `prepare_sleep_mask`, `remove_padding`; 4 `implement_ekko`, `wow64ptr_exception_handling`, (zips) `debug_output`, `map_sleepmask_bof_unwind`, `mapping_sections`, `parsing_headers`; 5 `map_beacon_unwind`, `moneta_initial_allocation`, `threadpool_timers`, (zips) `exit_gracefully`, `extending_beacongate`, `patriot_hide_contexts`, `replacing_loadlibraryexw`; 6 `timers_rop_jop`, (zips) `conceal_main_stack`, `suspicious_timers`; 8 (zip) `pesieve_avoid_entropy`; 10 (zip) `ntcontinue_entry`; 11 `expose_timers` (final, analyzed above). Detailed per-stage deltas: UNKNOWN (zip-only stages not extracted; read-only constraint).

---

## 2. THE SLEEPMASK-VS KIT

### 2.1 Source layout (SVS tree)

- `sleepmask.cna` — root aggressor: includes `sleep/{config,dialog,utils}.cna`, defines `%SLEEP_MASK_NAMES` (none / default-sleepmask / indirectsyscalls-sleepmask / retaddrspoofing-sleepmask / draugr-sleepmask), `%DEFAULT_CONFIG`, the `BEACON_SLEEP_MASK` hook, the `run_beacongate_tests` alias, and a Sleepmask menubar (UI only).
- `sleep/config.cna` — config persistence: `sleepmask-vs.config.bin` next to the cna, via `readObject`/`writeObject`; `get_config()` falls back to `%DEFAULT_CONFIG`.
- `sleep/dialog.cna` — schema UI: `dialog()` + `drow_combobox($dialog, "sleepmask", ...)` keyed on the string **`sleepmask`**; saved via `config_callback` → `save_config`.
- `sleep/utils.cna` — `get_selected_sleepmask(%config)`: reverse-maps the human-readable name back to the file base name.
- `sleepmask-vs/` — kit library: `default-sleepmask.cpp` (entry point), `sleepmask-vs.h` (prototypes), `debug.h` (logging, `GateArg(x)` cast macro, `winApiArray` names), `library/{debug,gate,masking,stdlib,utils,indirectsyscalls,retaddrspoofing,stackspoofing,syscallapi}.cpp`, `unit-test-bof.cpp`, `unit-tests/syscallapi-unit-tests.cpp`, VS solution/project files, `Makefile`.
- `bof-vs/` (git submodule) — `BOF-Template/`: `beacon.h`, `beacon_gate.h`, `sleepmask.h`, `base/helpers.h` (DFR macros), `base/mock.{h,cpp}`, `base/mock_syscalls.cpp` (debug-mock layer).
- Sources: SVS `README.md`, directory listing.

### 2.2 What the kit's BOFF does

Entry point (SVS `sleepmask-vs/default-sleepmask.cpp`):
```cpp
extern "C" void sleep_mask(PBEACON_INFO info, PFUNCTION_CALL functionCall) {
    BeaconGateWrapper(info, functionCall);
}
```
- `BeaconGateWrapper` (SVS `library/gate.cpp`): if `functionCall->bMask == TRUE` → `MaskBeacon(info)`; call `BeaconGate(gateFunction)`; then `UnMaskBeacon(info)`. The gate dispatches on `numOfArgs` 0–10 via the `beaconGate(00..10)`/`arg(i)` macros and writes `retValue`.
- `MaskBeacon/UnMaskBeacon` (SVS `library/masking.cpp`): find the region with `PURPOSE_BEACON_MEMORY` in `info->allocatedMemory` (`FindRegionByPurpose`), then `XORSections`: for each of the 8 `Sections[]` with `BaseAddress != NULL` and `MaskSection == TRUE`: if masking and `CurrentProtect == PAGE_EXECUTE_READ`, `VirtualProtect` to `PAGE_READWRITE` (record `PreviousProtect`; drip-loaded sections protected in `DripLoadPageSize` chunks via `DripProtectSection`), XOR the `VirtualSize` bytes with `beaconInfo->mask` (13-byte key, `MASK_SIZE`), restore `PreviousProtect` on unmask; then `XORHeapRecords` — XOR every NULL-terminated `HEAP_RECORD` (`ptr`, `size`) with the same mask. Writability gate: `IsWritable()` accepts RWX/RWX-copy/RW/WC only.
- The three example sleepmasks swap the transport under the same `FUNCTION_CALL` protocol: indirect syscalls (`_Nt*` wrappers using `gSysCallInfo` from `BEACON_SYSCALLS`, RecycledGate-style `PrepareSyscall(sysnum, jmpAddr)` + `DoSyscall`), return-address spoofing, and Draugr (spoofed stack frame). Sources: SVS `library/indirectsyscalls.cpp`, `library/retaddrspoofing.cpp`, `library/stackspoofing.cpp`.
- `TestSysCallApi()` unit-tests the BeaconGate "Core API"; `unit-test-bof.cpp` is a BOF that calls every BOF C-API syscall wrapper (smaller subset) on a live session via the `run_beacongate_tests` alias. Source: SVS `README.md`, `sleepmask.cna`.

### 2.3 The cna schema format (BEACON_SLEEP_MASK hook contract)

From SVS `sleepmask.cna` (differs from the ST11 cna — note the return shape):
- Hook receives `($1 = ?, $2 = arch, $3 = %options)`; `arch` ∈ {x64, x86}; unsupported arch → `return %(status => 0, result => $null, error => "...")`.
- Sleepmask selection: if `%options` contains the key `"sleepmask"` (user-defined options map from the REST API) use it, else `get_config()` (saved UI config). Value `"none"` → `%(status => 1, result => $null, information => "Using the Cobalt Strike built-in sleepmask")`.
- Otherwise load `<basename>.<arch>.o` from `x64\Release\` (x64) or `Release\` (x86), `bof_extract($data, "sleep_mask")`, and return `%(status => 1, result => $sm_bof, information => "Sleepmask BOF generated. Total size: N")`.
- **Return contract: a map `{status, result[, information|error]}` where `result` is the extracted BOF bytes — NOT the raw bytes the ST11 cna returns.** (Both forms present in the references; which one the C2 accepts is C2-version dependent — UNKNOWN from these files.)
- Operator schema surface: exactly one combobox key, `sleepmask`, with the five display names in `%SLEEP_MASK_NAMES`; persisted via `writeObject` into `sleepmask-vs.config.bin`.

### 2.4 Build outputs

- Release (nmake, SVS `sleepmask-vs/Makefile`): `clang-cl.exe /c /GS- /GF- /std:c++20 /clang:-fno-jump-tables` (x64 adds `-m64`, x86 `-m32`); every `.cpp` compiles to `.obj`, copied to `..\x64\Release\` (or `..\Release\`), renamed to `<name>.x64.o` / `<name>.x86.o`. **Output = one COFF object per sleepmask example, named `<basename>.<arch>.o`.**
- Debug: links each `.cpp` + `bof-vs/BOF-Template/base/mock.cpp` into a console `.exe` (`/MTd /D_DEBUG /EHsc`) for VS debugging; mocks provide `setupMockBeacon({allocator, obfuscate, useRWX, module})` and `createFunctionCallStructure(fnPtr, WinApi::X, bMask, numArgs, GateArg(...))` + `runMockedSleepMask`/`runMockedBeaconGate`. Source: SVS `Makefile`, `README.md`.
- Clang is mandatory (inline `__asm{}` blocks). Release logging via `#define ENABLE_LOGGING 1` in `debug.h` → `OutputDebugStringA`. Source: SVS `README.md`, `debug.h`.

### 2.5 What the AGENT side must provide (kit-compatibility obligations)

From SVS `README.md` ("How it works at runtime", "Starburst (Mythic) Compatibility", "Development notes") + the headers:

1. **A COFF loader**: parse the object, allocate executable memory, resolve symbols — DFR_LOCAL imports (`MODULE$Function`) via LoadLibrary/GetProcAddress — and process relocations.
2. **BEACON_INFO population** at every sleep: memory layout, heap records, XOR mask key, and the `ALLOCATED_MEMORY` regions (see §1.4 struct).
3. **Sleep-cycle invocation**: call `sleep_mask(info, functionCall)` with `bMask = TRUE` and a `WaitForSingleObject` FUNCTION_CALL → mask/sleep/unmask cycle.
4. **BeaconGate routing**: WinAPI calls made by BOFs (e.g. `BeaconVirtualAlloc`, `BeaconVirtualProtect`) route through `sleep_mask(info, functionCall)` with `bMask = FALSE` so the kit can proxy via indirect syscalls / ROP / return-address spoofing.
5. **Entry-point contract**: exactly one `.cpp` defines `void sleep_mask(PBEACON_INFO, PFUNCTION_CALL)`; filename irrelevant. Unity build: the entry `.cpp` includes all library `.cpp` files inline; only that single TU is compiled. Windows backslash includes (`#include "library\\x.cpp"`) must be tolerated (converted) when cross-compiling.
6. **Delivery contract (Starburst-style builder)**: accept a ZIP of the repo (source + `bof-vs/` headers), cross-compile with Clang on Linux, embed the COFF in the agent binary, load at init; alternatively pick up a pre-compiled `.o` next to the agent on disk. When a VS-style sleepmask manages the call stack, the agent's own stack-spoofing profile must be disabled (conflict).
7. **Memory-layout assumptions the kit makes**: `BEACON_INFO.beacon_ptr`, `sleep_mask_ptr/_text_size/_total_size` valid; `PURPOSE_BEACON_MEMORY` region present with `Sections[]` carrying accurate `BaseAddress`/`VirtualSize`/`CurrentProtect`/`PreviousProtect`/`MaskSection`/`DripLoadPageSize`; heap records NULL-terminated; `mask[13]` random per checkin.

---

## 3. CHECKLIST — what EmeraldStrike must implement to be "UDRL-kit compatible"

So that operator-supplied CS 4.x UDRL kits + sleepmask kits load OUR DLL and our agent loads THEIR sleepmask BOFs:

**A. Implant (the "Beacon role") — loading side**
- [ ] Export a real `DllMain` that accepts the non-standard reason codes: `DLL_BEACON_USER_DATA (0x0d)` (lpvReserved = `PUSER_DATA`) and `DLL_BEACON_START (0x04)`, in addition to `DLL_PROCESS_ATTACH`. Note: for a UDRL, `beacon_ptr` = the 1st argument to DllMain when reason == DLL_PROCESS_ATTACH. (ST11 `Main.c`, ST11 `beacon.h`.)
- [ ] On `DLL_BEACON_USER_DATA`: check `version` (expect `0x041200`; reject/handle lower), copy `custom[32]` (opaque loader-private blob — store it verbatim, hand it back via `BeaconGetCustomUserData()`), optionally consume `syscalls`/`rtls`, deep-copy `allocatedMemory` (it points at loader stack memory).
- [ ] On `DLL_BEACON_START`: enter the main agent loop. Do not assume the first arg is the image base (ST11 passes `StRipStart()`, the loader's address).
- [ ] Support being mapped section-by-section into a sacrificial module (MEM_IMAGE backing), with `.pdata` copied into the host module's `.pdata` and the entry point possibly redirected to a `ret` gadget: no CRT/ELP dependencies on the original image base, no TLS-callback reliance (loader sets `TlsIndex = -1`).
- [ ] Tolerate IAT-resolved imports (loader resolves by name-hash and ordinal, forwards included) and DIR64 relocations only — no exotic reloc types.
- [ ] Keep a NULL-terminated `HEAP_RECORD` list of heap chunks that should be masked during sleep; fill `BEACON_INFO` (version, beacon_ptr, sleep_mask_ptr/_text/_total sizes, heap_records, 13-byte random mask, allocatedMemory) on demand (`BeaconInformation(PBEACON_INFO)` contract).

**B. Implant — sleepmask-BOF loader side**
- [ ] COFF loader for sleepmask objects: parse sections, place into the `PURPOSE_SLEEPMASK_MEMORY` region, resolve `__imp_<MODULE>$<API>` and `<MODULE>$<API>` symbols (LoadLibrary/GetProcAddress on the `MODULE` part), process relocations, resolve the `sleep_mask` export (`typedef void(*SLEEPMASK_FUNC)(PBEACON_INFO, PFUNCTION_CALL)`), flush icache.
- [ ] Call `sleep_mask(info, functionCall)` on every sleep (bMask=TRUE, `WaitForSingleObject`/`Sleep` FUNCTION_CALL) and for every gated WinAPI (bMask=FALSE); read back `functionCall->retValue` as the API result.
- [ ] Accept kit zips per SVS contract: find the single `.cpp` defining `sleep_mask`, unity-compile (Clang), embed or side-load the `.o`; tolerate backslash include paths.
- [ ] Do not run your own stack spoofing while a VS sleepmask is active.

**C. Implant — BeaconGate surface**
- [ ] Implement the 27-API `WinApi` enum ordering exactly (values 0–26, §1.5) — kits index and name-match on it.
- [ ] Build `FUNCTION_CALL` for gated calls: functionPtr, enum, numOfArgs ≤ 10, args as ULONG_PTR (rcx,rdx,r8,r9 then stack), `bMask`, and publish `retValue` after the sleepmask returns.
- [ ] Implement the BOF-facing Core API wrappers (§1.5 list) routing through the gate, plus `BeaconEnable/DisableBeaconGate[Masking]`.
- [ ] Implement `BeaconGetCustomUserData()` (returns the 32-byte `USER_DATA.custom`) — both agent-internal and BOF-importable.
- [ ] Implement `BeaconGetSyscallInformation(PBEACON_SYSCALLS, SIZE_T, BOOL)` filling the 35-entry `SYSCALL_API` + `RTL_API` if you provide syscalls; support `USER_DATA.syscalls/rtls` handoff.
- [ ] Optional settings-BOF channel: 32-bit command ints over `go()` BOF args toggling loader/sleepmask modes (LWBG pattern: 0/1/10).

**D. Memory / lifecycle**
- [ ] Honor `ALLOCATED_MEMORY_REGION` cleanup semantics: `METHOD_HEAPALLOC` (HeapHandle + DestroyHeap flag), `METHOD_MODULESTOMP` (ModuleHandle), `METHOD_VIRTUALALLOC`/`METHOD_NTMAPVIEW`/custom, and `Cleanup` flag — the implant uses these on exit to tear down loader-owned memory.
- [ ] If the agent itself allocates masked memory, publish it via `PURPOSE_USER_DEFINED_MEMORY`/`LABEL_USER_DEFINED` (value 1000) regions rather than assuming layout.
- [ ] Maintain `Sections[8]` accuracy per region (`CurrentProtect`/`PreviousProtect`/`MaskSection`/`DripLoadPageSize`) — the VS kit's default masker keys entirely off these fields.

---

## 4. Facts marked UNKNOWN / not present in the references

- No literal `gate_*` exported functions anywhere in either tree (grep confirmed). The BeaconGate surface is `FUNCTION_CALL` + `BEACON_GATE_00..10` only.
- No `UDRL_SLEEPMASK_*` symbols/contracts exist in either tree (grep confirmed).
- The runtime component that resolves `__imp_<MODULE>$<API>` sleepmask imports (Beacon's internal sleepmask loader) is not present in source; exact resolution order/fallbacks: UNKNOWN.
- CS version encoded by the references is 4.12 (`0x041200`). CS "4.13"-specific deltas (e.g. `PURPOSE_UDC2_MEMORY` semantics beyond the enum name, beacon.h changelog stops at 7/16/2025 for 4.12): UNKNOWN from these sources.
- Zip-only lesson stages (e.g. 8-pesieve_avoid_entropy, 10-ntcontinue_entry) were not extracted; their deltas beyond the outline in §1.8: UNKNOWN.
- `HashString`/`HASH_STR` algorithm parameters beyond the Defs.h constants: defined in ST11 `loader/include/Constexpr.h` (not re-verified here).
