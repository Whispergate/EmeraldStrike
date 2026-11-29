// G5 debug harness: VEH + LoadLibrary driver. The migrate crash kills the
// source agent before it can respond; this catches the fault in-process
// with full context (module, offset, fault target, stack blob refs).
#include <windows.h>
#include <stdio.h>

static HMODULE g_dll = NULL;

static LONG WINAPI veh(struct _EXCEPTION_POINTERS* ep) {
    printf("[veh] code=0x%08lx addr=%p target=0x%llx\n",
           ep->ExceptionRecord->ExceptionCode,
           ep->ExceptionRecord->ExceptionAddress,
           (unsigned long long)ep->ExceptionRecord->ExceptionInformation[1]);
    HMODULE mod = NULL;
    char path[MAX_PATH] = "?";
    if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                           GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           (LPCSTR)ep->ContextRecord->Rip, &mod)) {
        GetModuleFileNameA(mod, path, MAX_PATH);
        printf("[veh] RIP module: %s base=%p offset=0x%llx\n", path, (void*)mod,
               (unsigned long long)(ep->ContextRecord->Rip - (unsigned long long)mod));
    }
    printf("[veh] RSP=%p RAX=0x%llx RCX=0x%llx RDX=0x%llx R8=0x%llx R9=0x%llx\n",
           (void*)ep->ContextRecord->Rsp,
           (unsigned long long)ep->ContextRecord->Rax,
           (unsigned long long)ep->ContextRecord->Rcx,
           (unsigned long long)ep->ContextRecord->Rdx,
           (unsigned long long)ep->ContextRecord->R8,
           (unsigned long long)ep->ContextRecord->R9);
    /* scan the stack for return addresses inside the loaded agent DLL */
    unsigned char* lo = NULL; unsigned char* hi = NULL;
    if (g_dll) { lo = (unsigned char*)g_dll; hi = lo + 0x20000; }
    unsigned long long* sp = (unsigned long long*)ep->ContextRecord->Rsp;
    for (int i = 0; i < 512; i++) {
        unsigned long long v = sp[i];
        if (lo && v >= (unsigned long long)lo && v < (unsigned long long)hi)
            printf("[veh] stack[%d] = dll+0x%llx\n", i, v - (unsigned long long)lo);
    }
    fflush(stdout);
    return EXCEPTION_CONTINUE_SEARCH;
}

int main(int argc, char** argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc != 2) { printf("usage: %s <dll>\n", argv[0]); return 1; }
    AddVectoredExceptionHandler(1, veh);
    g_dll = LoadLibraryA(argv[1]);
    if (!g_dll) { printf("load failed %lu\n", GetLastError()); return 1; }
    printf("[harness_veh] DLL at %p - agent thread running\n", (void*)g_dll);
    // the DLL's ATTACH spawns _agent_thread; wait like the plain harness
    Sleep(60000);
    printf("[harness_veh] exiting\n");
    return 0;
}
