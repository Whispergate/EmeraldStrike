// P2 gate debug runner v2: VEH captures the crash inside the blob and
// prints the fault address + offset relative to the staging base.
#include <windows.h>
#include <stdio.h>

static unsigned char* g_base = NULL;
static int g_hits = 0;

static LONG WINAPI veh(struct _EXCEPTION_POINTERS* ep) {
    CONTEXT* c = ep->ContextRecord;
    printf("[dbg] EXCEPTION code=0x%08lx addr=%p target=0x%llx\n",
           ep->ExceptionRecord->ExceptionCode,
           ep->ExceptionRecord->ExceptionAddress,
           (unsigned long long)ep->ExceptionRecord->ExceptionInformation[1]);
    printf("[dbg] RSP=%p RBP=%p RAX=0x%llx RCX=0x%llx RDX=0x%llx R13=%p\n",
           (void*)c->Rsp, (void*)c->Rbp,
           (unsigned long long)c->Rax, (unsigned long long)c->Rcx,
           (unsigned long long)c->Rdx, (void*)c->R13);
    /* scan the stack for return addresses into the blob (bootstrap) or the
       mapped DLL region so we can see the call chain */
    unsigned long long* sp = (unsigned long long*)c->Rsp;
    for (int i = 0; i < 1024; i++) {
        unsigned long long v = sp[i];
        if (v >= (unsigned long long)g_base &&
            v < (unsigned long long)g_base + 0x30000) {
            printf("[dbg] stack[%d] = blob+0x%llx\n", i,
                   (unsigned long long)((unsigned char*)v - g_base));
        }
    }
    /* find the mapped image (RX region = .text at image+0x1000) and dump
       64 bytes of .rdata (va 0x9000) to compare with the file */
    MEMORY_BASIC_INFORMATION mbi;
    unsigned char* q = NULL;
    while (VirtualQuery(q, &mbi, sizeof(mbi)) == sizeof(mbi)) {
        if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE &&
            mbi.Protect == PAGE_EXECUTE_READ && mbi.RegionSize == 0x7000) {
            unsigned char* img = (unsigned char*)mbi.BaseAddress - 0x1000;
            printf("[dbg] image base %p, .rdata dump @+0x9000:\n", img);
            unsigned char* rd = img + 0x9000;
            for (int i = 0; i < 4; i++) {
                printf("[dbg]   %016llx %016llx %016llx %016llx\n",
                       *(unsigned long long*)(rd + i*32),
                       *(unsigned long long*)(rd + i*32 + 8),
                       *(unsigned long long*)(rd + i*32 + 16),
                       *(unsigned long long*)(rd + i*32 + 24));
            }
            break;
        }
        q += mbi.RegionSize;
        if ((uintptr_t)q < (uintptr_t)mbi.BaseAddress) break;
    }
    fflush(stdout);
    g_hits++;
    if (g_hits >= 6) { printf("[dbg] too many exceptions, exiting\n"); ExitProcess(3); }
    return EXCEPTION_CONTINUE_SEARCH; /* passive: let the OS deal with it */
}

int main(int argc, char** argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc != 2) { printf("usage\n"); return 1; }
    HANDLE f = CreateFileA(argv[1], GENERIC_READ, FILE_SHARE_READ, NULL,
                           OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) { printf("open failed %lu\n", GetLastError()); return 1; }
    DWORD size = GetFileSize(f, NULL), n = 0;
    unsigned char* staging = (unsigned char*)VirtualAlloc(
        NULL, size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!staging) { printf("alloc failed\n"); return 1; }
    if (!ReadFile(f, staging, size, &n, NULL) || n != size) { printf("read failed\n"); return 1; }
    CloseHandle(f);
    g_base = staging;
    printf("[dbg] staged %lu bytes at %p\n", size, staging);
    AddVectoredExceptionHandler(1, veh);
    HANDLE th = CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)staging, NULL, 0, NULL);
    if (!th) { printf("[dbg] thread failed %lu\n", GetLastError()); return 1; }
    printf("[dbg] blob on CreateThread + VEH present\n");
    WaitForSingleObject(th, 30000);
    printf("[dbg] thread exited or timeout\n");
    return 0;
}
