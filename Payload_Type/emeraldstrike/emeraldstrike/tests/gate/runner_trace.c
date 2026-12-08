// runner_trace.c — stages a blob like runner_main, but installs an
// unhandled-exception filter that prints the faulting RIP relative to the
// blob base (offset into the staged image) plus the exception code, so a
// crashing loader can be bisected without a debugger.
#include <windows.h>
#include <stdio.h>

static BYTE* g_base = NULL;
static SIZE_T g_size = 0;

static LONG WINAPI TraceFilter(EXCEPTION_POINTERS* ep) {
    ULONG64 rip = (ULONG64)ep->ExceptionRecord->ExceptionAddress;
    printf("\n[TRACE] exception code=0x%08lx at %p",
           ep->ExceptionRecord->ExceptionCode, (void*)rip);
    if (g_base && rip >= (ULONG64)g_base && rip < (ULONG64)g_base + g_size)
        printf(" -> blob+0x%llx", rip - (ULONG64)g_base);
    printf("\n[TRACE] rax=%llx rbx=%llx rcx=%llx rdx=%llx rsi=%llx rdi=%llx\n",
        (unsigned long long)ep->ContextRecord->Rax,
        (unsigned long long)ep->ContextRecord->Rbx,
        (unsigned long long)ep->ContextRecord->Rcx,
        (unsigned long long)ep->ContextRecord->Rdx,
        (unsigned long long)ep->ContextRecord->Rsi,
        (unsigned long long)ep->ContextRecord->Rdi);
    fflush(stdout);
    return EXCEPTION_CONTINUE_SEARCH;
}

int main(int argc, char** argv) {
    if (argc != 2) { printf("usage: %s <blob.bin>\n", argv[0]); return 1; }
    HANDLE f = CreateFileA(argv[1], GENERIC_READ, FILE_SHARE_READ, NULL,
                           OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) { printf("open failed %lu\n", GetLastError()); return 1; }
    DWORD size = GetFileSize(f, NULL), n = 0;
    BYTE* staging = (BYTE*)VirtualAlloc(NULL, size, MEM_COMMIT | MEM_RESERVE,
                                        PAGE_EXECUTE_READWRITE);
    if (!staging) { printf("alloc failed\n"); return 1; }
    if (!ReadFile(f, staging, size, &n, NULL) || n != size) { printf("read failed\n"); return 1; }
    CloseHandle(f);
    setvbuf(stdout, NULL, _IONBF, 0);   // loader shares this CRT; keep its vprintf output alive past crashes
    g_base = staging; g_size = size;
    printf("[runner_trace] blob %lu bytes at %p\n", size, staging);
    fflush(stdout);
    SetUnhandledExceptionFilter(TraceFilter);
    ((void(*)(void))staging)();
    printf("[runner_trace] blob returned\n");
    return 0;
}
