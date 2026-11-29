// P2 gate runner: naive RWX staging (the "any loader works" test).
// The bootstrap must tolerate this: it only READS its own bytes.
// Usage: runner_rwx.exe <blob.bin>
//
// Spawns the blob on a thread, then sweeps the process for RWX pages
// every 2s: the ONLY RWX region must be this runner's own staging page.
#include <windows.h>
#include <stdio.h>

typedef void(*entry_t)(void);

static void sweep(void) {
    MEMORY_BASIC_INFORMATION mbi;
    unsigned char* p = NULL;
    int rwx = 0, rx = 0, rw = 0;
    while (VirtualQuery(p, &mbi, sizeof(mbi)) == sizeof(mbi)) {
        if (mbi.State == MEM_COMMIT) {
            if (mbi.Protect == PAGE_EXECUTE_READWRITE) {
                rwx++;
                printf("[SWEEP] RWX region base=%p size=0x%zx\n",
                       mbi.BaseAddress, mbi.RegionSize);
            } else if (mbi.Protect == PAGE_EXECUTE_READ) rx++;
            else if (mbi.Protect == PAGE_READWRITE) rw++;
        }
        p += mbi.RegionSize;
        if ((uintptr_t)p < (uintptr_t)mbi.BaseAddress) break;
    }
    printf("[SWEEP] RX=%d RW=%d RWX=%d\n", rx, rw, rwx);
}

int main(int argc, char** argv) {
    if (argc != 2) { printf("usage: %s <blob.bin>\n", argv[0]); return 1; }
    HANDLE f = CreateFileA(argv[1], GENERIC_READ, FILE_SHARE_READ, NULL,
                           OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) { printf("open failed %lu\n", GetLastError()); return 1; }
    DWORD size = GetFileSize(f, NULL), n = 0;
    unsigned char* staging = (unsigned char*)VirtualAlloc(
        NULL, size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!staging) { printf("alloc failed\n"); return 1; }
    if (!ReadFile(f, staging, size, &n, NULL) || n != size) { printf("read failed\n"); return 1; }
    CloseHandle(f);
    printf("[runner_rwx] blob %lu bytes staged RWX at %p\n", size, staging);

    HANDLE th = CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)staging, NULL, 0, NULL);
    if (!th) { printf("thread failed %lu\n", GetLastError()); return 1; }
    for (int i = 0; i < 15; i++) { Sleep(2000); sweep(); }
    printf("[runner_rwx] exiting\n");
    return 0;
}
