// P2 gate runner: RW staging + RX flip before entry (the zero-RWX test).
// The bootstrap needs no write access to its own image: it writes only to
// memory it allocates itself. Usage: runner_rw2rx.exe <blob.bin>
#include <windows.h>
#include <stdio.h>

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
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc != 2) { printf("usage: %s <blob.bin>\n", argv[0]); return 1; }
    HANDLE f = CreateFileA(argv[1], GENERIC_READ, FILE_SHARE_READ, NULL,
                           OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) { printf("open failed %lu\n", GetLastError()); return 1; }
    DWORD size = GetFileSize(f, NULL), n = 0;
    unsigned char* staging = (unsigned char*)VirtualAlloc(
        NULL, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!staging) { printf("alloc failed\n"); return 1; }
    if (!ReadFile(f, staging, size, &n, NULL) || n != size) { printf("read failed\n"); return 1; }
    CloseHandle(f);
    DWORD old = 0;
    if (!VirtualProtect(staging, size, PAGE_EXECUTE_READ, &old)) {
        printf("protect failed %lu\n", GetLastError()); return 1;
    }
    printf("[runner_rw2rx] blob %lu bytes staged RW, flipped RX at %p\n", size, staging);

    HANDLE th = CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)staging, NULL, 0, NULL);
    if (!th) { printf("thread failed %lu\n", GetLastError()); return 1; }
    for (int i = 0; i < 15; i++) { Sleep(2000); sweep(); }
    printf("[runner_rw2rx] exiting\n");
    return 0;
}
