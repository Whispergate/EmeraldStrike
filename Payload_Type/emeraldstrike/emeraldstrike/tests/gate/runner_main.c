// P2 gate runner main-thread mode: the blob runs ON THE MAIN THREAD
// (stock-loader semantics: LoadLibrary/entry-thread execution), the sweep
// runs on a helper thread. The START reason blocks in agent_main, keeping
// the process alive - exactly CS/UDRL stage-0 semantics.
#include <windows.h>
#include <stdio.h>

static int g_done = 0;

static DWORD WINAPI sweep_thread(LPVOID unused) {
    (void)unused;
    MEMORY_BASIC_INFORMATION mbi;
    for (int round = 0; round < 15 && !g_done; round++) {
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
        fflush(stdout);
        Sleep(2000);
    }
    return 0;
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
    printf("[runner_main] blob %lu bytes staged RWX at %p, main-thread entry\n", size, staging);
    fflush(stdout);

    HANDLE sw = CreateThread(NULL, 0, sweep_thread, NULL, 0, NULL);
    (void)sw;
    ((void(*)(void))staging)();   /* blocks in agent_main (START reason) */
    g_done = 1;
    printf("[runner_main] blob returned\n");
    return 0;
}
