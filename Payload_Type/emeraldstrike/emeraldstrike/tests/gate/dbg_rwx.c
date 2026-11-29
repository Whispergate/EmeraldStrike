// P2 gate debug runner: unbuffered stdout + staged prints, so a crash
// inside the blob leaves a trail. Usage: dbg_rwx.exe <blob.bin>
#include <windows.h>
#include <stdio.h>

int main(int argc, char** argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc != 2) { printf("usage\n"); return 1; }
    HANDLE f = CreateFileA(argv[1], GENERIC_READ, FILE_SHARE_READ, NULL,
                           OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) { printf("open failed %lu\n", GetLastError()); return 1; }
    DWORD size = GetFileSize(f, NULL), n = 0;
    printf("[dbg] blob size %lu\n", size);
    unsigned char* staging = (unsigned char*)VirtualAlloc(
        NULL, size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!staging) { printf("alloc failed %lu\n", GetLastError()); return 1; }
    if (!ReadFile(f, staging, size, &n, NULL) || n != size) { printf("read failed\n"); return 1; }
    CloseHandle(f);
    printf("[dbg] staged at %p, first bytes: %02x %02x %02x %02x\n",
           staging, staging[0], staging[1], staging[2], staging[3]);
    printf("[dbg] creating thread -> jumping into bootstrap\n");
    HANDLE th = CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)staging, NULL, 0, NULL);
    if (!th) { printf("thread failed %lu\n", GetLastError()); return 1; }
    printf("[dbg] thread created, waiting\n");
    WaitForSingleObject(th, 10000);
    DWORD ec = 0; GetExitCodeThread(th, &ec);
    printf("[dbg] thread exit %lu (STILL_ACTIVE=259)\n", ec);
    return 0;
}
