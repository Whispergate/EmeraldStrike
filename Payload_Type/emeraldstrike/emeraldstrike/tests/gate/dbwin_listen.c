// dbwin_listen.c — capture OutputDebugStringA/W output from any process on
// the machine via the standard DBWIN_BUFFER protocol. Run while testing.
#include <windows.h>
#include <stdio.h>

int main(void) {
    HANDLE buf = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE,
                                    0, 4096, "DBWIN_BUFFER");
    if (!buf) { printf("map failed %lu\n", GetLastError()); return 1; }
    LPSTR view = (LPSTR)MapViewOfFile(buf, FILE_MAP_READ, 0, 0, 4096);
    HANDLE data_ready = CreateEventA(NULL, FALSE, FALSE, "DBWIN_DATA_READY");
    HANDLE buffer_ready = CreateEventA(NULL, TRUE, TRUE, "DBWIN_BUFFER_READY");
    if (!view || !data_ready || !buffer_ready) { printf("sync failed %lu\n", GetLastError()); return 1; }
    printf("[dbwin] listening\n"); fflush(stdout);
    for (;;) {
        if (WaitForSingleObject(data_ready, 60000) != WAIT_OBJECT_0) { fflush(stdout); continue; }
        DWORD pid = *(DWORD*)view;
        printf("[ods:%lu] %s\n", pid, view + sizeof(DWORD));
        fflush(stdout);
    }
}
