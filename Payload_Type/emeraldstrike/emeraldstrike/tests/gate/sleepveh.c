// G5 migrate TARGET with VEH: Sleep(INFINITE) host that reports any crash
// from the migrated instance injected into it.
#include <windows.h>
#include <stdio.h>

static LONG WINAPI veh(struct _EXCEPTION_POINTERS* ep) {
    printf("[target-veh] code=0x%08lx addr=%p target=0x%llx\n",
           ep->ExceptionRecord->ExceptionCode,
           ep->ExceptionRecord->ExceptionAddress,
           (unsigned long long)ep->ExceptionRecord->ExceptionInformation[1]);
    fflush(stdout);
    return EXCEPTION_CONTINUE_SEARCH;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    AddVectoredExceptionHandler(1, veh);
    printf("[target] %lu running\n", GetCurrentProcessId());
    Sleep(INFINITE);
    return 0;
}
