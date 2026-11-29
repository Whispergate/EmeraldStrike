// G5 migrate gate sacrificial host: a plain, non-CFG (mingw-built)
// long-running process to migrate INTO. CreateRemoteThread validates its
// start address against the CFG bitmap on CFG-enabled processes; a
// VirtualAllocEx'd blob is never in that bitmap, so the gate needs a
// non-CFG target (the operator picks the target in real ops; CFG
// fail-fast semantics are documented with migrate).
#include <windows.h>
int main(void) {
    Sleep(INFINITE);
    return 0;
}
