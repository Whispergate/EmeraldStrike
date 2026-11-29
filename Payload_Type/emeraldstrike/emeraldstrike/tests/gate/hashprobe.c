// Deterministic probe of the agent's ACTUAL hash functions against the
// H_ constants: no guessing, compile the same code.
#include <stdio.h>
typedef unsigned int DWORD;

// exact copy of src/core/main.cc hash_string_djb2
static DWORD hash_string_djb2(const char* str) {
    DWORD hash = 8527;           // H_MAGIC_KEY
    int c;
    while ((c = *str++))
        hash = ((hash << 7) + hash) + c;   // H_MAGIC_SEED = 7
    return hash;
}

int main() {
    const char* names[] = {
        "LoadLibraryA", "GetCurrentProcessId", "GetProcAddress",
        "VirtualAlloc", "CreateRemoteThread", "OpenProcess",
        "VirtualAllocEx", "WriteProcessMemory", "VirtualProtectEx",
        "GetTickCount", "kernel32.dll", "ntdll.dll",
        0 };
    for (int i = 0; names[i]; i++)
        printf("%-22s 0x%08x\n", names[i], hash_string_djb2(names[i]));
    return 0;
}
