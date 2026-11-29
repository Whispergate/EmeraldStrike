// Minimal LoadLibraryA-from-unregistered-memory repro:
// PEB-walk kernel32 (raw offsets), raw-resolve LoadLibraryA, call it with a
// plain stack string, print the handle. If this crashes the same way, the
// environment kills ANY loader call from non-module memory.
#include <windows.h>
#include <stdio.h>

typedef void* (*fnLoadLibraryA)(const char*);

int main(int argc, char** argv) {
    (void)argc; (void)argv;
    setvbuf(stdout, NULL, _IONBF, 0);
    // raw PEB walk for kernel32 (bootstrap-proven offsets)
    unsigned long long peb = (unsigned long long)__readgsqword(0x60);
    unsigned long long ldr  = *(unsigned long long*)(peb + 0x18);
    unsigned long long head = ldr + 0x20;
    unsigned long long link = *(unsigned long long*)head;
    unsigned long long k32 = 0;
    int guard = 0;
    while (link != head && guard++ < 32) {
        unsigned long long entry = link - 0x10;
        unsigned short nlen = *(unsigned short*)(entry + 0x58);
        unsigned long long nbuf = *(unsigned long long*)(entry + 0x60);
        char name[32];
        int j = 0;
        for (; j < nlen / 2 && j < 30; j++) name[j] = (char)*(unsigned short*)(nbuf + j * 2);
        name[j] = 0;
        if ((name[0]|0x20)=='k' && (name[1]|0x20)=='e' && (name[2]|0x20)=='r' &&
            (name[3]|0x20)=='n' && (name[4]|0x20)=='e' && (name[5]|0x20)=='l' &&
            (name[6]|0x20)=='3' && (name[7]|0x20)=='2' && name[8]=='.') {
            k32 = *(unsigned long long*)(entry + 0x30);
            break;
        }
        link = *(unsigned long long*)(entry + 0x10);
    }
    printf("[mini] kernel32 = %llx\n", k32);

    // raw export resolve for LoadLibraryA (djb2)
    unsigned char* p = (unsigned char*)k32;
    unsigned int lfanew = *(unsigned int*)(p + 0x3C);
    unsigned char* nt = p + lfanew;
    unsigned int exp_rva = *(unsigned int*)(nt + 0x88);
    unsigned char* e = p + exp_rva;
    unsigned int n_names = *(unsigned int*)(e + 0x18);
    unsigned int fn_rva  = *(unsigned int*)(e + 0x1C);
    unsigned int nm_rva  = *(unsigned int*)(e + 0x20);
    unsigned int or_rva  = *(unsigned int*)(e + 0x24);
    fnLoadLibraryA pLLA = 0;
    unsigned long long want = 0;
    { const char* s = "LoadLibraryA"; unsigned long long h = 5381;
      while (*s) h = ((h << 5) + h) + (unsigned char)*s++; want = h; }
    for (unsigned int i = 0; i < n_names; i++) {
        const char* nm = (const char*)(p + *(unsigned int*)(p + nm_rva + i * 4));
        unsigned long long h = 5381;
        for (const char* s2 = nm; *s2; s2++) h = ((h << 5) + h) + (unsigned char)*s2;
        if (h == want) {
            unsigned short ord = *(unsigned short*)(p + or_rva + i * 2);
            pLLA = (fnLoadLibraryA)(p + *(unsigned int*)(p + fn_rva + (unsigned int)ord * 4));
            break;
        }
    }
    printf("[mini] LoadLibraryA = %p\n", (void*)pLLA);
    if (!pLLA) return 1;

    char dll[] = "advapi32.dll";   // stack string
    printf("[mini] calling LoadLibraryA(\"advapi32.dll\") from a VirtualAlloc'd stub...\n");

    // PIC stub: mov rcx, <str>; mov rax, <lla>; call rax; ret
    // (call INSIDE the stub: LoadLibraryA's return address = the stub =
    //  UNREGISTERED memory, exactly the mapped-agent call context)
    unsigned char stub[32];
    int n = 0;
    stub[n++] = 0x48; stub[n++] = 0xB9;
    *(unsigned long long*)(stub + n) = (unsigned long long)dll; n += 8;
    stub[n++] = 0x48; stub[n++] = 0xB8;
    *(unsigned long long*)(stub + n) = (unsigned long long)pLLA; n += 8;
    stub[n++] = 0xFF; stub[n++] = 0xD0;   // call rax
    stub[n++] = 0xC3;                     // ret

    void* page = VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    unsigned char* code = (unsigned char*)page;
    for (int i = 0; i < n; i++) code[i] = stub[i];
    printf("[mini] stub at %p (%d bytes)\n", page, n);

    void* h = ((void*(*)(void))page)();
    printf("[mini] handle = %p  %s\n", h, h ? "LOADED OK" : "FAILED (GetLastError path)");
    return 0;
}
