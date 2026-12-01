// Standalone test of the sleepmask COFF: map it like the agent loader does,
// call sleep_mask with a fake BEACON_INFO + FUNCTION_CALL (Sleep 300ms),
// verify heap record got XOR-masked during the call.
#include <windows.h>
#include <stdio.h>

typedef unsigned long long u64;
typedef struct { char* ptr; size_t size; } HEAP_RECORD;
typedef struct {
    unsigned int version;
    char* sleep_mask_ptr; unsigned int sleep_mask_text_size, sleep_mask_total_size;
    char* beacon_ptr; HEAP_RECORD* heap_records; char mask[13];
    void* allocatedMemory[6]; // pad roughly; not touched by mask
} BEACON_INFO;
typedef struct { void* functionPtr; int function; int numOfArgs; u64 args[10]; int bMask; u64 retValue; } FUNCTION_CALL;

int main(void) {
    FILE* f = fopen("sleepmask.x64.o", "rb");
    if (!f) { printf("no coff\n"); return 1; }
    static BYTE coff[65536]; size_t len = fread(coff, 1, sizeof(coff), f); fclose(f);
    printf("coff %zu bytes\n", len);
    unsigned short nsec = *(unsigned short*)(coff + 2);
    unsigned int text_raw = 0, text_ptr = 0;
    for (int i = 0; i < nsec; i++) {
        BYTE* sh = coff + 20 + i * 40;
        if (memcmp(sh, ".text", 6) == 0) {
            text_raw = *(unsigned int*)(sh + 16);
            text_ptr = *(unsigned int*)(sh + 20);
        }
    }
    printf(".text raw=%u ptr=%u\n", text_raw, text_ptr);
    void* img = VirtualAlloc(NULL, 0x10000, MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE);
    memcpy(img, coff + text_ptr, text_raw);   // .text raw
    DWORD old;
    VirtualProtect(img, 0x10000, PAGE_EXECUTE_READ, &old);
    void (*mask)(BEACON_INFO*, FUNCTION_CALL*) = (void (*)(BEACON_INFO*, FUNCTION_CALL*))img;

    static char secret[32] = "TOP-SECRET-HEAP-DATA-0001";
    HEAP_RECORD hr[2] = { { secret, 24 }, { NULL, 0 } };
    BEACON_INFO bi; memset(&bi, 0, sizeof(bi));
    bi.heap_records = hr;
    memcpy(bi.mask, "\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\xcc\xdd", 13);
    FUNCTION_CALL fc; memset(&fc, 0, sizeof(fc));
    fc.functionPtr = (void*)Sleep; fc.function = 19; fc.numOfArgs = 1; fc.args[0] = 300;

    printf("before: %.24s\n", secret); fflush(stdout);
#ifdef STATIC_MASK
    {
        extern void sleep_mask(BEACON_INFO*, FUNCTION_CALL*);
        printf("static mask\n"); fflush(stdout);
        sleep_mask(&bi, &fc);
        printf("mask returned\n"); fflush(stdout);
    }
#else
    printf("calling mask at %p\n", (void*)mask); fflush(stdout);
    mask(&bi, &fc);
#endif
    printf("mask returned\n"); fflush(stdout);
    printf("after:  %.24s\n", secret);
    printf(strcmp(secret, "TOP-SECRET-HEAP-DATA-0001") == 0 ? "MASK-OK (restored)\n" : "MASK-FAIL\n");
    return 0;
}
