// utils.cc — CRT-free allocator/string utility layer over the instance heap.
// Signatures are frozen by include/common.h and match v1-reference exactly
// (implementations extracted verbatim from v1-reference/src/main.cc).
// NOTE for -nostdlib builds: the extern "C" memset/memcpy/___chkstk_ms
// compiler-intrinsic shims from v1 main.cc:73-90 are NOT defined here —
// they are process-wide, not instance-scoped, and belong to the W2
// main.cc port. Defining them in both TUs would be a duplicate symbol.

#include "common.h"

// ─── Memory (instance heap) ───

PVOID es_malloc(PINSTANCE inst, SIZE_T size) {
    return inst->Win32.HeapAlloc(inst->Win32.GetProcessHeap(), HEAP_ZERO_MEMORY, size);
}

PVOID es_realloc(PINSTANCE inst, PVOID ptr, SIZE_T size) {
    if (!ptr) return es_malloc(inst, size);
    return inst->Win32.HeapReAlloc(inst->Win32.GetProcessHeap(), HEAP_ZERO_MEMORY, ptr, size);
}

VOID es_free(PINSTANCE inst, PVOID ptr) {
    if (ptr) inst->Win32.HeapFree(inst->Win32.GetProcessHeap(), 0, ptr);
}

// ─── Byte-wise memory ops (no CRT) ───

VOID es_memcpy(PVOID dst, const PVOID src, SIZE_T len) {
    BYTE* d = (BYTE*)dst;
    BYTE* s = (BYTE*)src;
    for (SIZE_T i = 0; i < len; i++) d[i] = s[i];
}

VOID es_memset(PVOID dst, int val, SIZE_T len) {
    BYTE* d = (BYTE*)dst;
    for (SIZE_T i = 0; i < len; i++) d[i] = (BYTE)val;
}

// ─── Strings (no CRT) ───

int es_strlen(const char* s) {
    int n = 0;
    while (s[n]) n++;
    return n;
}

VOID es_strcpy(char* dst, const char* src) {
    while (*src) *dst++ = *src++;
    *dst = 0;
}

int es_strcmp(const char* a, const char* b) {
    while (*a && *a == *b) { a++; b++; }
    return (unsigned char)*a - (unsigned char)*b;
}
