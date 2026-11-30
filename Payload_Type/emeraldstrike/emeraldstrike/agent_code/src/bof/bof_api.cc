// EmeraldStrike v2 — classic Beacon API callbacks (src/bof/bof_api.cc, P3 W-A)
//
// Implements the classic BOF API surface (bof-vs beacon.h, CS 4.x) as agent
// callbacks for the COFF loader's symbol class (a): Beacon*/toWideChar.
//
// Layout rules honored here:
//  - no CRT (-nostdlib): the printf subset is a local implementation; the
//    only compiler dependency is <stdarg.h> (GCC builtins, no CRT link).
//  - datap/formatp structs are redeclared locally (byte-identical to the
//    frozen beacon.h layout: { original, buffer, length, size }) because
//    beacon.h declares the API DECLSPEC_IMPORT (dllimport) — defining a
//    dllimport function is ill-formed.
//  - implemented set (W-A): DataParse/Ptr/Int/Short/Length/Extract,
//    FormatAlloc/Reset/Append/Printf/ToString/Free/FormatInt,
//    Output/Printf (wired to the task response capture buffer,
//    CALLBACK_OUTPUT 0x0 / CALLBACK_ERROR 0x0d, outputs concatenate),
//    IsAdmin (FALSE), toWideChar (MultiByteToWideChar via Win32 table).
//  - documented-unimplemented set (spawn/inject, syscalls, datastore, KV,
//    Gate, Information, Download, token): resolved to a generic failure
//    stub returning 0 — NEVER null (a BOF calling a null pointer crashes
//    the agent).
//  - the .data/.rdata discipline: every API name compared in
//    bof_api_resolve goes through XSTR stack strings (no .rdata names).

#include "config.h"
#if defined(INCLUDE_CMD_INLINE_EXECUTE) || defined(INCLUDE_CMD_EXECUTE_BOFPE)

#include "bof_loader.h"
#include <stdarg.h>

// CALLBACK_OUTPUT 0x0, CALLBACK_ERROR 0x0d (frozen beacon.h values)
#define BK_CALLBACK_OUTPUT 0x0
#define BK_CALLBACK_ERROR  0x0d

// Frozen datap/formatp layout (beacon.h): { original, buffer, length, size }
typedef struct _BK_DATAP {
    char* original;
    char* buffer;
    int   length;
    int   size;
} BK_DATAP;

typedef struct _BK_FORMATP {
    char* original;
    char* buffer;
    int   length;
    int   size;
} BK_FORMATP;

// ─── Output capture ────────────────────────────────────────────────────────

static BOOL g_bk_error = FALSE;   // CALLBACK_ERROR seen since last reset

VOID bof_capture_reset(PINSTANCE inst) {
    if (inst->BofOutput) {
        es_free(inst, inst->BofOutput);
        inst->BofOutput = NULL;
    }
    inst->BofOutputLen = 0;
    inst->BofOutputCap = 0;
    g_bk_error = FALSE;
}

BOOL bof_capture_had_error(void) {
    return g_bk_error;
}

BOOL bof_capture_append(PINSTANCE inst, const char* data, int len) {
    if (!data || len <= 0) return TRUE;
    if (inst->BofOutputLen + (DWORD)len > inst->BofOutputCap) {
        DWORD new_cap = inst->BofOutputCap ? inst->BofOutputCap : 256;
        while (new_cap < inst->BofOutputLen + (DWORD)len) new_cap *= 2;
        char* nb = (char*)es_realloc(inst, inst->BofOutput, new_cap);
        if (!nb) return FALSE;
        inst->BofOutput   = nb;
        inst->BofOutputCap = new_cap;
    }
    es_memcpy(inst->BofOutput + inst->BofOutputLen, (PVOID)data, (SIZE_T)len);
    inst->BofOutputLen += (DWORD)len;
    return TRUE;
}

// ─── No-CRT printf subset ───────────────────────────────────────────────────
// Supports: %[flags][width][.prec][length]conv
//   flags  : '-' '0' '+' ' ' '#'
//   width  : digits or '*'   prec: '.' digits or '*'
//   length : hh h l ll L z j t   conv: d i u o x X c s p %
// Unsupported conversions (e.g. %f) are skipped silently - a BOF relying on
// them still runs (CS truncates garbage the same way classically).
// Returns the number of characters the formatted output needs (excluding
// the NUL); output is NUL-terminated when it fits.

typedef struct _BK_OBUF {
    char* p;
    char* end;      // one past the last writable byte (NUL slot reserved)
    int   total;    // chars produced, including truncated ones
} BK_OBUF;

static VOID _bk_putc(BK_OBUF* o, char c) {
    if (o->p < o->end) *o->p++ = c;
    o->total++;
}

static VOID _bk_puts(BK_OBUF* o, const char* s, int len) {
    for (int i = 0; i < len; i++) _bk_putc(o, s[i]);
}

static VOID _bk_putnum(BK_OBUF* o, unsigned long long v, int base, int upper,
                       int width, int zero_pad, int left_align) {
    char tmp[24];
    int n = 0;
    if (v == 0) tmp[n++] = '0';
    while (v) {
        unsigned d = (unsigned)(v % (unsigned long long)base);
        tmp[n++] = (char)(d < 10 ? '0' + d : (upper ? 'A' : 'a') + (d - 10));
        v /= (unsigned long long)base;
    }
    int pad = width > n ? width - n : 0;
    if (left_align) {
        for (int i = n - 1; i >= 0; i--) _bk_putc(o, tmp[i]);
        while (pad-- > 0) _bk_putc(o, ' ');
    } else {
        while (pad-- > 0) _bk_putc(o, zero_pad ? '0' : ' ');
        for (int i = n - 1; i >= 0; i--) _bk_putc(o, tmp[i]);
    }
}

static int _bk_vsnprintf(char* dst, int cap, const char* fmt, va_list ap) {
    if (!dst || cap <= 0) return -1;
    BK_OBUF ob;
    ob.p = dst;
    ob.end = dst + cap - 1;
    ob.total = 0;

    for (const char* f = fmt; *f; f++) {
        if (*f != '%') { _bk_putc(&ob, *f); continue; }
        f++;
        if (!*f) break;
        if (*f == '%') { _bk_putc(&ob, '%'); continue; }

        // flags
        int left_align = 0, zero_pad = 0, plus = 0, space = 0;
        for (;; f++) {
            if (*f == '-') left_align = 1;
            else if (*f == '0') zero_pad = 1;
            else if (*f == '+') plus = 1;
            else if (*f == ' ') space = 1;
            else break;
        }
        // width
        int width = 0;
        if (*f == '*') { width = va_arg(ap, int); f++; }
        else while (*f >= '0' && *f <= '9') { width = width * 10 + (*f - '0'); f++; }
        // precision
        int prec = -1;
        if (*f == '.') {
            f++;
            prec = 0;
            if (*f == '*') { prec = va_arg(ap, int); f++; }
            else while (*f >= '0' && *f <= '9') { prec = prec * 10 + (*f - '0'); f++; }
        }
        // length modifiers (win64: int/long = 32-bit, ll/z/j/t/L = 64-bit)
        int big = 0;
        for (;;) {
            if (*f == 'l') { big |= 1; f++; if (*f == 'l') { big |= 2; f++; } continue; }
            if (*f == 'z' || *f == 'j' || *f == 't' || *f == 'L') { big = 3; f++; continue; }
            if (*f == 'h') { f++; if (*f == 'h') f++; continue; }  // value stays 32-bit
            break;
        }

        char conv = *f;
        if (!conv) break;
        switch (conv) {
            case 'd':
            case 'i': {
                long long sv;
                unsigned long long uv;
                if (big >= 2 || big == 3) { sv = va_arg(ap, long long); }
                else if (big == 1)        { sv = (long long)(long)va_arg(ap, int); }
                else                      { sv = (long long)va_arg(ap, int); }
                int neg = sv < 0;
                if (neg) uv = (unsigned long long)(-(sv + 1)) + 1ULL;
                else     uv = (unsigned long long)sv;
                // sign consumes one width column
                int w2 = width > 0 ? width - 1 : 0;
                if (neg)      _bk_putc(&ob, '-');
                else if (plus) _bk_putc(&ob, '+');
                else if (space) _bk_putc(&ob, ' ');
                _bk_putnum(&ob, uv, 10, 0, w2 > 0 ? w2 : 0, zero_pad, left_align);
                break;
            }
            case 'u':
            case 'o':
            case 'x':
            case 'X': {
                unsigned long long uv;
                if (big >= 2 || big == 3) uv = va_arg(ap, unsigned long long);
                else if (big == 1)        uv = (unsigned long long)(unsigned long)va_arg(ap, unsigned int);
                else                      uv = (unsigned long long)va_arg(ap, unsigned int);
                int base = (conv == 'u') ? 10 : (conv == 'o') ? 8 : 16;
                _bk_putnum(&ob, uv, base, conv == 'X', width, zero_pad, left_align);
                break;
            }
            case 'c': {
                char c = (char)va_arg(ap, int);
                if (width > 1 && !left_align) { int pad = width - 1; while (pad-- > 0) _bk_putc(&ob, ' '); }
                _bk_putc(&ob, c);
                if (width > 1 && left_align) { int pad = width - 1; while (pad-- > 0) _bk_putc(&ob, ' '); }
                break;
            }
            case 's': {
                const char* s = va_arg(ap, const char*);
                if (!s) s = "(null)";
                int sl = es_strlen(s);
                if (prec >= 0 && prec < sl) sl = prec;
                if (width > sl && !left_align) { int pad = width - sl; while (pad-- > 0) _bk_putc(&ob, ' '); }
                _bk_puts(&ob, s, sl);
                if (width > sl && left_align) { int pad = width - sl; while (pad-- > 0) _bk_putc(&ob, ' '); }
                break;
            }
            case 'p': {
                void* v = va_arg(ap, void*);
                if (!v) { _bk_puts(&ob, "(nil)", 5); break; }
                _bk_putc(&ob, '0');
                _bk_putc(&ob, 'x');
                _bk_putnum(&ob, (unsigned long long)(uintptr_t)v, 16, 0, 16, 1, 0);
                break;
            }
            default:
                // unknown conversion: skip (both the % and the conv char
                // are consumed; nothing is emitted)
                break;
        }
    }

    *ob.p = 0;
    return ob.total;
}

// Format into a freshly es_malloc'd buffer (growing retry loop). Caller
// es_frees. Returns NULL on allocation failure.
static char* _bk_format_heap(PINSTANCE inst, const char* fmt, va_list ap, int* out_len) {
    DWORD cap = 256;
    int n = -1;
    char* buf = NULL;
    for (int attempt = 0; attempt < 12; attempt++) {   // cap 256..1MB
        buf = (char*)es_malloc(inst, cap);
        if (!buf) return NULL;
        va_list ap2;
        va_copy(ap2, ap);
        n = _bk_vsnprintf(buf, (int)cap, fmt, ap2);
        va_end(ap2);
        if (n >= 0 && (DWORD)n < cap) break;
        es_free(inst, buf);
        buf = NULL;
        cap *= 2;
    }
    if (out_len) *out_len = buf ? n : 0;
    return buf;
}

// ─── Data API (big-endian consumers — frozen bof_pack contract) ──────────────

static VOID bk_BeaconDataParse(BK_DATAP* parser, char* buffer, int size) {
    parser->original = buffer;
    parser->buffer   = buffer;
    parser->size     = size;
    parser->length   = size;
}

static char* bk_BeaconDataPtr(BK_DATAP* parser, int size) {
    if (!parser->buffer || parser->length < size || size < 0) return NULL;
    char* r = parser->buffer;
    parser->buffer += size;
    parser->length -= size;
    return r;
}

static int bk_BeaconDataInt(BK_DATAP* parser) {
    if (!parser->buffer || parser->length < 4) return 0;
    BYTE* b = (BYTE*)parser->buffer;
    int v = ((int)b[0] << 24) | ((int)b[1] << 16) | ((int)b[2] << 8) | (int)b[3];
    parser->buffer += 4;
    parser->length -= 4;
    return v;
}

static short bk_BeaconDataShort(BK_DATAP* parser) {
    if (!parser->buffer || parser->length < 2) return 0;
    BYTE* b = (BYTE*)parser->buffer;
    short v = (short)(((int)b[0] << 8) | (int)b[1]);
    parser->buffer += 2;
    parser->length -= 2;
    return v;
}

static int bk_BeaconDataLength(BK_DATAP* parser) {
    return parser->length;
}

static char* bk_BeaconDataExtract(BK_DATAP* parser, int* size) {
    int len = bk_BeaconDataInt(parser);
    if (len < 0 || parser->length < len) {
        if (size) *size = 0;
        return NULL;
    }
    char* r = parser->buffer;
    parser->buffer += len;
    parser->length -= len;
    if (size) *size = len;
    return r;
}

// ─── Format API (mock.cpp-compatible semantics) ──────────────────────────────

static VOID bk_BeaconFormatAlloc(BK_FORMATP* format, int maxsz) {
    PINSTANCE inst = EMERALDSTRIKE_INSTANCE;
    if (format->original) {
        es_free(inst, format->original);
        format->original = NULL;
    }
    if (maxsz <= 0) maxsz = 1;
    format->original = (char*)es_malloc(inst, (SIZE_T)maxsz);
    format->buffer   = format->original;
    format->length   = format->original ? maxsz : 0;
    format->size     = format->original ? maxsz : 0;
}

static VOID bk_BeaconFormatReset(BK_FORMATP* format) {
    format->buffer = format->original;
    format->length = format->size;
}

static VOID bk_BeaconFormatFree(BK_FORMATP* format) {
    PINSTANCE inst = EMERALDSTRIKE_INSTANCE;
    if (format->original) es_free(inst, format->original);
    format->original = NULL;
    format->buffer = NULL;
    format->length = 0;
    format->size = 0;
}

static VOID bk_BeaconFormatAppend(BK_FORMATP* format, const char* text, int len) {
    if (!text || len < 0) return;
    if (len > format->length) len = format->length;   // never overflow
    if (len <= 0) return;
    es_memcpy(format->buffer, (PVOID)text, (SIZE_T)len);
    format->buffer += len;
    format->length -= len;
}

static VOID bk_BeaconFormatPrintf(BK_FORMATP* format, const char* fmt, ...) {
    if (!format->buffer || format->length <= 0) return;
    va_list ap;
    va_start(ap, fmt);
    // Format into the remaining capacity directly (bounded).
    int n = _bk_vsnprintf(format->buffer, format->length, fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    if (n > format->length) n = format->length;
    format->buffer += n;
    format->length -= n;
}

static char* bk_BeaconFormatToString(BK_FORMATP* format, int* size) {
    if (size) *size = format->size - format->length;
    return format->original;
}

static VOID bk_BeaconFormatInt(BK_FORMATP* format, int value) {
    // CS appends the integer as a decimal string.
    char tmp[16];
    int n = 0;
    unsigned int v = (unsigned int)value;
    char rev[16];
    if (value < 0) {
        // magnitude-safe negation without long long math on the stack path
        bk_BeaconFormatAppend(format, "-", 1);
        v = (unsigned int)(-(value + 1)) + 1u;
    }
    if (v == 0) rev[n++] = '0';
    while (v) { rev[n++] = (char)('0' + (v % 10)); v /= 10; }
    for (int i = n - 1; i >= 0; i--) tmp[i] = rev[n - 1 - i];
    bk_BeaconFormatAppend(format, tmp, n);
}

// ─── Output / utility / token ────────────────────────────────────────────────

static VOID bk_BeaconOutput(int type, const char* data, int len) {
    PINSTANCE inst = EMERALDSTRIKE_INSTANCE;
    if (type == BK_CALLBACK_ERROR) g_bk_error = TRUE;
    bof_capture_append(inst, data ? data : "", len > 0 ? len : 0);
}

static VOID bk_BeaconPrintf(int type, const char* fmt, ...) {
    PINSTANCE inst = EMERALDSTRIKE_INSTANCE;
    if (type == BK_CALLBACK_ERROR) g_bk_error = TRUE;
    va_list ap;
    va_start(ap, fmt);
    int n = 0;
    char* buf = _bk_format_heap(inst, fmt, ap, &n);
    va_end(ap);
    if (!buf) return;
    if (n > 0) bof_capture_append(inst, buf, n);
    es_free(inst, buf);
}

static BOOL bk_BeaconIsAdmin(void) {
    return FALSE;   // P3 W-A: no token elevation query
}

static BOOL bk_toWideChar(char* src, wchar_t* dst, int max) {
    PINSTANCE inst = EMERALDSTRIKE_INSTANCE;
    if (!src || !dst || max <= 0) return FALSE;
    // Win32 table field; resolve_apis assigns it from kernel32. Defensive
    // dynamic fallback mirrors cmd_migrate's pattern for unassigned fields.
    fnMultiByteToWideChar pMB2WC = inst->Win32.MultiByteToWideChar;
    if (!pMB2WC && inst->Win32.LoadLibraryA && inst->Win32.GetProcAddress) {
        HMODULE hK32 = inst->Win32.LoadLibraryA(XSTR("kernel32.dll"));
        if (hK32) {
            pMB2WC = (fnMultiByteToWideChar)inst->Win32.GetProcAddress(
                hK32, XSTR("MultiByteToWideChar"));
        }
    }
    if (!pMB2WC) {
        // ASCII fallback: widen losslessly for <0x80 input
        int i = 0;
        for (; src[i] && i < max - 1; i++) {
            unsigned char c = (unsigned char)src[i];
            dst[i] = (c < 0x80) ? (wchar_t)c : L'?';
        }
        dst[i] = 0;
        return TRUE;
    }
    int n = pMB2WC(CP_UTF8, 0, src, -1, dst, max);
    return n != 0;
}

// ─── Generic failure stub ─────────────────────────────────────────────────────
// Resolves every documented-unimplemented import. Returns 0 (FALSE/NULL)
// in RAX, which is a safe result for every BOOL/void/pointer signature in
// the unimplemented set (the caller's view is a failed/no-op call - a null
// FUNCTION POINTER would instead crash the agent).

static ULONG_PTR bk_stub_fail(void) {
    return 0;
}

// ─── CRT thunks ───────────────────────────────────────────────────────────────
// mingw g++ -c objects can reference memcpy/memset/memmove/strlen for
// large or variable-size copies even in no-CRT BOFs. Wired to local loops
// so such BOFs still link (boflint's MSVC equivalent relies on inlining).

static void* bk_memcpy(void* dst, const void* src, size_t n) {
    BYTE* d = (BYTE*)dst;
    const BYTE* s = (const BYTE*)src;
    while (n--) *d++ = *s++;
    return dst;
}

static void* bk_memset(void* dst, int c, size_t n) {
    BYTE* d = (BYTE*)dst;
    while (n--) *d++ = (BYTE)c;
    return dst;
}

static void* bk_memmove(void* dst, const void* src, size_t n) {
    BYTE* d = (BYTE*)dst;
    const BYTE* s = (const BYTE*)src;
    if (d < s) { while (n--) *d++ = *s++; }
    else { d += n; s += n; while (n--) *--d = *--s; }
    return dst;
}

static size_t bk_strlen(const char* s) {
    size_t n = 0;
    while (s && s[n]) n++;
    return n;
}

// ─── Name resolution ──────────────────────────────────────────────────────────
// name arrives WITHOUT the "__imp_" prefix (loader strips it). Every name
// is an XSTR stack string (no .rdata API-name table).

PVOID bof_api_resolve(const char* name) {
    if (!name) return NULL;

    // Data API
    if (es_strcmp(name, XSTR("BeaconDataParse")) == 0)   return (PVOID)bk_BeaconDataParse;
    if (es_strcmp(name, XSTR("BeaconDataPtr")) == 0)     return (PVOID)bk_BeaconDataPtr;
    if (es_strcmp(name, XSTR("BeaconDataInt")) == 0)     return (PVOID)bk_BeaconDataInt;
    if (es_strcmp(name, XSTR("BeaconDataShort")) == 0)   return (PVOID)bk_BeaconDataShort;
    if (es_strcmp(name, XSTR("BeaconDataLength")) == 0)  return (PVOID)bk_BeaconDataLength;
    if (es_strcmp(name, XSTR("BeaconDataExtract")) == 0) return (PVOID)bk_BeaconDataExtract;

    // Format API
    if (es_strcmp(name, XSTR("BeaconFormatAlloc")) == 0)   return (PVOID)bk_BeaconFormatAlloc;
    if (es_strcmp(name, XSTR("BeaconFormatReset")) == 0)   return (PVOID)bk_BeaconFormatReset;
    if (es_strcmp(name, XSTR("BeaconFormatAppend")) == 0)  return (PVOID)bk_BeaconFormatAppend;
    if (es_strcmp(name, XSTR("BeaconFormatPrintf")) == 0)  return (PVOID)bk_BeaconFormatPrintf;
    if (es_strcmp(name, XSTR("BeaconFormatToString")) == 0) return (PVOID)bk_BeaconFormatToString;
    if (es_strcmp(name, XSTR("BeaconFormatFree")) == 0)    return (PVOID)bk_BeaconFormatFree;
    if (es_strcmp(name, XSTR("BeaconFormatInt")) == 0)     return (PVOID)bk_BeaconFormatInt;

    // Output
    if (es_strcmp(name, XSTR("BeaconOutput")) == 0)  return (PVOID)bk_BeaconOutput;
    if (es_strcmp(name, XSTR("BeaconPrintf")) == 0)  return (PVOID)bk_BeaconPrintf;
    if (es_strcmp(name, XSTR("BeaconDownload")) == 0) return (PVOID)bk_stub_fail;

    // Token
    if (es_strcmp(name, XSTR("BeaconUseToken")) == 0)  return (PVOID)bk_stub_fail;
    if (es_strcmp(name, XSTR("BeaconRevertToken")) == 0) return (PVOID)bk_stub_fail;
    if (es_strcmp(name, XSTR("BeaconIsAdmin")) == 0)   return (PVOID)bk_BeaconIsAdmin;

    // Spawn+Inject (P3: not implemented)
    if (es_strcmp(name, XSTR("BeaconGetSpawnTo")) == 0)           return (PVOID)bk_stub_fail;
    if (es_strcmp(name, XSTR("BeaconInjectProcess")) == 0)         return (PVOID)bk_stub_fail;
    if (es_strcmp(name, XSTR("BeaconInjectTemporaryProcess")) == 0) return (PVOID)bk_stub_fail;
    if (es_strcmp(name, XSTR("BeaconSpawnTemporaryProcess")) == 0)  return (PVOID)bk_stub_fail;
    if (es_strcmp(name, XSTR("BeaconCleanupProcess")) == 0)       return (PVOID)bk_stub_fail;

    // Utility
    if (es_strcmp(name, XSTR("toWideChar")) == 0)      return (PVOID)bk_toWideChar;

    // Information / KV / datastore / user data / syscalls / Gate (P3: stubs)
    if (es_strcmp(name, XSTR("BeaconInformation")) == 0)          return (PVOID)bk_stub_fail;
    if (es_strcmp(name, XSTR("BeaconAddValue")) == 0)             return (PVOID)bk_stub_fail;
    if (es_strcmp(name, XSTR("BeaconGetValue")) == 0)             return (PVOID)bk_stub_fail;
    if (es_strcmp(name, XSTR("BeaconRemoveValue")) == 0)          return (PVOID)bk_stub_fail;
    if (es_strcmp(name, XSTR("BeaconDataStoreGetItem")) == 0)     return (PVOID)bk_stub_fail;
    if (es_strcmp(name, XSTR("BeaconDataStoreProtectItem")) == 0) return (PVOID)bk_stub_fail;
    if (es_strcmp(name, XSTR("BeaconDataStoreUnprotectItem")) == 0) return (PVOID)bk_stub_fail;
    if (es_strcmp(name, XSTR("BeaconDataStoreMaxEntries")) == 0)  return (PVOID)bk_stub_fail;
    if (es_strcmp(name, XSTR("BeaconGetCustomUserData")) == 0)    return (PVOID)bk_stub_fail;
    if (es_strcmp(name, XSTR("BeaconGetSyscallInformation")) == 0) return (PVOID)bk_stub_fail;
    if (es_strcmp(name, XSTR("BeaconDisableBeaconGate")) == 0)    return (PVOID)bk_stub_fail;
    if (es_strcmp(name, XSTR("BeaconEnableBeaconGate")) == 0)     return (PVOID)bk_stub_fail;
    if (es_strcmp(name, XSTR("BeaconDisableBeaconGateMasking")) == 0) return (PVOID)bk_stub_fail;
    if (es_strcmp(name, XSTR("BeaconEnableBeaconGateMasking")) == 0)  return (PVOID)bk_stub_fail;
    // BeaconVirtualAlloc .. BeaconWriteProcessMemory syscall wrappers
    if (es_strcmp(name, XSTR("BeaconVirtualAlloc")) == 0)    return (PVOID)bk_stub_fail;
    if (es_strcmp(name, XSTR("BeaconVirtualAllocEx")) == 0)  return (PVOID)bk_stub_fail;
    if (es_strcmp(name, XSTR("BeaconVirtualProtect")) == 0)  return (PVOID)bk_stub_fail;
    if (es_strcmp(name, XSTR("BeaconVirtualProtectEx")) == 0) return (PVOID)bk_stub_fail;
    if (es_strcmp(name, XSTR("BeaconVirtualFree")) == 0)     return (PVOID)bk_stub_fail;
    if (es_strcmp(name, XSTR("BeaconGetThreadContext")) == 0) return (PVOID)bk_stub_fail;
    if (es_strcmp(name, XSTR("BeaconSetThreadContext")) == 0) return (PVOID)bk_stub_fail;
    if (es_strcmp(name, XSTR("BeaconResumeThread")) == 0)    return (PVOID)bk_stub_fail;
    if (es_strcmp(name, XSTR("BeaconOpenProcess")) == 0)     return (PVOID)bk_stub_fail;
    if (es_strcmp(name, XSTR("BeaconOpenThread")) == 0)       return (PVOID)bk_stub_fail;
    if (es_strcmp(name, XSTR("BeaconCloseHandle")) == 0)     return (PVOID)bk_stub_fail;
    if (es_strcmp(name, XSTR("BeaconUnmapViewOfFile")) == 0) return (PVOID)bk_stub_fail;
    if (es_strcmp(name, XSTR("BeaconVirtualQuery")) == 0)    return (PVOID)bk_stub_fail;
    if (es_strcmp(name, XSTR("BeaconDuplicateHandle")) == 0) return (PVOID)bk_stub_fail;
    if (es_strcmp(name, XSTR("BeaconReadProcessMemory")) == 0) return (PVOID)bk_stub_fail;
    if (es_strcmp(name, XSTR("BeaconWriteProcessMemory")) == 0) return (PVOID)bk_stub_fail;

    // CRT thunks (mingw objects only - harmless if unreferenced)
    if (es_strcmp(name, XSTR("memcpy")) == 0)  return (PVOID)bk_memcpy;
    if (es_strcmp(name, XSTR("memset")) == 0)  return (PVOID)bk_memset;
    if (es_strcmp(name, XSTR("memmove")) == 0) return (PVOID)bk_memmove;
    if (es_strcmp(name, XSTR("strlen")) == 0)  return (PVOID)bk_strlen;

    return NULL;   // unknown to the classic surface - loader errors loudly
}

#endif // INCLUDE_CMD_INLINE_EXECUTE
