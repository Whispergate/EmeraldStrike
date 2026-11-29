// tlv.cc — TLV wire-record walking per the frozen wire contract
// (docs/specs-v2/wire-contract.md §2.2): [type:1][length:4 BE][data].
// Semantics mirror the translator's _unpack_tlvs: walk while a full
// header fits, validate each record's data fits before stepping past
// it, and stop silently on a malformed/truncated tail.

#include "tlv.h"

#define TLV_HEADER_SIZE 5   // type(1) + length(4, big-endian)

static DWORD tlv_read_be32(const BYTE* p) {
    return ((DWORD)p[0] << 24) | ((DWORD)p[1] << 16) |
           ((DWORD)p[2] << 8)  | (DWORD)p[3];
}

// Returns pointer to the DATA of the first record matching `type`,
// sets *out_len to that record's data length; NULL when absent.
BYTE* tlv_find(BYTE* buf, DWORD len, BYTE type, DWORD* out_len) {
    if (!buf) return NULL;

    DWORD pos = 0;
    while (pos + TLV_HEADER_SIZE <= len) {
        BYTE  rec_type = buf[pos];
        DWORD rec_len  = tlv_read_be32(buf + pos + 1);
        pos += TLV_HEADER_SIZE;

        // Data must fit entirely within the buffer; malformed tail = end.
        if (rec_len > len - pos) return NULL;

        if (rec_type == type) {
            if (out_len) *out_len = rec_len;
            return buf + pos;
        }
        pos += rec_len;
    }
    return NULL;
}

// Counts fully-contained records; stops at the first record whose
// header or data would overrun the buffer (malformed tail = end).
int tlv_count(BYTE* buf, DWORD len) {
    if (!buf) return 0;

    DWORD pos = 0;
    int   count = 0;
    while (pos + TLV_HEADER_SIZE <= len) {
        DWORD rec_len = tlv_read_be32(buf + pos + 1);
        pos += TLV_HEADER_SIZE;

        if (rec_len > len - pos) break;
        count++;
        pos += rec_len;
    }
    return count;
}
