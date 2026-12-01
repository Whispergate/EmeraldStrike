#pragma once
// TLV wire constants — frozen contract (docs/specs-v2/wire-contract.md §2).
// Layout: [type:1][length:4 BE][data]. Outer envelope over HTTP:
// base64(uuid[36 raw] + IV16|AES-256-CBC(payload)|HMAC-SHA256(IV||ct)).
// Any change here breaks the translator. wire-contract.md wins disputes.

#include "native.h"

#define TLV_TYPE_UUID          0x01
#define TLV_TYPE_TASKID        0x02
#define TLV_TYPE_COMMAND       0x03
#define TLV_TYPE_DATA          0x04
#define TLV_TYPE_STATUS        0x05   // defined; never packed/unpacked by translator
#define TLV_TYPE_OUTPUT        0x06
#define TLV_TYPE_ERROR         0x07
#define TLV_TYPE_FILEID        0x08   // defined; downloads ride ESDL: in OUTPUT
#define TLV_TYPE_FILEDATA      0x09   // defined; uploads ride upload's b64 param
#define TLV_TYPE_HOST          0x10
#define TLV_TYPE_USER          0x11
#define TLV_TYPE_PID           0x12   // 4-byte BE
#define TLV_TYPE_IPS           0x13   // ';'-separated string
#define TLV_TYPE_ARCH          0x14
#define TLV_TYPE_DOMAIN        0x15
#define TLV_TYPE_INTEGRITY     0x16   // 4-byte BE
#define TLV_TYPE_EXT_IP        0x17
#define TLV_TYPE_PROCNAME      0x18   // checkin process name
#define TLV_TYPE_OS_INFO       0x19   // checkin os (absent -> translator hardcodes "Windows")
#define TLV_TYPE_DELEGATES     0x1B   // P2P (LINK_ADD/MSG/REMOVE piggyback)
#define TLV_TYPE_RPFWD         0x21   // rportfwd relay (upstream queue / downstream data)
                                     // entry wire: [count:4B BE] per entry
                                     // [server_id:4B BE][exit:1B][len:4B BE][data]

// Delegate action bytes (SMB P2P) — v1 translator silently dropped
// TLV_DELEGATES; v2 implements it (P1b).
#define LINK_ADD               0x05
#define LINK_MSG               0x06
#define LINK_REMOVE            0x07

// Wire helpers (implemented in src/core/parser.cc / package.cc)
BYTE*  tlv_find(BYTE* buf, DWORD len, BYTE type, DWORD* out_len);
int    tlv_count(BYTE* buf, DWORD len);
