// EmeraldStrike v2 — src/commands/cmd_unlink.cc (P1b / B2: p2p-delegates)
//
// Port of v1-reference/src/commands/cmd_unlink.cc (v1-final), P1b trims: no
// TRACE calls; same wire strings otherwise.
//
// Wire contract (docs/specs-v2/wire-contract.md §2.5, frozen):
//   LINK_REMOVE blob = action(0x07) | link_id(4 BE slot) | len32 peer_uuid
//   queued via queue_pending_msg (core/main.cc) and drained into the next
//   get_tasking as TLV_TYPE_DELEGATES(0x1B).

#include "config.h"
#ifdef INCLUDE_CMD_UNLINK

#include "commands.h"
#include "tlv.h"

// BE u32 writer (main.cc's pack_be32 is static there; local copy here)
static void es_pack_be32(BYTE* out, DWORD val) {
    out[0] = (val >> 24) & 0xFF; out[1] = (val >> 16) & 0xFF;
    out[2] = (val >> 8) & 0xFF;  out[3] = val & 0xFF;
}

// unlink <callback_uuid>
// Tear down the link to a peer registered by cmd_link: close the client pipe
// handle, drop the registry entry, and queue ACTION_LINK_REMOVE for Mythic.
VOID cmd_unlink(PINSTANCE inst, PPARSER args, PPACKAGE response) {
    DWORD uuid_len = 0;
    char* cb_uuid = parser_string(args, &uuid_len);

    if (!cb_uuid || uuid_len == 0) {
        package_add_string(inst, response, XSTR("usage: unlink <callback_uuid>"));
        response->is_error = TRUE;
        return;
    }

    char uuid_buf[37] = {0};
    es_memcpy(uuid_buf, (PVOID)cb_uuid, uuid_len < sizeof(uuid_buf) - 1 ? uuid_len : sizeof(uuid_buf) - 1);

    int removed = 0;
    for (int i = 0; i < ES_MAX_LINKED_PEERS; i++) {
        if (!inst->LinkedPeers[i].active) continue;
        if (es_strcmp(inst->LinkedPeers[i].uuid, uuid_buf) != 0) continue;

        // ── Queue ACTION_LINK_REMOVE blob for Mythic ──
        // action(0x07) | link_id(4 BE slot) | len32 peer_uuid
        DWORD pu_len = es_strlen(inst->LinkedPeers[i].uuid);
        DWORD rm_msg_len = 1 + 4 + 4 + pu_len;
        BYTE* rm_msg = (BYTE*)es_malloc(inst, rm_msg_len);
        if (rm_msg) {
            DWORD rp = 0;
            rm_msg[rp++] = LINK_REMOVE;
            es_pack_be32(rm_msg + rp, (DWORD)i); rp += 4;       // link_id = slot
            es_pack_be32(rm_msg + rp, pu_len); rp += 4;
            es_memcpy(rm_msg + rp, (PVOID)inst->LinkedPeers[i].uuid, pu_len);
            rp += pu_len;

            extern void queue_pending_msg(PINSTANCE, BYTE*, DWORD);
            queue_pending_msg(inst, rm_msg, rp);
        }

        if (inst->LinkedPeers[i].pipe && inst->LinkedPeers[i].pipe != INVALID_HANDLE_VALUE)
            inst->Win32.CloseHandle(inst->LinkedPeers[i].pipe);
        inst->LinkedPeers[i].pipe = NULL;
        inst->LinkedPeers[i].active = FALSE;
        inst->LinkedPeers[i].uuid[0] = 0;
        inst->LinkedPeers[i].host[0] = 0;
        inst->LinkedPeers[i].pipename[0] = 0;
        if (inst->LinkedPeers[i].delegate_checkin_b64) {
            es_free(inst, inst->LinkedPeers[i].delegate_checkin_b64);
            inst->LinkedPeers[i].delegate_checkin_b64 = NULL;
            inst->LinkedPeers[i].delegate_checkin_b64_len = 0;
        }
        if (inst->LinkedPeerCount > 0) inst->LinkedPeerCount--;
        removed++;
    }

    if (removed == 0) {
        package_add_string(inst, response, XSTR("No active link for that host"));
        response->is_error = TRUE;
        return;
    }

    char msg[64] = {0};
    int ml = 0;
    static const char pre[] = {'U','n','l','i','n','k','e','d',' ','(',0};
    for (int i = 0; pre[i]; i++) msg[ml++] = pre[i];
    msg[ml++] = (char)('0' + (removed % 10));
    static const char tail[] = {' ','l','i','n','k','(','s',')',')',0};
    for (int i = 0; tail[i]; i++) msg[ml++] = tail[i];
    msg[ml] = 0;
    package_add_string(inst, response, msg);
}

#endif // INCLUDE_CMD_UNLINK