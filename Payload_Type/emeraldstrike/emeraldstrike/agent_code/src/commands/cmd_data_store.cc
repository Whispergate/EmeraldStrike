// EmeraldStrike v2 — data-store command (src/commands/cmd_data_store.cc,
// P3 W-D4)
//
// CS semantics (user guide, Housekeeping/data-store):
//   data-store load [bof|dotnet|file] [name] [item path]   -> we take
//     the bytes in-task: action|item_name|item_type|item_data
//   data-store unload [index]                              -> by name here
//   data-store list
// "The data store supports Beacon Object Files (bof) and .NET
//  assemblies (dotnet) ... also arbitrary files (file). This provides a
//  mechanism to upload data and then query it via BOFs."
//
// Storage: inst->StoreItems[16] {name, type, data, len}. inline_execute
// and execute_assembly resolve by NAME against this table first (when
// their in-task bytes are absent); the consult API is es_store_get().
// Repeat executions then never re-transfer the payload over the wire.

#include "config.h"
#ifdef INCLUDE_CMD_DATA_STORE

#include "commands.h"
#include "common.h"

// Consult API: find a stored item by name; returns the data pointer and
// fills out_len. NULL when absent. Caller does NOT free (store-owned).
BYTE* es_store_get(PINSTANCE inst, const char* name, DWORD* out_len) {
    if (!name || !name[0] || !out_len) return NULL;
    for (DWORD i = 0; i < ES_STORE_MAX_ITEMS; i++) {
        if (!inst->StoreItems[i].used) continue;
        if (es_strcmp(name, inst->StoreItems[i].name) == 0) {
            *out_len = inst->StoreItems[i].data_len;
            return inst->StoreItems[i].data;
        }
    }
    return NULL;
}

static VOID _append_item_line(PINSTANCE inst, PPACKAGE response, DWORD idx) {
    char line[160] = {0};
    DWORD pos = 0;
    const char* nm = inst->StoreItems[idx].name;
    const char* tp = inst->StoreItems[idx].type;
    for (DWORD j = 0; nm[j] && pos < 120; j++) line[pos++] = nm[j];
    line[pos++] = ' '; line[pos++] = '[';
    for (DWORD j = 0; tp[j] && pos < 140; j++) line[pos++] = tp[j];
    line[pos++] = ']'; line[pos++] = ' ';
    // decimal length, no CRT
    DWORD v = inst->StoreItems[idx].data_len;
    char tmp[12]; int ti = 0;
    if (v == 0) line[pos++] = '0';
    while (v > 0 && ti < 11) { tmp[ti++] = (char)('0' + v % 10); v /= 10; }
    for (int j = ti - 1; j >= 0; j--) line[pos++] = tmp[j];
    line[pos++] = 'b';
    package_add_string(inst, response, line);
}

VOID cmd_data_store(PINSTANCE inst, PPARSER args, PPACKAGE response) {
    DWORD act_len = 0, name_len = 0, type_len = 0, data_len = 0;
    char* action = parser_string(args, &act_len);
    char* name = parser_string(args, &name_len);
    char* type = parser_string(args, &type_len);
    BYTE* data = parser_bytes(args, &data_len);

    xstr(_load, "load");
    xstr(_unload, "unload");
    xstr(_list, "list");

    if (action && act_len == 4 && es_strcmp(action, _list) == 0) {
        DWORD used = 0;
        for (DWORD i = 0; i < ES_STORE_MAX_ITEMS; i++) {
            if (!inst->StoreItems[i].used) continue;
            used++;
            _append_item_line(inst, response, i);
        }
        if (used == 0)
            package_add_string(inst, response, XSTR("data store is empty"));
        return;
    }

    if (action && act_len == 6 && es_strcmp(action, _unload) == 0) {
        if (!name || name_len == 0) {
            package_add_string(inst, response, XSTR("unload requires an item name"));
            response->is_error = TRUE;
            return;
        }
        for (DWORD i = 0; i < ES_STORE_MAX_ITEMS; i++) {
            if (!inst->StoreItems[i].used) continue;
            if (es_strcmp(name, inst->StoreItems[i].name) == 0) {
                if (inst->StoreItems[i].data) es_free(inst, inst->StoreItems[i].data);
                es_memset(&inst->StoreItems[i], 0, sizeof(inst->StoreItems[i]));
                package_add_string(inst, response, XSTR("item unloaded"));
                return;
            }
        }
        package_add_string(inst, response, XSTR("no such item"));
        response->is_error = TRUE;
        return;
    }

    if (action && act_len == 4 && es_strcmp(action, _load) == 0) {
        if (!name || name_len == 0 || !data || data_len == 0) {
            package_add_string(inst, response,
                XSTR("load requires item name and data"));
            response->is_error = TRUE;
            return;
        }
        if (name_len >= sizeof(inst->StoreItems[0].name)) {
            package_add_string(inst, response, XSTR("item name too long (max 63)"));
            response->is_error = TRUE;
            return;
        }
        // type: bof | dotnet | file (default file when absent/unknown)
        xstr(_bof, "bof");
        xstr(_dotnet, "dotnet");
        xstr(_file, "file");
        char tp[16] = {0};
        if ((type && type_len == 3 && es_strcmp(type, _bof) == 0) ||
            (type && type_len == 6 && es_strcmp(type, _dotnet) == 0) ||
            (type && type_len == 4 && es_strcmp(type, _file) == 0)) {
            es_memcpy(tp, (PVOID)type, type_len);
        } else {
            es_memcpy(tp, (PVOID)_file, 4);
        }

        // replace existing entry with the same name, else first free slot
        int slot = -1;
        for (DWORD i = 0; i < ES_STORE_MAX_ITEMS; i++) {
            if (inst->StoreItems[i].used &&
                es_strcmp(name, inst->StoreItems[i].name) == 0) {
                slot = (int)i;
                break;
            }
        }
        if (slot < 0) {
            for (DWORD i = 0; i < ES_STORE_MAX_ITEMS; i++) {
                if (!inst->StoreItems[i].used) { slot = (int)i; break; }
            }
        }
        if (slot < 0) {
            package_add_string(inst, response, XSTR("data store full (16)"));
            response->is_error = TRUE;
            return;
        }

        BYTE* copy = (BYTE*)es_malloc(inst, data_len);
        if (!copy) {
            package_add_string(inst, response, XSTR("allocation failed"));
            response->is_error = TRUE;
            return;
        }
        es_memcpy(copy, data, data_len);

        if (inst->StoreItems[slot].data)
            es_free(inst, inst->StoreItems[slot].data);
        es_memset(&inst->StoreItems[slot], 0, sizeof(inst->StoreItems[slot]));
        es_memcpy(inst->StoreItems[slot].name, name, name_len);
        es_memcpy(inst->StoreItems[slot].type, tp, es_strlen(tp));
        inst->StoreItems[slot].data = copy;
        inst->StoreItems[slot].data_len = data_len;
        inst->StoreItems[slot].used = TRUE;

        char okbuf[128] = {0};
        DWORD pos = 0;
        const char* s = "loaded ";
        while (*s) okbuf[pos++] = *s++;
        for (DWORD j = 0; name[j] && pos < 100; j++) okbuf[pos++] = name[j];
        package_add_string(inst, response, okbuf);
        return;
    }

    package_add_string(inst, response,
        XSTR("Usage: data-store load|unload|list [name] [type] [data]"));
    response->is_error = TRUE;
}

#endif
