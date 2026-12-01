#include "config.h"
#ifdef INCLUDE_CMD_ARGUE

#include "commands.h"
#include "common.h"

// CS semantics (user guide, Housekeeping/argue):
//   argue [command] [fake arguments]  -> set/replace the entry
//   argue [command]                   -> remove the entry
//   argue                             -> list all entries
// "Spoofs [fake arguments] for [command] processes launched by
//  Beacon." The table is consulted by process-spawning commands via
// argue_lookup() (shell/run/execute/spawnto users); this option does not
// affect runu/spawnas-style flows - none exist here yet.

// local case-insensitive compare (no CRT; ASCII only - good enough for
// program names)
static int _es_stricmp(const char* a, const char* b) {
    while (*a && *b) {
        char ca = *a, cb = *b;
        if (ca >= 'A' && ca <= 'Z') ca += 32;
        if (cb >= 'A' && cb <= 'Z') cb += 32;
        if (ca != cb) return (int)(unsigned char)ca - (int)(unsigned char)cb;
        a++; b++;
    }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

// Public helper (also linked by future spawning commands): return the
// fake argument string for a program name, or NULL. Matching is
// case-insensitive on the program's base name (argue "cmd.exe" matches
// "C:\Windows\system32\cmd.exe /c ...").
char* argue_lookup(PINSTANCE inst, const char* cmdline) {
    if (!cmdline) return NULL;
    // find the program token: up to first space, isolate the base name
    char prog[64] = {0};
    DWORD n = 0;
    const char* last_slash = NULL;
    for (const char* p = cmdline; *p && *p != ' ' && n < 63; p++) {
        if (*p == '\\' || *p == '/') last_slash = p;
    }
    const char* start = last_slash ? last_slash + 1 : cmdline;
    while (*start && *start != ' ' && n < 63) prog[n++] = *start++;
    if (n == 0) return NULL;

    for (DWORD i = 0; i < ES_ARGUE_MAX_ENTRIES; i++) {
        if (inst->ArgueTable[i].cmd_len == 0 || inst->ArgueTable[i].args_len == 0)
            continue;
        if (_es_stricmp(prog, inst->ArgueTable[i].command) == 0)
            return inst->ArgueTable[i].fake_args;
    }
    return NULL;
}

VOID cmd_argue(PINSTANCE inst, PPARSER args, PPACKAGE response) {
    DWORD cmd_len = 0, fake_len = 0;
    char* command = parser_string(args, &cmd_len);
    char* fake_args = parser_string(args, &fake_len);

    // list mode: no command given
    if (!command || cmd_len == 0) {
        DWORD used = 0;
        for (DWORD i = 0; i < ES_ARGUE_MAX_ENTRIES; i++) {
            if (inst->ArgueTable[i].cmd_len == 0) continue;
            used++;
            char line[280] = {0};
            DWORD pos = 0;
            for (DWORD j = 0; inst->ArgueTable[i].command[j] && pos < 275; j++)
                line[pos++] = inst->ArgueTable[i].command[j];
            if (pos < 279) line[pos++] = ' ';
            if (pos < 278) line[pos++] = '-';
            if (pos < 277) line[pos++] = '>';
            if (pos < 276) line[pos++] = ' ';
            for (DWORD j = 0; inst->ArgueTable[i].fake_args[j] && pos < 279; j++)
                line[pos++] = inst->ArgueTable[i].fake_args[j];
            package_add_string(inst, response, line);
        }
        if (used == 0)
            package_add_string(inst, response, "no spoofed arguments defined");
        return;
    }

    if (cmd_len >= sizeof(inst->ArgueTable[0].command)) {
        package_add_string(inst, response, "command name too long (max 63)");
        response->is_error = TRUE;
        return;
    }

    // find existing entry or a free slot
    int slot = -1;
    for (DWORD i = 0; i < ES_ARGUE_MAX_ENTRIES; i++) {
        if (inst->ArgueTable[i].cmd_len == 0) {
            if (slot < 0) slot = (int)i;
        } else if (_es_stricmp(command, inst->ArgueTable[i].command) == 0) {
            slot = (int)i;
            break;
        }
    }

    // remove mode: command given, no fake args
    if (!fake_args || fake_len == 0) {
        if (slot < 0 || inst->ArgueTable[slot].cmd_len == 0) {
            package_add_string(inst, response, "no entry for that command");
            return;
        }
        es_memset(&inst->ArgueTable[slot], 0, sizeof(inst->ArgueTable[slot]));
        package_add_string(inst, response, "argue entry removed");
        return;
    }

    if (slot < 0) {
        package_add_string(inst, response, "argue table full (16)");
        response->is_error = TRUE;
        return;
    }

    if (fake_len >= sizeof(inst->ArgueTable[0].fake_args)) {
        package_add_string(inst, response, "fake arguments too long (max 191)");
        response->is_error = TRUE;
        return;
    }

    es_memset(&inst->ArgueTable[slot], 0, sizeof(inst->ArgueTable[slot]));
    es_memcpy(inst->ArgueTable[slot].command, command, cmd_len);
    es_memcpy(inst->ArgueTable[slot].fake_args, fake_args, fake_len);
    inst->ArgueTable[slot].cmd_len = cmd_len;
    inst->ArgueTable[slot].args_len = fake_len;

    package_add_string(inst, response, "argue entry set");
}

#endif
