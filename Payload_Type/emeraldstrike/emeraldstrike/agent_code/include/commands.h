#pragma once
// P1a core command handlers. Signatures follow the v1 dispatch contract:
// each handler parses its params from PPARSER in the exact order the
// translator _CMD_SCHEMAS defines (docs/specs-v2/wire-contract.md) and
// appends results to PPACKAGE. New commands append here — never reorder
// existing entries (wire order is frozen).

#include "common.h"
#include "parser.h"
#include "package.h"

#ifdef INCLUDE_CMD_SHELL
VOID cmd_shell(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_LS
VOID cmd_ls(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_CD
VOID cmd_cd(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_CAT
VOID cmd_cat(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_UPLOAD
VOID cmd_upload(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_DOWNLOAD
VOID cmd_download(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_SLEEP
VOID cmd_sleep(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_EXIT
VOID cmd_exit(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_GETUID
VOID cmd_getuid(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_PS
VOID cmd_ps(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_LINK
VOID cmd_link(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_UNLINK
VOID cmd_unlink(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_SHINJECT
VOID cmd_shinject(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_MIGRATE
VOID cmd_migrate(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_INLINE_EXECUTE
VOID cmd_inline_execute(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_EXECUTE_BOFPE
VOID cmd_execute_bofpe(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
// W-D1 CS-parity: token commands + argue (CS per-program semantics).
// argue_lookup is the consult API for process-spawning commands.
#ifdef INCLUDE_CMD_ARGUE
VOID   cmd_argue(PINSTANCE inst, PPARSER args, PPACKAGE response);
char*  argue_lookup(PINSTANCE inst, const char* cmdline);
#endif
#ifdef INCLUDE_CMD_MAKE_TOKEN
VOID cmd_make_token(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_STEAL_TOKEN
VOID cmd_steal_token(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_REV2SELF
VOID cmd_rev2self(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_GETPRIVS
VOID cmd_getprivs(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_TOKEN_STORE
VOID cmd_token_store(PINSTANCE inst, PPARSER args, PPACKAGE response);
// called by make_token/steal_token when they are compiled in together
int  token_store_add(PINSTANCE inst, HANDLE token, DWORD pid);
#endif
#ifdef INCLUDE_CMD_DLLINJECT
VOID cmd_dllinject(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
// W-D4 CS-parity housekeeping
#ifdef INCLUDE_CMD_BEACON_GATE
VOID cmd_beacon_gate(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_CHECKIN
VOID cmd_checkin(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_DATA_STORE
VOID cmd_data_store(PINSTANCE inst, PPARSER args, PPACKAGE response);
// consult API: inline_execute/execute_assembly resolve stored items by name
BYTE* es_store_get(PINSTANCE inst, const char* name, DWORD* out_len);
#endif
#ifdef INCLUDE_CMD_EXECUTE_ASSEMBLY
// W-C: dual-mode CLR execution (fork_and_run_int 1 = CS-style fork-and-run
// via the CLR bootstrap stub, 0 = in-process AppDomain host)
VOID cmd_execute_assembly(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
