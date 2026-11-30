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
