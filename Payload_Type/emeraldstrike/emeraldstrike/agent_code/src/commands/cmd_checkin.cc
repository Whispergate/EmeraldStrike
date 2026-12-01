// EmeraldStrike v2 — checkin command (src/commands/cmd_checkin.cc, P3 W-D4)
//
// CS semantics (user guide, Housekeeping/checkin): "Forces DNS Beacon to
// connect to you. During a checkin, Beacon posts its host metadata and
// dumps logged keystrokes." For an HTTP agent the equivalent is: force
// an immediate callback cycle — the tasking thread sets ForceCheckin,
// the main loop skips its next sleep and gets tasking (posting any
// queued metadata/relay data, e.g. rpfwd upstream) right away.
// No keystroke logger exists in v2 (nothing to dump — by design).

#include "config.h"
#ifdef INCLUDE_CMD_CHECKIN

#include "commands.h"
#include "common.h"

VOID cmd_checkin(PINSTANCE inst, PPARSER args, PPACKAGE response) {
    inst->ForceCheckin = TRUE;
    package_add_string(inst, response, XSTR("forcing checkin"));
}

#endif
