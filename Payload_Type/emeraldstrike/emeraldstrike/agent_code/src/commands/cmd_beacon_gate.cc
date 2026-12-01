// EmeraldStrike v2 — beacon_gate command (src/commands/cmd_beacon_gate.cc,
// P3 W-D4)
//
// CS semantics (user guide, Housekeeping/beacon_gate):
//   beacon_gate [disable|enable]
// "Change the use of beacon_gate at runtime to disable/enable the
//  functionality."
//
// W-D4 ships the toggle + status echo: inst->bBeaconGateEnabled flips and
// the response reports state. The BeaconGate proxy machinery (per the
// advanced-beacongate architecture: HOOK_LIST IAT slots, sleep_mask
// timer chain) consumes this flag when it lands — the runtime gate is
// the contract point.

#include "config.h"
#ifdef INCLUDE_CMD_BEACON_GATE

#include "commands.h"
#include "common.h"

VOID cmd_beacon_gate(PINSTANCE inst, PPARSER args, PPACKAGE response) {
    DWORD action_len = 0;
    char* action = parser_string(args, &action_len);

    xstr(_en, "enable");
    xstr(_dis, "disable");

    if (action && action_len >= 2 && action[0] == 'e') {
        // starts with 'e' -> enable
        inst->bBeaconGateEnabled = TRUE;
        package_add_string(inst, response, XSTR("beacon_gate enabled"));
    } else if (action && action_len >= 2 && action[0] == 'd') {
        inst->bBeaconGateEnabled = FALSE;
        package_add_string(inst, response, XSTR("beacon_gate disabled"));
    } else {
        // no/unknown action: status echo
        package_add_string(inst, response,
            inst->bBeaconGateEnabled
                ? XSTR("beacon_gate is enabled")
                : XSTR("beacon_gate is disabled"));
    }
}

#endif
