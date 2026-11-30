// EmeraldStrike v2 — execute_bofpe command (src/commands/cmd_execute_bofpe.cc, P3 W-B)
//
// Wire (frozen; translator _CMD_SCHEMAS["execute_bofpe"], mirrored in
// tests/mock_mythic_server.py MOCK_CMD_SCHEMAS, packed by
// agent_functions/execute_bofpe.py):
//   fork_and_run_int:int32 -> bof_data:b64 -> bof_args:b64
// The translator decodes the b64 fields, so parser_bytes yields the raw PE
// bytes (an MZ-magic linked BOF-PE, NetSPI contract) and the raw
// bof_pack'd argument blob (CS big-endian z/Z/i/s/b — identical encoding
// to classic BOFs; consumed through BeaconData*).
//
// The PE runs on the tasking thread via src/bof/pe_loader.cc. Entry is the
// FIRST export (bof_entrypoint is not taskable — the contract ignores the
// name). BeaconOutput/BeaconPrintf output captured in inst->BofOutput is
// appended to the task response; any CALLBACK_ERROR (0x0d) flags the
// response as an error.

#include "config.h"
#ifdef INCLUDE_CMD_EXECUTE_BOFPE

#include "commands.h"
#include "common.h"
#include "../bof/bof_loader.h"

VOID cmd_execute_bofpe(PINSTANCE inst, PPARSER args, PPACKAGE response) {
    // Wire order is the contract: fork_and_run_int -> bof_data -> bof_args.
    DWORD fork_and_run = parser_int32(args);
    DWORD pe_len = 0;
    BYTE* pe = parser_bytes(args, &pe_len);
    DWORD packed_len = 0;
    BYTE* packed = parser_bytes(args, &packed_len);

    if (fork_and_run) {
        package_add_string(inst, response,
            XSTR("fork_and_run is not implemented yet (W-B is inline-only); task again without Fork & Run"));
        response->is_error = TRUE;
        return;
    }

    if (!pe || pe_len < 2 || pe[0] != 'M' || pe[1] != 'Z') {
        package_add_string(inst, response,
            XSTR("execute_bofpe requires a linked PE (BOF-PE) payload; MZ magic missing"));
        response->is_error = TRUE;
        return;
    }

    // no args is legal: go(NULL, 0)
    if (!packed) packed_len = 0;

    bof_capture_reset(inst);

    DWORD rc = bof_execute_pe(inst, pe, pe_len, packed, packed_len, response);
    if (rc == 0) {
        if (inst->BofOutputLen > 0) {
            package_add_bytes(inst, response,
                              (const BYTE*)inst->BofOutput, inst->BofOutputLen);
        }
        if (bof_capture_had_error()) {
            response->is_error = TRUE;
        }
    }

    bof_capture_reset(inst);
}

#endif // INCLUDE_CMD_EXECUTE_BOFPE
