// W-B G2 gate BOF-PE — derived from the NetSPI BOF-PE c-pe sample
// (D:/CyberSecurity/SharedDisk/MALDEV/BOFs/BOF-PE/c-pe/main.cpp) with two
// gate-driven changes:
//  - MessageBoxA dropped: the gate runs headless; a modal popup would block
//    the agent loop instead of proving anything
//  - a second packed argument (int32) added so the BE bof_pack encoding is
//    proven end to end (BeaconDataExtract + BeaconDataInt consuming the same
//    blob the Mythic-side packer produced)
//
// Unchanged contract surface exercised: BEACON_INIT (CRT init in go),
// BEACON_MAIN (.discard standalone main + BeaconInvokeStandalone import —
// the agent's IAT interception resolves it to NULL), standard kernel32/msvcrt
// imports, first-export entry, BeaconDataParse/Extract/Int, BeaconPrintf.

#include <beacon.h>
#include <stdio.h>

extern "C" __declspec(dllexport) void go(const char* data, int len) {
    BEACON_INIT;

    datap args = {0};
    BeaconDataParse(&args, (char*)data, len);
    const char* name = BeaconDataExtract(&args, nullptr);
    int magic = BeaconDataInt(&args);

    char message[256] = {0};
    if (name != nullptr) {
        sprintf_s(message, sizeof(message), "%s", name);
    } else {
        strcpy(message, "unknown");
    }

    BeaconPrintf(CALLBACK_OUTPUT,
                 "Hello from Beacon C PE %s (magic=0x%x)\n", message, magic);
    BeaconOutput(CALLBACK_OUTPUT, "W-B gate BOF-PE online\n", 22);
}

BEACON_MAIN("zi", go)
