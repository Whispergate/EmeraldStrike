// G-D3 gate proof DLL: writes a marker file from DllMain on ATTACH.
// Observable effect without UI (MessageBox blocks headless harnesses).
#include <windows.h>

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID lp) {
    (void)h; (void)lp;
    if (reason == DLL_PROCESS_ATTACH) {
        HANDLE f = CreateFileA("C:\\Users\\user\\AppData\\Local\\Temp\\es2_p2gate\\dllinject_proof.txt",
                              GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f != INVALID_HANDLE_VALUE) {
            const char* msg = "dllinject G-D3 proof: DllMain ran in the target";
            DWORD written = 0;
            WriteFile(f, msg, (DWORD)lstrlenA(msg), &written, NULL);
            CloseHandle(f);
        }
        // deliberately do NOT LoadLibrary anything: the RDI bootstrap already
        // registered the image; keep the footprint minimal for the gate
    }
    return TRUE;
}
