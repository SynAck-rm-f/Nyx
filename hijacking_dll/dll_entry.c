#include <windows.h>
#pragma comment(lib, "user32.lib")

BOOL APIENTRY
DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
    (void)lpReserved;

    switch (ul_reason_for_call) {
        case DLL_PROCESS_ATTACH:
            DisableThreadLibraryCalls(hModule);
            MessageBoxA(NULL, "DLL hijacking lab", "=^..^=", MB_OK);
            break;
        case DLL_PROCESS_DETACH: break;
    }

    return TRUE;
}
