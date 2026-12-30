#include "win.h"
__declspec(dllimport) DWORD __stdcall GetCurrentProcessId(void);
void mainCRTStartup(void);
void entry(void) {
    DWORD pid = GetCurrentProcessId(), written;
    WriteFile(GetStdHandle((DWORD)-12), &pid, sizeof(pid), &written, 0);
    mainCRTStartup();
}
