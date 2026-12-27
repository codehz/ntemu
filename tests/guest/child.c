#include "win.h"

void mainCRTStartup(void) {
    unsigned short value[8];
    DWORD n = GetEnvironmentVariableW(L"NTEMU_CASE", value, 8);
    if (!n) ExitProcess(12);
    if (n == 1 && value[0] == L'界') ExitProcess(11);
    if (n != 1 || value[0] != L'p') ExitProcess(13);
    if (!SetEnvironmentVariableW(L"NTEMU_CASE", L"c")) ExitProcess(14);
    test_out("child ok\n");
    ExitProcess(0);
}
