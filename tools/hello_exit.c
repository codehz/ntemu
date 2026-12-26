// Minimal CRT-free program returning a chosen exit code, to verify exit propagation.
typedef unsigned long DWORD;
__declspec(dllimport) void __stdcall ExitProcess(DWORD code);
void mainCRTStartup(void) { ExitProcess(42); }
