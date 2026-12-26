/* Original Chimera v2 fixture: minimal ExitProcess-only program. */
__declspec(dllimport) void __stdcall ExitProcess(unsigned int uExitCode);

void entry(void) {
    ExitProcess(7);
}
