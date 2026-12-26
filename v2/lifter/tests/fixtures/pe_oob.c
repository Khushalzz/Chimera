/* Original Chimera v2 fixture: WriteFile with an unmapped guest buffer.
 * Both the reference interpreter and emitted C must fail explicitly (125).
 */
typedef unsigned long DWORD;
typedef int BOOL;
typedef void *HANDLE;
typedef void *LPVOID;
typedef const void *LPCVOID;

__declspec(dllimport) HANDLE __stdcall GetStdHandle(DWORD nStdHandle);
__declspec(dllimport) BOOL __stdcall WriteFile(HANDLE hFile, LPCVOID lpBuffer,
                                               DWORD nNumberOfBytesToWrite,
                                               DWORD *lpNumberOfBytesWritten,
                                               LPVOID lpOverlapped);
__declspec(dllimport) void __stdcall ExitProcess(unsigned int uExitCode);

void entry(void) {
    HANDLE out = GetStdHandle((DWORD)-11);
    DWORD written = 0;
    const void *bad = (const void *)(unsigned long long)0x1000;
    WriteFile(out, bad, 8, &written, 0);
    ExitProcess(1);
}
