/* Original Chimera v2 fixture: base-relocated pointer table.
 * A volatile absolute pointer in writable data forces a DIR64 base relocation
 * so the image can be loaded at a non-preferred base.
 */
typedef unsigned long DWORD;
typedef int BOOL;
typedef void *HANDLE;
typedef void *LPVOID;
typedef const void *LPCVOID;
typedef const char *LPCSTR;

__declspec(dllimport) HANDLE __stdcall GetStdHandle(DWORD nStdHandle);
__declspec(dllimport) BOOL __stdcall WriteFile(HANDLE hFile, LPCVOID lpBuffer,
                                               DWORD nNumberOfBytesToWrite,
                                               DWORD *lpNumberOfBytesWritten,
                                               LPVOID lpOverlapped);
__declspec(dllimport) void __stdcall ExitProcess(unsigned int uExitCode);
__declspec(dllimport) int __stdcall lstrlenA(LPCSTR lpString);

static const char kMessage[] = "reloc ok\n";
static const char *volatile kMessagePtr = kMessage;

void entry(void) {
    const char *msg = kMessagePtr;
    HANDLE out = GetStdHandle((DWORD)-11);
    DWORD written = 0;
    DWORD len = (DWORD)lstrlenA(msg);
    if (!WriteFile(out, msg, len, &written, 0)) {
        ExitProcess(5);
    }
    if (written != len) {
        ExitProcess(6);
    }
    ExitProcess(42);
}
