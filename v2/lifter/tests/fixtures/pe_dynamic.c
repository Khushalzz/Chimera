/* Original Chimera v2 fixture: dynamic stack buffer, runtime lstrlenA loop,
 * dynamic-length WriteFile, and invalid-handle FALSE return path.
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

static const char kSource[] = "dynamic buffer\n"; /* 15 chars + NUL */

void entry(void) {
    char buf[32];
    unsigned i;
    for (i = 0; i < sizeof(kSource); ++i) {
        buf[i] = kSource[i];
    }
    HANDLE out = GetStdHandle((DWORD)-11);
    DWORD written = 0xdeadbeefu;
    int n = lstrlenA(buf);
    BOOL ok = WriteFile(out, buf, (DWORD)n, &written, 0);
    HANDLE bad = GetStdHandle(0x1234u);
    DWORD untouched = 123;
    BOOL badok = WriteFile(bad, buf, 3, &untouched, 0);
    if (!ok || written != (DWORD)n || n != 15) {
        ExitProcess(9);
    }
    if (badok || untouched != 123) {
        ExitProcess(10);
    }
    ExitProcess(0);
}
