/* Original Chimera v2 fixture: minimal Win64 console program.
 * Uses only modeled Win32 imports (GetStdHandle, WriteFile, ExitProcess).
 * Built with: zig cc -target x86_64-windows-gnu -nostdlib -O2 ...
 */
typedef unsigned long DWORD;
typedef int BOOL;
typedef void *HANDLE;
typedef void *LPVOID;
typedef const void *LPCVOID;
typedef const char *LPCSTR;

#define STD_OUTPUT_HANDLE ((DWORD)-11)
#define STD_ERROR_HANDLE ((DWORD)-12)

__declspec(dllimport) HANDLE __stdcall GetStdHandle(DWORD nStdHandle);
__declspec(dllimport) BOOL __stdcall WriteFile(HANDLE hFile, LPCVOID lpBuffer,
                                               DWORD nNumberOfBytesToWrite,
                                               DWORD *lpNumberOfBytesWritten,
                                               LPVOID lpOverlapped);
__declspec(dllimport) void __stdcall ExitProcess(unsigned int uExitCode);
__declspec(dllimport) int __stdcall lstrlenA(LPCSTR lpString);

static const char kMessage[] = "hello from PE\n";
static const char kErrMessage[] = "pe stderr\n";

void entry(void) {
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD written = 0;
    WriteFile(out, kMessage, sizeof(kMessage) - 1, &written, 0);
    if (written != sizeof(kMessage) - 1) {
        ExitProcess(3);
    }
    HANDLE err = GetStdHandle(STD_ERROR_HANDLE);
    int errlen = lstrlenA(kErrMessage);
    WriteFile(err, kErrMessage, (DWORD)errlen, 0, 0);
    ExitProcess(42);
}
