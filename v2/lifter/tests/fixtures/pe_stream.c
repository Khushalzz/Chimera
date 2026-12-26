/* Original controlled Windows console probe: variable-input byte transform.
 * No CRT replacement is claimed; this deliberately uses Win32 standard streams.
 */
typedef unsigned long DWORD;
typedef int BOOL;
typedef void *HANDLE;
__declspec(dllimport) HANDLE __stdcall GetStdHandle(DWORD);
__declspec(dllimport) BOOL __stdcall ReadFile(HANDLE, void *, DWORD, DWORD *, void *);
__declspec(dllimport) BOOL __stdcall WriteFile(HANDLE, const void *, DWORD, DWORD *, void *);
__declspec(dllimport) void __stdcall ExitProcess(unsigned int);
void entry(void) {
    unsigned char buf[64];
    DWORD got = 0, written = 0;
    HANDLE input = GetStdHandle((DWORD)-10);
    if (ReadFile(input, buf, sizeof(buf), &got, 0) != 1) ExitProcess(11);
    for (DWORD i = 0; i < got; ++i) buf[i] ^= 0x20;
    HANDLE output = GetStdHandle((DWORD)-11);
    if (WriteFile(output, buf, got, &written, 0) != 1) ExitProcess(12);
    if (written != got) ExitProcess(13);
    ExitProcess(0);
}
