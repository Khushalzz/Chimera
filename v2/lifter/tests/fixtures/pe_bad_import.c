/* Original Chimera v2 fixture: imports an unmodeled Win32 function (Sleep).
 * The loader must refuse this image with an explicit reason.
 */
__declspec(dllimport) void __stdcall Sleep(unsigned long dwMilliseconds);

void entry(void) {
    Sleep(1);
}
