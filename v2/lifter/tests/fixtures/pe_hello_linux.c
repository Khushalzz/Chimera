/* Original Chimera v2 fixture: independent native Linux expected-output
 * reference for the same console logic as pe_hello.c (no Win32 involved).
 */
#include <unistd.h>

int main(void) {
    static const char kMessage[] = "hello from PE\n";
    static const char kErrMessage[] = "pe stderr\n";
    unsigned long written = 0;
    ssize_t n = write(1, kMessage, sizeof(kMessage) - 1);
    if (n != (ssize_t)(sizeof(kMessage) - 1)) {
        return 3;
    }
    written = (unsigned long)n;
    if (written != sizeof(kMessage) - 1) {
        return 3;
    }
    if (write(2, kErrMessage, sizeof(kErrMessage) - 1) != (ssize_t)(sizeof(kErrMessage) - 1)) {
        return 4;
    }
    return 42;
}
