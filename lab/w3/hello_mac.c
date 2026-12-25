/* Self-authored Chimera W3 verification workload (no proprietary code).
 *
 * Prints a deterministic marker that includes the compiled CPU architecture so
 * evidence receipts can verify which slice actually executed (not merely exit 0).
 */
#include <stdio.h>

int main(int argc, char **argv) {
    (void)argc;
    (void)argv;
#if defined(__aarch64__)
    puts("CHIMERA_MAC_OK arch=arm64");
#elif defined(__x86_64__)
    puts("CHIMERA_MAC_OK arch=x86_64");
#else
    puts("CHIMERA_MAC_OK arch=unknown");
#endif
    return 0;
}
