/* Self-authored Track 1 multi-architecture guest workload.
 *
 * Prints a host-independent CRC32 of a deterministic message derived from the
 * integer seed argument, plus guest bit width and actual endianness observed by
 * the running code. Exits 0 normally, or 42 when argv[2] is "--exit42" (negative
 * exit-code test). Never depends on external files, network or environment.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint32_t crc32_ieee(const unsigned char *data, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        crc ^= (uint32_t)data[i];
        for (int bit = 0; bit < 8; bit++) {
            crc = (crc & 1u) ? ((crc >> 1) ^ 0xEDB88320u) : (crc >> 1);
        }
    }
    return crc ^ 0xFFFFFFFFu;
}

int main(int argc, char **argv) {
    long seed = 12345;
    if (argc > 1) {
        char *end = NULL;
        long parsed = strtol(argv[1], &end, 10);
        if (end == argv[1] || *end != '\0') {
            fprintf(stderr, "invalid seed argument\n");
            return 2;
        }
        seed = parsed;
    }
    char message[128];
    int n = snprintf(message, sizeof(message), "Chimera:%ld", seed);
    if (n <= 0 || (size_t)n >= sizeof(message)) {
        return 3;
    }
    union { unsigned short u16; unsigned char bytes[2]; } probe;
    probe.u16 = 1;
    const char *endian = probe.bytes[0] == 1 ? "le" : "be";
    uint32_t crc = crc32_ieee((const unsigned char *)message, (size_t)n);
    printf("ARCH_TEST_OK crc=%08x bits=%u endian=%s\n",
           (unsigned)crc, (unsigned)(sizeof(void *) * 8u), endian);
    fflush(stdout);
    if (argc > 2 && strcmp(argv[2], "--exit42") == 0) {
        return 42;
    }
    return 0;
}
