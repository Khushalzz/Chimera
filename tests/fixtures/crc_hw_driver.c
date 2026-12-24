/* Baseline-ISA driver: checks runtime feature before calling extension code. */
#include <stdint.h>
#include <inttypes.h>
#include <stdio.h>

extern uint32_t owned_crc32c_byte(uint32_t, uint8_t);
#if defined(__aarch64__)
#include <sys/auxv.h>
/* Linux AArch64 UAPI HWCAP_CRC32 bit. */
#define OWNED_HWCAP_CRC32 (1UL << 7)
extern uint32_t owned_crc32_byte(uint32_t, uint8_t);
#endif

int main(void) {
#if defined(__x86_64__)
    __builtin_cpu_init();
    if (!__builtin_cpu_supports("sse4.2")) {
        fputs("SSE4.2 runtime feature unavailable\n", stderr);
        return 77;
    }
#elif defined(__aarch64__)
    if (!(getauxval(AT_HWCAP) & OWNED_HWCAP_CRC32)) {
        fputs("AArch64 CRC runtime feature unavailable\n", stderr);
        return 77;
    }
#else
#error "Unsupported target architecture"
#endif
    for (uint32_t i=0;i<1024;i++) {
        uint32_t state=(UINT32_C(0x9e3779b9)*i)^(i<<17)^UINT32_C(0xa5a5a5a5);
        if (i==0) state=0;
        if (i==1) state=UINT32_MAX;
        if (i==2) state=UINT32_C(0x80000000);
        uint8_t byte=(uint8_t)(i*29+7);
#if defined(__x86_64__)
        printf("%08" PRIx32 "\n", owned_crc32c_byte(state,byte));
#else
        printf("%08" PRIx32 " %08" PRIx32 "\n", owned_crc32_byte(state,byte),owned_crc32c_byte(state,byte));
#endif
    }
    return 0;
}
