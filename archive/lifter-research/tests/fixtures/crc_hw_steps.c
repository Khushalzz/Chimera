/* Owned tiny raw byte-step functions; no arbitrary binary or loop rewrite. */
#include <stdint.h>

#if defined(__x86_64__)
#include <nmmintrin.h>
__attribute__((target("sse4.2"),noinline))
uint32_t owned_crc32c_byte(uint32_t raw, uint8_t byte) {
    return _mm_crc32_u8(raw, byte);
}
#elif defined(__aarch64__)
#include <arm_acle.h>
#ifndef __ARM_FEATURE_CRC32
#error "CRC extension must be enabled for this translation unit"
#endif
__attribute__((noinline))
uint32_t owned_crc32c_byte(uint32_t raw, uint8_t byte) {
    return __crc32cb(raw, byte);
}
__attribute__((noinline))
uint32_t owned_crc32_byte(uint32_t raw, uint8_t byte) {
    return __crc32b(raw, byte);
}
#else
#error "Owned CRC fixture supports x86-64 or AArch64 only"
#endif
