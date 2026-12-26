/* Original freestanding arithmetic/memory fixture. No libc or external inputs. */
typedef unsigned long long u64;
static volatile u64 source = 0xf0f0f0f0f0f0f0f0ULL;
static volatile u64 output;
__attribute__((noreturn)) void _start(void) {
    u64 x = source, count = 0;
    /* Ordinary scalar bit count, kept runtime-dependent by volatile source. */
    for (unsigned i = 0; i < 64; ++i) {
        count += x & 1ULL;
        x >>= 1;
    }
    output = count;
    unsigned long status = (unsigned long)output;
    __asm__ volatile("syscall" : : "a"(60UL), "D"(status) : "rcx", "r11", "memory", "cc");
    __builtin_unreachable();
}
