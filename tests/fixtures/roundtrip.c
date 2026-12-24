static const char msg[] = "CHIMERA roundtrip\n";
__attribute__((noreturn)) void _start(void) {
    unsigned long result;
    __asm__ volatile("syscall" : "=a"(result) : "a"(1UL), "D"(1UL), "S"(msg), "d"(sizeof(msg)-1UL) : "rcx","r11","memory","cc");
    __asm__ volatile("syscall" : : "a"(60UL), "D"(42UL) : "rcx","r11","memory","cc");
    __builtin_unreachable();
}
