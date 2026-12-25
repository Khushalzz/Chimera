/* Self-authored 32-bit x86 guest for Box86 accelerated translation verification. */
#include <stdio.h>

int main(int argc, char **argv) {
    unsigned int h = 2166136261u;
    for (int i = 1; i < argc; i++) {
        for (const unsigned char *p = (const unsigned char *)argv[i]; *p; p++) {
            h ^= *p;
            h *= 16777619u;
        }
    }
    printf("CHIMERA_LAB_OK arch=i386 args=%d hash=%08x\n", argc - 1, h);
    return 0;
}
