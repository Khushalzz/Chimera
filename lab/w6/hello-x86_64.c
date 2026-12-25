/* Self-authored x86_64 guest for W6 accelerated translation verification. */
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    long h = 1469598103934665603LL;
    for (int i = 1; i < argc; i++) {
        for (const unsigned char *p = (const unsigned char *)argv[i]; *p; p++) {
            h ^= *p;
            h *= 1099511628211LL;
        }
    }
    printf("CHIMERA_LAB_OK arch=x86_64 args=%d hash=%016llx\n",
           argc - 1, (unsigned long long)h);
    return 0;
}
