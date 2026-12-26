/* Original fixed allocator fixture: volatile element accesses retain malloc/free. */
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv)
{
    volatile unsigned *p;
    unsigned sum = 0;
    unsigned i;
    (void)argv;
    p = malloc(32 * sizeof(unsigned));
    if (!p) {
        fputs("allocation failed\n", stderr);
        return 91;
    }
    for (i = 0; i < 32; ++i)
        p[i] = i * i + (unsigned)argc;
    for (i = 0; i < 32; ++i)
        sum += p[i];
    printf("sum=%u argc=%d\n", sum, argc);
    free((void *)p);
    return 37;
}
