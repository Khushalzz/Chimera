/* Independent owned allocator contract: real capacity, disjoint storage,
 * oversize failure, valid freeing and slot reuse. */
#include <stdlib.h>
#include <stdint.h>

int main(void) {
    volatile unsigned char *a=malloc(256), *b=malloc(1), *c=malloc(128), *d=malloc(1);
    if (!a || !b || !c || !d || malloc(1) || malloc(257) || malloc(0)) return 1;
    if (((uintptr_t)a & 15) || ((uintptr_t)b & 15) || a==b || a==c || a==d || b==c || b==d || c==d) return 2;
    a[0]=11; a[255]=22; b[0]=33; c[127]=44; d[0]=55;
    if (a[0]!=11 || a[255]!=22 || b[0]!=33 || c[127]!=44 || d[0]!=55) return 3;
    uintptr_t released=(uintptr_t)b;
    free((void *)b);
    volatile unsigned char *reuse=malloc(200);
    if ((uintptr_t)reuse != released) return 4;
    reuse[199]=66;
    if (a[255]!=22 || c[127]!=44 || d[0]!=55 || reuse[199]!=66) return 5;
    free((void *)a); free((void *)reuse); free((void *)c); free((void *)d); free(NULL);
    return 37;
}
