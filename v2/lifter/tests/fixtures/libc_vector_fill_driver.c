/* Owned independently assembled legacy SSE2 fill oracle. */
#include <stdint.h>
#include <stdio.h>
extern void owned_sse2_fill16(uint32_t, unsigned char *);
int main(void) {
    for (uint32_t i=0;i<256;i++) {
        uint32_t input=(UINT32_C(0x9e377900)^(i*UINT32_C(0x01010100)))|i;
        unsigned char out[16];
        owned_sse2_fill16(input,out);
        if (fwrite(out,1,sizeof(out),stdout)!=sizeof(out)) return 1;
    }
    return 0;
}
