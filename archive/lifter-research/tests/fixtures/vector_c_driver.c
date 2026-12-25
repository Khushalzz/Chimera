#include <stddef.h>
#include <stdio.h>
#include <string.h>

#ifdef OWNED_SSE2
extern void owned_sse2(const unsigned char *, const unsigned char *, unsigned char *);
#else
extern int chimera_slice(const unsigned char *, size_t, const unsigned char *, size_t, unsigned char *, size_t);
#endif

int main(void) {
    for (unsigned k=0;k<64;k++) {
        unsigned char a[16], b[16], out[16];
        for (unsigned i=0;i<16;i++) {
            a[i]=(unsigned char)(k*17+i*31+255);
            b[i]=(unsigned char)(k*29+i*13+1);
            out[i]=0xA5;
        }
#ifdef OWNED_SSE2
        owned_sse2(a,b,out);
#else
        /* An invalid length must fail without touching the output. */
        if (chimera_slice(a,15,b,16,out,16)!=1) return 81;
        if (chimera_slice(a,16,b,15,out,16)!=1) return 82;
        if (chimera_slice(a,16,b,16,out,15)!=1) return 83;
        if (chimera_slice(NULL,16,b,16,out,16)!=1) return 84;
        for (unsigned i=0;i<16;i++) if (out[i]!=0xA5) return 85;
        if (chimera_slice(a,16,b,16,out,16)!=0) return 86;
        /* Output aliases the first input: all loads precede the terminal store. */
        if (chimera_slice(a,16,b,16,a,16)!=0 || memcmp(a,out,16)) return 87;
#endif
        if (fwrite(out,1,16,stdout)!=16) return 88;
    }
    return 0;
}
