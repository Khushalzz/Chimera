#include <stdint.h>
#include <inttypes.h>
#include <stdio.h>
extern uint64_t chimera_eval(uint64_t,uint64_t);
int main(void) {
    uint64_t s=UINT64_C(0x12345678abcdef00);
    for (unsigned i=0;i<128;i++) {
        s=s*UINT64_C(6364136223846793005)+1;
        uint64_t a=s;
        s=s*UINT64_C(6364136223846793005)+1;
        uint64_t b=s;
        printf("%016" PRIx64 "\n",chimera_eval(a,b));
    }
    return 0;
}
