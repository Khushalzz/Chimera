/* Original freestanding parsing/format library; intentionally no libc. */
#include "minilib.h"

volatile unsigned mini_pos;
volatile unsigned mini_val;
static const volatile unsigned places[4] = {1000u,100u,10u,1u};

unsigned mini_field(const volatile unsigned char *p, unsigned pos)
{
    unsigned value=0, count=0;
    while (count <= 3u) {
        unsigned ch=p[pos];
        if (ch==0 || ch==',') {
            if (count==0)
                return 2;
            mini_pos=pos+1;
            mini_val=value;
            if (ch==0)
                return 1;
            return 0;
        }
        if (count==3u || ch<'0' || ch>'9')
            return 2;
        value=value*10u+(ch-'0');
        count+=1;
        pos+=1;
    }
    return 2;
}

/* All callers supply 0..9999; decimal output exactly four digits. */
void mini_format4(volatile unsigned char *out, unsigned value)
{
    unsigned i;
    for (i=0; i<4u; i+=1) {
        unsigned place=places[i];
        unsigned digit='0';
        while (value>=place) {
            value-=place;
            digit+=1;
        }
        out[i]=(unsigned char)digit;
    }
}
