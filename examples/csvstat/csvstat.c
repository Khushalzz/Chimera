/* Original command-line CSV summary utility, separately compiled from library. */
#include "minilib.h"

static volatile unsigned char line[] =
    "count=0000 min=0000 max=0000 sum=0000 avg=0000\n";

unsigned workload_usage(void)
{
    return 2;
}

unsigned workload(void)
{
    return workload_usage();
}

unsigned workload_argv(const volatile unsigned char *input)
{
    unsigned pos=0, count=0, sum=0, min=999, max=0, avg=0;
    while (count < 8u) {
        unsigned result=mini_field(input,pos);
        if (result==2u)
            return 2;
        unsigned n=mini_val;
        pos=mini_pos;
        if (n<min)
            min=n;
        if (n>max)
            max=n;
        sum+=n;
        count+=1;
        if (result==1u) {
            unsigned left=sum;
            while (left>=count) {
                left-=count;
                avg+=1;
            }
            mini_format4(line+6,count);
            mini_format4(line+15,min);
            mini_format4(line+24,max);
            mini_format4(line+33,sum);
            mini_format4(line+42,avg);
            game_write(line,sizeof line-1);
            return 0;
        }
    }
    return 2;
}
