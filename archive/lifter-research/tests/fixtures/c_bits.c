static volatile unsigned data=0xf1234567u;
unsigned workload(void){
    unsigned v=data;
    unsigned t=((v>>7)^(v<<3)^0x01020304u);
    return t==0x89fa6eb6u && ((int)v>>31)==-1?42:99;
}
