static volatile unsigned char data[9]={49,50,51,52,53,54,55,56,57};
unsigned workload(void){
    unsigned crc=0xffffffffu;
    for(int i=0;i<9;i++){
        crc^=data[i];
        for(int j=0;j<8;j++)crc=(crc>>1)^((0u-(crc&1u))&0xedb88320u);
    }
    return (crc^0xffffffffu)==0xcbf43926u?42:99;
}
