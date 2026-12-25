static volatile signed short data[6]={12,-5,9,1,-2,7};
unsigned workload(void){
    for(int i=0;i<5;i++)for(int j=0;j<5-i;j++){
        signed short a=data[j],b=data[j+1];
        if(a>b){data[j]=b;data[j+1]=a;}
    }
    return data[0]==-5&&data[1]==-2&&data[2]==1&&data[3]==7&&data[4]==9&&data[5]==12?42:99;
}
