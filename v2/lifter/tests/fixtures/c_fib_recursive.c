static volatile unsigned input=8;
__attribute__((noinline,noclone)) static unsigned fib(unsigned n){if(n<2)return n;return fib(n-1)+fib(n-2);}
unsigned workload(void){return fib(input)==21?42:99;}
