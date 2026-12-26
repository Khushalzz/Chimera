#ifndef CHIMERA_CSVSTAT_MINILIB_H
#define CHIMERA_CSVSTAT_MINILIB_H
extern volatile unsigned mini_pos;
extern volatile unsigned mini_val;
/* 0=field followed by comma, 1=field followed by NUL, 2=invalid. */
unsigned mini_field(const volatile unsigned char *p, unsigned pos);
void mini_format4(volatile unsigned char *out, unsigned value);
extern void game_write(const volatile unsigned char *p, unsigned long n);
#endif
