/* Original fixed-ROM CHIP-8-inspired interpreter. No external ROM loading. */
typedef unsigned char u8;
extern long game_write(const void *data, unsigned long n);

/* Virtual address 0x200, followed by one sprite byte at 0x216.
 * Each instruction is two bytes, high byte first. */
static volatile const u8 rom[] = {
    0x00,0xe0, 0x60,0x01, 0x61,0x02, 0xa2,0x16,
    0xd0,0x11, 0x70,0x03, 0xd0,0x11, 0x71,0x01,
    0xd0,0x11, 0xd0,0x11, 0x00,0xfd, 0xe0,
};
static volatile u8 v[16];
static volatile u8 pixels[64];
static volatile u8 frame;
static volatile const u8 caption[] = "VM draw 0 collision 0\n";
static const u8 halt_msg[] = "VM halted\n";
static const u8 fault_msg[] = "VM rejected\n";

static __attribute__((noinline)) void render(void)
{
    u8 out[96];
    unsigned n = 0;
    unsigned x, y;
    for (x = 0; x < sizeof(caption)-1; ++x)
        out[n++] = caption[x];
    out[8] = (u8)('0' + frame);
    out[20] = (u8)('0' + v[15]);
    for (y = 0; y < 8; ++y) {
        for (x = 0; x < 8; ++x)
            out[n++] = pixels[y*8+x] ? '#' : '.';
        out[n++] = '\n';
    }
    out[n++] = '\n';
    game_write(out, n);
}

static __attribute__((noinline)) int draw(unsigned x, unsigned y, unsigned index)
{
    unsigned bit, pos;
    u8 sprite;
    if (index < 0x200 || index >= 0x200 + sizeof(rom))
        return 1;
    if (frame >= 9)
        return 1;
    sprite = rom[index-0x200];
    v[15] = 0;
    for (bit = 0; bit < 8; ++bit) {
        if (sprite & 0x80) {
            pos = ((y & 7) * 8) + ((x+bit) & 7);
            if (pixels[pos])
                v[15] = 1;
            pixels[pos] ^= 1;
        }
        sprite = (u8)(sprite + sprite);
    }
    frame++;
    render();
    return 0;
}

int workload(void)
{
    unsigned pc = 0x200, index = 0, steps;
    unsigned p;
    for (steps = 0; steps < 64; ++steps) {
        unsigned hi, lo, kind, x;
        if (pc < 0x200 || pc >= 0x216 || (pc & 1))
            break;
        p = pc-0x200;
        hi = rom[p];
        lo = rom[p+1];
        pc += 2;
        kind = hi & 0xf0;
        x = hi & 15;
        if (hi == 0 && lo == 0xe0) {
            unsigned i;
            for (i = 0; i < 64; ++i)
                pixels[i] = 0;
        } else if (hi == 0 && lo == 0xfd) {
            game_write(halt_msg, sizeof(halt_msg)-1);
            return 0;
        } else if (kind == 0x60) {
            v[x] = (u8)lo;
        } else if (kind == 0x70) {
            v[x] = (u8)(v[x] + lo);
        } else if (kind == 0xa0) {
            index = x*256 + lo;
        } else if (kind == 0xd0 && (lo & 15) == 1) {
            unsigned y = lo >> 4;
            if (draw(v[x], v[y], index))
                break;
        } else {
            break;
        }
    }
    game_write(fault_msg, sizeof(fault_msg)-1);
    return 2;
}
