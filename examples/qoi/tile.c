#include <stddef.h>

static unsigned char encoded[14 + 64 * 5 + 8];
static unsigned char pixels[64 * 4];

static void zero_bytes(void *data, size_t size) {
    unsigned char *bytes = data;
    for (size_t i = 0; i < size; i++) bytes[i] = 0;
}

/* One encoder invocation per process, with a fixed worst-case buffer. */
#define QOI_IMPLEMENTATION
#define QOI_NO_STDIO
#define QOI_MALLOC(size) ((size) <= sizeof encoded ? encoded : NULL)
#define QOI_ZEROARR(array) zero_bytes(array, sizeof(array))
#include "upstream/qoi.h"

extern long send_bytes(const void *, size_t);

static unsigned digit(unsigned c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return 16;
}

int encode_tile(const unsigned char *hex) {
    for (size_t i = 0; i < sizeof pixels; i++) {
        unsigned hi = digit(*hex++);
        if (hi > 15) return 2;
        unsigned lo = digit(*hex++);
        if (lo > 15) return 2;
        pixels[i] = (hi << 4) | lo;
    }
    if (*hex) return 2;
    const qoi_desc desc = {8, 8, 4, QOI_SRGB};
    int length;
    void *file = qoi_encode(pixels, &desc, &length);
    if (!file) return 3;
    if (send_bytes(file, length) != length) return 4;
    return 0;
}
