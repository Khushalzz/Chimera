#include "upstream/cobs.h"

#define LIMIT 512
static uint8_t input[LIMIT], restored[LIMIT];
static uint8_t frame[COBS_ENCODE_DST_BUF_LEN_MAX(LIMIT) + 1];
extern long send_bytes(const void *, size_t);

static unsigned digit(unsigned c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return 16;
}

/* One hex argument. Write a zero-terminated wire frame and the decoded bytes. */
int packet(const unsigned char *hex) {
    size_t n = 0;
    while (*hex) {
        if (n == LIMIT) return 2;
        unsigned hi = digit(hex[0]), lo = digit(hex[1]);
        if (hi > 15 || lo > 15) return 2;
        input[n++] = (hi << 4) | lo;
        hex += 2;
    }
    cobs_encode_result enc = cobs_encode(frame, sizeof frame - 1, input, n);
    if (enc.status || enc.out_len >= sizeof frame) return 3;
    frame[enc.out_len] = 0;
    cobs_decode_result dec = cobs_decode(restored, sizeof restored, frame, enc.out_len);
    if (dec.status || dec.out_len != n) return 4;
    for (size_t i = 0; i < n; i++)
        if (restored[i] != input[i]) return 4;

    if (send_bytes(frame, enc.out_len + 1) != (long)enc.out_len + 1) return 5;
    if (n && send_bytes(restored, n) != (long)n) return 5;
    return 0;
}
