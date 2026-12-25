/* Original, narrow standalone C library for the CHIMERA owned fixtures.
 * Supported: four independent 256-byte aligned allocations, valid frees,
 * strcmp, strlen, fputs/puts and literal formats with %d/%u/%s/%%.
 * Single-threaded. Not a general libc or compatibility with musl/glibc.
 * Only synchronous write calls to stdout or stderr; no other host services.
 */
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>

extern long mini_write(int, const char *, size_t);

static _Alignas(max_align_t) unsigned char pool[4][256];
static unsigned char used[4];
static FILE out_stream, err_stream;
FILE *stdout = &out_stream;
FILE *stderr = &err_stream;

void *malloc(size_t n) {
    if (n == 0 || n > sizeof(pool[0])) return NULL;
    for (unsigned i = 0; i < 4; ++i) {
        if (!used[i]) {
            used[i] = 1;
            return pool[i];
        }
    }
    return NULL;
}
void free(void *p) {
    if (!p) return;
    for (unsigned i = 0; i < 4; ++i) {
        if (p == pool[i]) {
            used[i] = 0;
            return;
        }
    }
    /* Invalid pointer/free is outside this bounded fixture library's API. */
}
size_t strlen(const char *s) {
    size_t n = 0;
    while (s[n]) ++n;
    return n;
}
int strcmp(const char *a, const char *b) {
    while (*a && *a == *b) { ++a; ++b; }
    return (unsigned char)*a - (unsigned char)*b;
}
static int stream_fd(FILE *stream) {
    if (stream == stdout) return 1;
    if (stream == stderr) return 2;
    return -1;
}
static int send_bytes(int fd, const char *s, unsigned n) {
    unsigned off = 0;
    if (fd != 1 && fd != 2) return -1;
    while (off < n) {
        long result = mini_write(fd, s + off, n - off);
        if (result <= 0 || (unsigned long)result > n - off) return -1;
        off += (unsigned)result;
    }
    return (int)n;
}
static int send_text(int fd, const char *s) {
    unsigned n = 0;
    if (!s) return -1;
    while (n < 1024 && s[n]) ++n;
    if (n == 1024) return -1;
    return send_bytes(fd, s, n);
}
int fputs(const char *s, FILE *stream) {
    return send_text(stream_fd(stream), s);
}
int puts(const char *s) {
    int n = send_text(1, s);
    if (n < 0 || send_bytes(1, "\n", 1) < 0) return -1;
    return n + 1;
}
static int send_uint(int fd, unsigned value) {
    static const unsigned dec[10] = {
        1000000000u,100000000u,10000000u,1000000u,100000u,
        10000u,1000u,100u,10u,1u
    };
    char buf[10];
    unsigned n = 0;
    for (unsigned i = 0; i < 10; ++i) {
        unsigned digit = 0;
        while (value >= dec[i]) {
            value -= dec[i];
            ++digit;
        }
        if (digit || n || i == 9) buf[n++] = (char)('0'+digit);
    }
    return send_bytes(fd, buf, n);
}
static int mini_vformat(int fd, const char *fmt, va_list args) {
    int total = 0;
    if (fd != 1 && fd != 2) return -1;
    for (unsigned i=0; i<1024; ++i) {
        int n;
        char ch = fmt[i];
        if (!ch) return total;
        if (ch != '%') {
            n = send_bytes(fd, fmt+i, 1);
        } else {
            if (++i == 1024) return -1;
            ch = fmt[i];
            if (ch == '%') {
                n = send_bytes(fd, fmt+i, 1);
            } else if (ch == 's') {
                n = send_text(fd, va_arg(args, const char *));
            } else if (ch == 'u') {
                n = send_uint(fd, va_arg(args, unsigned));
            } else if (ch == 'd') {
                int v = va_arg(args, int);
                unsigned mag = (unsigned)v;
                if (v < 0) {
                    if (send_bytes(fd, "-", 1) < 0) return -1;
                    ++total;
                    mag = 0u-mag;
                }
                n = send_uint(fd, mag);
            } else {
                return -1;
            }
        }
        if (n < 0) return -1;
        total += n;
    }
    return -1;
}
int printf(const char *fmt, ...) {
    va_list args; va_start(args, fmt);
    int n = mini_vformat(1, fmt, args);
    va_end(args); return n;
}
int fprintf(FILE *stream, const char *fmt, ...) {
    va_list args; va_start(args, fmt);
    int n = mini_vformat(stream_fd(stream), fmt, args);
    va_end(args); return n;
}
