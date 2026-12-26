/* Vary allocation and read size with runtime argc. Preserve embedded NULs. */
#include <stdlib.h>
#include <unistd.h>
int main(int argc, char **argv) {
    (void)argv;
    size_t length = (size_t)argc * 2;
    char *buffer = malloc(length);
    if (!buffer) return 71;
    ssize_t n = read(0, buffer, length);
    int failed = n < 0 || write(1, buffer, (size_t)n) != n;
    free(buffer);
    return failed ? 72 : 0;
}
