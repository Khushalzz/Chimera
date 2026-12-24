#include <stdio.h>
#include <string.h>
int main(int argc, char **argv) {
    if (argc != 3 || strcmp(argv[1], "hello world") || strcmp(argv[2], "--literal")) {
        fprintf(stderr, "unexpected argc/argv\n"); return 91;
    }
    printf("argc=%d|%s|%s\n", argc, argv[1], argv[2]);
    fprintf(stderr, "fixture stderr\n"); return 37;
}
