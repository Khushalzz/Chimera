/* Original ordinary static musl application, no private runtime assumptions.
 * Uses genuine libc strcmp, strlen and write, not custom implementations.
 */
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    if (argc != 2)
        return 2;
    size_t n = strlen(argv[1]);
    int equal = strcmp(argv[1], "hello") == 0;
    if (write(STDOUT_FILENO, argv[1], n) < 0)
        return 7;
    return equal ? 0 : 3;
}
