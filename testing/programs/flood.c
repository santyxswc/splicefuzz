/*
 * @file flood.c
 * @brief Writes the number of blocks in its argument to standard error, whatever\n *        happens to them, and exits with 0.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
    char block[4096];
    int count = argc > 1 ? atoi(argv[1]) : 0;
    memset(block, 'x', sizeof block);
    for (int i = 0; i < count; i++) {
        (void)!write(STDERR_FILENO, block, sizeof block);
    }
    return 0;
}
