/*
 * @file heap-overflow.c
 * @brief Writes one byte past the end of a heap block.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

#include <stdlib.h>

int main(int argc, char **argv) {
    (void)argv;
    volatile char *block = malloc(16);
    if (block == NULL) {
        return 99;
    }
    block[15 + argc] = 'x';
    return 0;
}
