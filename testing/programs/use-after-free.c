/*
 * @file use-after-free.c
 * @brief Reads a heap block after it was freed.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

#include <stdlib.h>

int main(void) {
    volatile char *block = malloc(16);
    if (block == NULL) {
        return 99;
    }
    block[0] = 0;
    free((void *)block);
    return block[0];
}
