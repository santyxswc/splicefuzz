/*
 * @file heap-write.c
 * @brief A record that is longer than the block that was asked for it.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

#include <stdlib.h>

#include "mark.h"

/**
 * @brief Fills a block, and has the bug.
 *
 * @param[out] block The block.
 *
 * @param[in] size Its size.
 *
 * @param[in] text What is copied.
 *
 * @param[in] length How much.
 */
__attribute__((noinline)) static void fill(volatile char *block, size_t size, const char *text,
                                           size_t length) {
    for (size_t at = 0; at < length; at++) {
        BUG_MARK("heap-write", at >= size);
        block[at] = text[at];
    }
}

int main(void) {
    char text[64];
    size_t length = bug_input(text, sizeof text);
    if (length < 2) {
        return 0;
    }
    /* The size that the record says, or the usual one. */
    size_t size = 8;
    if (text[0] >= '1' && text[0] <= '9') {
        size = (size_t)(text[0] - '0');
    }
    char *block = malloc(size);
    if (block == NULL) {
        return 0;
    }
    if (size == 8) {
        fill(block, size, text, length);
    } else {
        fill(block, size, text + 1, length - 1);
    }
    int result = block[0] == 'x';
    free(block);
    return result;
}
