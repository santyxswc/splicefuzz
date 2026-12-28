/*
 * @file double-free.c
 * @brief A block that two orders release.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

#include <stdlib.h>

#include "mark.h"

/**
 * @brief Releases a block, and has the bug.
 *
 * @param[in] block The block.
 *
 * @param[in,out] released How many times it was released.
 */
__attribute__((noinline)) static void release(void *volatile *block, int *released) {
    BUG_MARK("double-free", *released > 0);
    free(*block);
    *released += 1;
}

int main(void) {
    char text[64];
    size_t length = bug_input(text, sizeof text);
    void *volatile block = malloc(16);
    int released = 0;
    for (size_t at = 0; at < length; at++) {
        /* To cancel and to finish release it, and each forgets about the other. */
        if (text[at] == 'c') {
            release(&block, &released);
        } else if (text[at] == 'f' && at > 0) {
            release(&block, &released);
        }
    }
    return 0;
}
