/*
 * @file neighbours.c
 * @brief Two bugs in one function, two lines apart.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

#include <stdlib.h>

#include "mark.h"

/** Bytes of each block. */
#define SIZE 8

/**
 * @brief Moves a byte from one block to another, and has both bugs.
 *
 * @param[in] from The block that is read.
 *
 * @param[in] source Which byte of it. It is not checked: the first bug.
 *
 * @param[out] to The block that is written.
 *
 * @param[in] target Which byte of it. It is not checked: the second bug.
 */
__attribute__((noinline)) static void move(const volatile char *from, size_t source,
                                           volatile char *to, size_t target) {
    BUG_MARK("neighbour-read", source >= SIZE);
    char byte = from[source];
    BUG_MARK("neighbour-write", target >= SIZE);
    to[target] = byte;
}

int main(void) {
    char text[64];
    size_t length = bug_input(text, sizeof text);
    char *from = calloc(1, SIZE);
    char *to = calloc(1, SIZE);
    if (length >= 3 && from != NULL && to != NULL && text[1] >= '0' && text[1] <= '9' &&
        text[2] >= '0' && text[2] <= '9') {
        size_t first = (size_t)(text[1] - '0');
        size_t second = (size_t)(text[2] - '0');
        /* The order of the two numbers depends on the first letter. */
        if (text[0] == '<') {
            move(from, second, to, first);
        } else {
            move(from, first, to, second);
        }
    }
    free(from);
    free(to);
    return 0;
}
