/*
 * @file heap-read.c
 * @brief An index of the input that is not compared with the size of the table.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

#include <stdlib.h>

#include "mark.h"

/** Elements of the table. */
#define ELEMENTS 4

/**
 * @brief Reads an element, and has the bug.
 *
 * @param[in] table The table.
 *
 * @param[in] index Which one.
 *
 * @return The element.
 */
__attribute__((noinline)) static int element(const volatile int *table, size_t index) {
    BUG_MARK("heap-read", index >= ELEMENTS);
    return table[index];
}

int main(void) {
    char text[64];
    size_t length = bug_input(text, sizeof text);
    int *table = calloc(ELEMENTS, sizeof *table);
    if (length < 2 || table == NULL) {
        free(table);
        return 0;
    }
    int result = 0;
    /* A digit, or a letter. */
    if (text[1] >= '0' && text[1] <= '9') {
        result = element(table, (size_t)(text[1] - '0'));
    } else if (text[1] >= 'a' && text[1] <= 'g') {
        result = element(table, (size_t)(text[1] - 'a')) + 1;
    }
    free(table);
    return result == 7;
}
