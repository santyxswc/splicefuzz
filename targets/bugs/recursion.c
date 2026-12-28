/*
 * @file recursion.c
 * @brief References that are followed without asking whether they form a circle.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

#include "mark.h"

/** Entries that can refer to others. */
#define ENTRIES 10

/** Which entry each one refers to. The digit of itself in the text says it. */
static int next[ENTRIES];

/**
 * @brief Tells whether an entry leads to a circle.
 *
 * @param[in] entry The entry.
 *
 * @return Whether it does. An entry that refers to nothing ends the way.
 */
static int is_circular(int entry) {
    for (int steps = 0; steps <= ENTRIES; steps++) {
        if (entry < 0) {
            return 0;
        }
        entry = next[entry];
    }
    return 1;
}

/**
 * @brief Follows a reference, and has the bug.
 *
 * @param[in] entry The entry.
 *
 * @param[in] depth How deep it is.
 *
 * @return How many entries were followed.
 */
__attribute__((noinline)) static int follow(int entry, int depth) {
    volatile char frame[256];
    BUG_MARK("recursion", is_circular(entry));
    frame[depth % 256] = 1;
    if (next[entry] < 0) {
        return depth;
    }
    /* What is done after the call keeps it from becoming a jump. */
    return follow(next[entry], depth + 1) + frame[depth % 256];
}

int main(void) {
    char text[64];
    size_t length = bug_input(text, sizeof text);
    if (length == 0) {
        return 0;
    }
    for (int entry = 0; entry < ENTRIES; entry++) {
        next[entry] = -1;
    }
    for (size_t at = 0; at < length && at < ENTRIES; at++) {
        if (text[at] >= '0' && text[at] <= '9') {
            next[at] = text[at] - '0';
        }
    }
    return follow(0, 0) == 99;
}
