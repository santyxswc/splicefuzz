/*
 * @file stack-write.c
 * @brief A line that is longer than the local variable it is copied to.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

#include "mark.h"

/** Bytes of the name. */
#define NAME 8

/**
 * @brief Copies a name to a local variable, and has the bug.
 *
 * @param[in] text The name.
 *
 * @param[in] length Its length.
 *
 * @return Something that depends on the copy.
 */
__attribute__((noinline)) static int copy_name(const char *text, size_t length) {
    volatile char name[NAME] = {0};
    for (size_t at = 0; at < length; at++) {
        BUG_MARK("stack-write", at >= NAME);
        name[at] = text[at];
    }
    return name[length / 2];
}

int main(void) {
    char text[64];
    size_t length = bug_input(text, sizeof text);
    if (length < 2) {
        return 0;
    }
    /* A name with a mark, or one without it. */
    if (text[0] == '@') {
        return copy_name(text + 1, length - 1) == 'x';
    }
    return copy_name(text, length) == 'y';
}
