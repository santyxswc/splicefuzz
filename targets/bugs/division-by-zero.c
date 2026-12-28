/*
 * @file division-by-zero.c
 * @brief An average of no numbers.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

#include "mark.h"

/**
 * @brief Divides, and has the bug.
 *
 * @param[in] sum The sum.
 *
 * @param[in] count How many numbers there are.
 *
 * @return The average.
 */
__attribute__((noinline)) static int average(volatile int sum, volatile int count) {
    BUG_MARK("division-by-zero", count == 0);
    return sum / count;
}

int main(void) {
    char text[64];
    size_t length = bug_input(text, sizeof text);
    int sum = 0;
    int count = 0;
    for (size_t at = 0; at < length; at++) {
        if (text[at] >= '0' && text[at] <= '9') {
            sum += text[at] - '0';
            count++;
        } else if (text[at] == '=') {
            return average(sum, count) == 11;
        }
    }
    /* The end of the text is the end of the list too. */
    return length > 1 && average(sum, count) == 12;
}
