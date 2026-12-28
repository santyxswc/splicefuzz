/*
 * @file signed-overflow.c
 * @brief A number that is too large for its type. Only UndefinedBehaviorSanitizer sees it.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

#include <limits.h>

#include "mark.h"

/**
 * @brief Adds a digit to a number, and has the bug.
 *
 * @param[in] number The number.
 *
 * @param[in] digit The digit.
 *
 * @return The new number.
 */
__attribute__((noinline)) static int add_digit(volatile int number, volatile int digit) {
    int tens = number > INT_MAX / 10 ? INT_MAX : number * 10;
    BUG_MARK("signed-overflow", tens > INT_MAX - digit);
    return tens + digit;
}

int main(void) {
    char text[64];
    size_t length = bug_input(text, sizeof text);
    int number = 0;
    for (size_t at = 0; at < length; at++) {
        if (text[at] >= '0' && text[at] <= '9') {
            number = add_digit(number, text[at] - '0');
        } else if (text[at] == 'M') {
            /* The largest number has a short name. */
            number = INT_MAX;
        } else if (text[at] == '+') {
            number = add_digit(number, 1);
        }
    }
    return number == 77;
}
