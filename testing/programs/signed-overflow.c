/*
 * @file signed-overflow.c
 * @brief Overflows a signed integer and exits with 0.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

#include <limits.h>

int main(int argc, char **argv) {
    (void)argv;
    volatile int sum = INT_MAX;
    sum = sum + argc;
    return 0;
}
