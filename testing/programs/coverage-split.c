/*
 * @file coverage-split.c
 * @brief Calls a shared library that it is linked with, with the first byte of its standard input.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

#include <stdio.h>

extern int library_branch(int number);

int main(void) {
    int byte = getchar();
    printf("%d\n", library_branch(byte == EOF ? 0 : byte - '0'));
    return 0;
}
