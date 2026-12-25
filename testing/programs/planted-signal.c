/*
 * @file planted-signal.c
 * @brief Has two bugs for the fuzzer to find without a sanitizer. The first byte of the
 *        file in its argument decides: from 0xc0 on it writes through a null pointer,
 *        and from 0x80 to 0xbf it aborts.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv) {
    FILE *input = argc > 1 ? fopen(argv[1], "rb") : NULL;
    if (input == NULL) {
        return 99;
    }
    int first = fgetc(input);
    fclose(input);
    if (first == EOF) {
        return 1;
    }
    if (first >= 0xc0) {
        volatile int *nowhere = NULL;
        *nowhere = first;
    }
    if (first >= 0x80) {
        abort();
    }
    return 0;
}
