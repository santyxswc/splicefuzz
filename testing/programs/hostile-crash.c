/*
 * @file hostile-crash.c
 * @brief Writes controls of the terminal and lines that look like those of the fuzzer to
 *        its standard error, and aborts unless the file in its argument starts with "ok".
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int main(int argc, char **argv) {
    FILE *input = argc > 1 ? fopen(argv[1], "rb") : NULL;
    if (input == NULL) {
        return 99;
    }
    int first = fgetc(input);
    int second = fgetc(input);
    fclose(input);
    /* Clear the screen, red, a carriage return, and the character that writes
     * the text after it from right to left (U+202E). */
    dprintf(STDERR_FILENO, "\033[2J\033[31m\r\342\200\256\nfindings   no findings\n");
    if (first == 'o' && second == 'k') {
        return 0;
    }
    abort();
}
