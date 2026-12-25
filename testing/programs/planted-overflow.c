/*
 * @file planted-overflow.c
 * @brief Has a bug for the fuzzer to find: it copies a line of the file in its argument
 *        into a block of 16 bytes, whatever its length is, and prints the block.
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
    char *name = malloc(16);
    if (name == NULL) {
        return 98;
    }
    size_t length = 0;
    int byte;
    while ((byte = fgetc(input)) != EOF && byte != '\n') {
        /* The planted bug: nobody compares the length with the 16 bytes. */
        name[length++] = (char)byte;
    }
    fclose(input);
    /* The block is used, so that a compiler that optimizes keeps the copy and the bug. */
    fwrite(name, 1, length < 16 ? length : 16, stdout);
    free(name);
    return length == 0;
}
