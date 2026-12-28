/*
 * @file dispatch.c
 * @brief Becomes one of several programs, so that one target has the bugs of all.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

/*
 * dispatch INPUT PROGRAM...
 *
 * The first byte of the input is a letter: `a` is the first program. The rest is the
 * standard input of the program, which has the same process.
 */
int main(int argc, char **argv) {
    char text[1024];
    FILE *input = argc > 2 ? fopen(argv[1], "rb") : NULL;
    if (input == NULL) {
        return 99;
    }
    int letter = fgetc(input);
    size_t length = fread(text, 1, sizeof text, input);
    fclose(input);
    int number = letter - 'a';
    if (number < 0 || number >= argc - 2) {
        return 1;
    }
    /* It fits in the pipe, so nobody has to read it yet. */
    int ends[2];
    if (pipe(ends) != 0 || write(ends[1], text, length) != (ssize_t)length ||
        dup2(ends[0], STDIN_FILENO) < 0) {
        return 98;
    }
    close(ends[0]);
    close(ends[1]);
    char *program[] = {argv[2 + number], NULL};
    execv(program[0], program);
    return 97;
}
