/*
 * @file magic-bytes.c
 * @brief A bug behind a word of four bytes, which is compared one byte at a time.
 * @details The obstacle: the input has to start with "BOOM". A fuzzer that does
 *          not look at the coverage has to guess the four bytes at once, one
 *          chance in 2^32. One that does look sees another edge for each byte,
 *          and guesses them one by one.
 *
 *          The bug: a line of 24 bytes is copied into a name of 16, over the
 *          address of a function that is called next. The program ends with
 *          SIGSEGV, also without a sanitizer. targets/README.md has the exception.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

#include <stddef.h>
#include <stdio.h>
#include <unistd.h>

enum { NAME_SIZE = 16, LINE_SIZE = 24 };

struct session {
    char name[NAME_SIZE];
    void (*greet)(const char *name);
};

/* Volatile, so that the compiler cannot join the comparisons in one: each byte
 * that matches has an effect, and with it a branch of its own. */
static volatile unsigned matched;

static void greet(const char *name) {
    printf("hello, %.*s\n", NAME_SIZE, name);
}

/* Not inlined, so that the compiler does not see how much fits. */
__attribute__((noinline)) static void copy(char *to, const char *from, size_t size) {
    for (size_t i = 0; i < size; i++) {
        to[i] = from[i];
    }
}

int main(void) {
    char line[LINE_SIZE] = {0};
    if (read(STDIN_FILENO, line, sizeof line) < 0) {
        return 1;
    }

    if (line[0] != 'B') {
        return 0;
    }
    matched = 1;
    if (line[1] != 'O') {
        return 0;
    }
    matched = 2;
    if (line[2] != 'O') {
        return 0;
    }
    matched = 3;
    if (line[3] != 'M') {
        return 0;
    }
    matched = 4;

    struct session session = {.greet = greet};
    copy(session.name, line, sizeof line);
    session.greet(session.name);
    return 0;
}
