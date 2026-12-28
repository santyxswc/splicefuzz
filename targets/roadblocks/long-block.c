/*
 * @file long-block.c
 * @brief A bug behind a block of 20 bytes, which memcmp compares.
 * @details The obstacle: the input has to start with 20 bytes that a program would
 *          have as a constant, such as an identifier. The compiler makes a few
 *          comparisons of wide registers out of the call, and all of them have to
 *          be right to reach anything new: one chance in 2^160.
 *
 *          The bug: a line of 24 bytes is copied into a name of 16, over the
 *          address of a function that is called next. The program ends with
 *          SIGSEGV, also without a sanitizer. targets/README.md has the exception.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.6.0
 * @copyright Apache-2.0
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

enum { NAME_SIZE = 16, LINE_SIZE = 24 };

struct session {
    char name[NAME_SIZE];
    void (*greet)(const char *name);
};

static void greet(const char *name) {
    printf("hello, %.*s\n", NAME_SIZE, name);
}

static const char identifier[] = "\x7f\x01" "7c9e6679-SPLICE" "\x02\xfe";

/* Not inlined, so that the compiler does not see how much fits. */
__attribute__((noinline)) static void copy(char *to, const char *from, size_t size) {
    for (size_t i = 0; i < size; i++) {
        to[i] = from[i];
    }
}

int main(void) {
    char line[LINE_SIZE] = {0};
    if (read(STDIN_FILENO, line, LINE_SIZE) < 0) {
        return 1;
    }
    if (memcmp(line, identifier, sizeof identifier) != 0) {
        return 0;
    }

    struct session session = {.greet = greet};
    copy(session.name, line, LINE_SIZE);
    session.greet(session.name);
    return 0;
}
