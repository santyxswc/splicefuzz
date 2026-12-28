/*
 * @file string.c
 * @brief A bug behind a word that strcmp compares.
 * @details The obstacle: the first line of the input has to be "open-session", with
 *          nothing before or after it. The comparison is in the C library, so the
 *          program has one edge for a wrong word, however much of it is right.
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

/* Not inlined, so that the compiler does not see how much fits. */
__attribute__((noinline)) static void copy(char *to, const char *from, size_t size) {
    for (size_t i = 0; i < size; i++) {
        to[i] = from[i];
    }
}

int main(void) {
    char line[LINE_SIZE + 1] = {0};
    if (read(STDIN_FILENO, line, LINE_SIZE) < 0) {
        return 1;
    }
    line[strcspn(line, "\n")] = '\0';
    if (strcmp(line, "open-session") != 0) {
        return 0;
    }

    struct session session = {.greet = greet};
    copy(session.name, line, LINE_SIZE);
    session.greet(session.name);
    return 0;
}
