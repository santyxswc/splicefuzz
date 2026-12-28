/*
 * @file decimal.c
 * @brief A bug behind a number that is written in decimal.
 * @details The obstacle: the input has to start with "3141592653", and the program
 *          compares the number that these digits are. What it compares is not in the
 *          input: there it is written in another way. So splicefuzz does not
 *          find where it comes from, and one input in 10^10 has it.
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

/* Reads the digits at the start of a text. */
static uint64_t number(const char *text) {
    uint64_t value = 0;
    for (; *text >= '0' && *text <= '9'; text++) {
        value = value * 10 + (uint64_t)(*text - '0');
    }
    return value;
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
    if (number(line) != 3141592653U) {
        return 0;
    }

    struct session session = {.greet = greet};
    copy(session.name, line, LINE_SIZE);
    session.greet(session.name);
    return 0;
}
