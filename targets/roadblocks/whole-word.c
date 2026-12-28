/*
 * @file whole-word.c
 * @brief A bug behind a word of eight bytes, which is compared all at once.
 * @details The obstacle: the input has to start with "SPLICED!". The eight bytes
 *          are one number for the program, and one comparison. Seven right bytes
 *          do what none does, so the coverage gives no steps, and the whole word
 *          has to come in one input: one chance in 2^64. Somebody who knows the
 *          word can give it to the fuzzer in a dictionary: whole-word.dict.
 *
 *          The bug: a line of 24 bytes is copied into a name of 16, over the
 *          address of a function that is called next. The program ends with
 *          SIGSEGV, also without a sanitizer. targets/README.md has the exception.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.5.0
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

/* The number that eight bytes are in memory. */
static uint64_t number(const char *bytes) {
    uint64_t value;
    memcpy(&value, bytes, sizeof value);
    return value;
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
    if (number(line) != number("SPLICED!")) {
        return 0;
    }

    struct session session = {.greet = greet};
    copy(session.name, line, sizeof line);
    session.greet(session.name);
    return 0;
}
