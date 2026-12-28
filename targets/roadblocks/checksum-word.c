/*
 * @file checksum-word.c
 * @brief A bug behind a word that a checksum protects.
 * @details The obstacle: the input has to start with "SEAL", compared all at once,
 *          and the last four of 24 bytes have to be the checksum of the others,
 *          which is looked at first. Writing the word makes the checksum wrong, and
 *          an input with a wrong one is like any other. Both have to come in one
 *          input, and what the checksum has to be is not known before it is run.
 *          With -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION the checksum is not
 *          looked at, which is what a user does about it.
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

#ifdef FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION
enum { IS_CHECKED = 0 };
#else
enum { IS_CHECKED = 1 };
#endif

struct session {
    char name[NAME_SIZE];
    void (*greet)(const char *name);
};

static void greet(const char *name) {
    printf("hello, %.*s\n", NAME_SIZE, name);
}

enum { SUM_SIZE = 4, BODY_SIZE = LINE_SIZE - SUM_SIZE };

/* The number that four bytes are in memory. */
static uint32_t number(const char *bytes) {
    uint32_t value;
    memcpy(&value, bytes, sizeof value);
    return value;
}

/* A checksum that changes with every byte: FNV-1a. */
static uint32_t checksum(const char *bytes, size_t size) {
    uint32_t sum = 2166136261U;
    for (size_t i = 0; i < size; i++) {
        sum = (sum ^ (unsigned char)bytes[i]) * 16777619U;
    }
    return sum;
}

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
    if (IS_CHECKED && checksum(line, BODY_SIZE) != number(line + BODY_SIZE)) {
        return 0;
    }
    if (number(line) != number("SEAL")) {
        return 2;
    }

    struct session session = {.greet = greet};
    copy(session.name, line, LINE_SIZE);
    session.greet(session.name);
    return 0;
}
