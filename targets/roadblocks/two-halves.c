/*
 * @file two-halves.c
 * @brief A bug that needs what two seeds have, each one a half.
 * @details The obstacle: a record of 32 bytes has a mark of eight at its start and
 *          another one at its end, and the bug needs both. Each mark is compared
 *          all at once, so none of them can be found byte by byte. One seed has
 *          the first mark and the other seed has the second one. A fuzzer that
 *          changes one entry at a time never sees both in the same input. One
 *          that joins the start of an entry with the end of another does.
 *
 *          The bug: 24 bytes of the record are copied into a name of 16, over the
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

enum { NAME_SIZE = 16, COPIED = 24, RECORD_SIZE = 32, MARK_SIZE = 8 };

struct session {
    char name[NAME_SIZE];
    void (*greet)(const char *name);
};

/* Volatile, so that each mark has an effect, and with it a branch of its own. */
static volatile unsigned marks;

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
    char record[RECORD_SIZE];
    /* A record has one length. So trimming cannot move the second mark. */
    if (read(STDIN_FILENO, record, sizeof record) != RECORD_SIZE) {
        return 1;
    }
    if (number(record) == number("<record>")) {
        marks |= 1;
    }
    if (number(record + RECORD_SIZE - MARK_SIZE) == number("</record")) {
        marks |= 2;
    }
    if (marks != 3) {
        return 0;
    }

    struct session session = {.greet = greet};
    copy(session.name, record, COPIED);
    session.greet(session.name);
    return 0;
}
