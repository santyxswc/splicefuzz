/*
 * @file mark.h
 * @brief Says when a planted bug is reached and when it happens.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

#ifndef SPLICEFUZZ_BUG_MARK_H
#define SPLICEFUZZ_BUG_MARK_H

/*
 * The idea is the one of the canaries of Magma (A. Hazimeh, A. Herrera and M. Payer,
 * "Magma: A Ground-Truth Fuzzing Benchmark", 2020): the condition of a bug is known and
 * is checked right before it, so what a tool says can be compared with what happened.
 * No code of it is used.
 *
 * Each mark is one call to write(2), so nothing is lost in a buffer if the next
 * instruction ends the program. It goes to the standard error, in a line of its own that
 * is not like anything a sanitizer writes.
 */

#include <stddef.h>
#include <unistd.h>

/**
 * @brief Writes a line once.
 *
 * @param[in,out] done Whether it was written before.
 *
 * @param[in] line The line, with its line feed.
 *
 * @param[in] size Its length.
 */
static inline void bug_mark(int *done, const char *line, size_t size) {
    if (!*done) {
        *done = 1;
        /* If it cannot be written, the test that reads it fails. */
        (void)!write(STDERR_FILENO, line, size);
    }
}

/**
 * @brief Marks a bug. It comes right before the statement that has it.
 *
 * @param[in] identifier The name of the bug in the manifest, a string literal.
 *
 * @param[in] condition Whether the statement is an error this time. It is evaluated
 * once and must not have the error itself.
 */
#define BUG_MARK(identifier, condition)                                             \
    do {                                                                            \
        static int reached;                                                         \
        static int triggered;                                                       \
        static const char reached_line[] = "\nbug-mark reached " identifier "\n";    \
        static const char triggered_line[] = "\nbug-mark triggered " identifier "\n"; \
        bug_mark(&reached, reached_line, sizeof reached_line - 1);                  \
        if (condition) {                                                            \
            bug_mark(&triggered, triggered_line, sizeof triggered_line - 1);        \
        }                                                                           \
    } while (0)

/**
 * @brief Reads the standard input.
 *
 * @param[out] text Receives the text, with a zero at the end.
 *
 * @param[in] size How much fits, the zero included.
 *
 * @return The length of the text.
 */
static inline size_t bug_input(char *text, size_t size) {
    size_t length = 0;
    while (length + 1 < size) {
        ssize_t got = read(STDIN_FILENO, text + length, size - 1 - length);
        if (got <= 0) {
            break;
        }
        length += (size_t)got;
    }
    text[length] = '\0';
    return length;
}

#endif
