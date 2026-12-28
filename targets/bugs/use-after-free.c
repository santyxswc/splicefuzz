/*
 * @file use-after-free.c
 * @brief A session that is used after it was closed.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

#include <stdlib.h>

#include "mark.h"

/** @brief A session. */
struct session {
    /** Whether it was closed. It is not in the block, so it can be asked for. */
    int closed;
    /** The block. */
    volatile int *count;
};

/**
 * @brief Closes a session.
 *
 * @param[in,out] session The session.
 */
__attribute__((noinline)) static void close_session(struct session *session) {
    if (!session->closed) {
        session->closed = 1;
        free((void *)session->count);
    }
}

/**
 * @brief Counts an order, and has the bug.
 *
 * @param[in,out] session The session.
 */
__attribute__((noinline)) static void count_order(struct session *session) {
    BUG_MARK("use-after-free", session->closed);
    *session->count += 1;
}

int main(void) {
    char text[64];
    size_t length = bug_input(text, sizeof text);
    struct session session = {0, calloc(1, sizeof(int))};
    if (session.count == NULL) {
        return 0;
    }
    for (size_t at = 0; at < length; at++) {
        if (text[at] == 'q') {
            close_session(&session);
        } else if (text[at] == 'x') {
            /* An order that is not valid closes it too. */
            close_session(&session);
        } else if (text[at] == '+') {
            count_order(&session);
        }
    }
    close_session(&session);
    return 0;
}
