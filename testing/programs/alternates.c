/*
 * @file alternates.c
 * @brief Takes another path in every second run, if its standard input starts with
 *        'u'. It remembers the last one with a file, whose path is in the variable STATE.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.5.0
 * @copyright Apache-2.0
 */

#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>

static volatile unsigned visits;

__attribute__((noinline)) static void visit(void) {
    visits = visits + 1;
}

int main(void) {
    const char *state = getenv("STATE");
    char first = 0;
    if (state == NULL || read(STDIN_FILENO, &first, 1) < 0) {
        return 99;
    }
    if (first != 'u') {
        return 0;
    }
    if (unlink(state) == 0) {
        visit();
        return 0;
    }
    int file = open(state, O_CREAT | O_EXCL | O_WRONLY, 0600);
    return file < 0 ? 98 : close(file);
}
