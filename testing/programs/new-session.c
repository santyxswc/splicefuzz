/*
 * @file new-session.c
 * @brief Leaves a child in a session of its own, and a grandchild, prints the three\n *        PIDs, and exits or hangs.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
    int ready[2];
    char byte;
    if (pipe(ready) != 0) {
        return 99;
    }
    pid_t child = fork();
    if (child < 0) {
        return 99;
    }
    if (child == 0) {
        if (setsid() < 0) {
            _exit(99);
        }
        pid_t grandchild = fork();
        if (grandchild > 0) {
            dprintf(STDERR_FILENO, "%d %d %d\n", (int)getppid(), (int)getpid(), (int)grandchild);
            /* The parent ends only after this, so the PIDs are always there. */
            (void)!write(ready[1], "x", 1);
        }
        for (;;) {
            pause();
        }
    }
    close(ready[1]);
    if (read(ready[0], &byte, 1) != 1) {
        return 98;
    }
    if (argc > 1 && strcmp(argv[1], "exit") == 0) {
        return 0;
    }
    for (;;) {
        pause();
    }
}
