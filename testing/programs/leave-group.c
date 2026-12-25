/*
 * @file leave-group.c
 * @brief Moves to the process group of its child, prints both PIDs, and hangs.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

#include <stdio.h>
#include <unistd.h>

int main(void) {
    pid_t child = fork();
    if (child < 0) {
        return 99;
    }
    if (child > 0) {
        /* The parent does both changes, so there is no order to wait for. */
        if (setpgid(child, child) != 0 || setpgid(0, child) != 0) {
            return 98;
        }
        dprintf(STDERR_FILENO, "%d %d\n", (int)getpid(), (int)child);
    }
    for (;;) {
        pause();
    }
}
