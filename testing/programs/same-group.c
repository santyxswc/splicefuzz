/*
 * @file same-group.c
 * @brief Leaves a child in its process group, prints both PIDs, and exits or hangs.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
    pid_t child = fork();
    if (child < 0) {
        return 99;
    }
    if (child > 0) {
        dprintf(STDERR_FILENO, "%d %d\n", (int)getpid(), (int)child);
        if (argc > 1 && strcmp(argv[1], "exit") == 0) {
            return 0;
        }
    }
    for (;;) {
        pause();
    }
}
