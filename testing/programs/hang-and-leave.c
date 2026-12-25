/*
 * @file hang-and-leave.c
 * @brief Ends if the file in its argument starts with "ok". Otherwise it leaves a child
 *        in a session of its own, prints the PIDs of both, and hangs. The other
 *        arguments are a mark that both keep.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

#include <stdio.h>
#include <unistd.h>

int main(int argc, char **argv) {
    char start[2] = {0, 0};
    FILE *input = argc > 1 ? fopen(argv[1], "rb") : NULL;
    if (input == NULL) {
        return 99;
    }
    size_t count = fread(start, 1, sizeof start, input);
    fclose(input);
    if (count == sizeof start && start[0] == 'o' && start[1] == 'k') {
        return 0;
    }
    pid_t child = fork();
    if (child < 0) {
        return 98;
    }
    if (child == 0) {
        if (setsid() < 0) {
            _exit(97);
        }
        dprintf(STDERR_FILENO, "%d %d\n", (int)getppid(), (int)getpid());
    }
    for (;;) {
        pause();
    }
}
