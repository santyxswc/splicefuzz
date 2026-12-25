/*
 * @file child-report.c
 * @brief A child prints a report with its own PID, and then the parent aborts.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void) {
    pid_t child = fork();
    if (child < 0) {
        return 99;
    }
    if (child == 0) {
        dprintf(STDERR_FILENO,
                "==%d==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000000 "
                "(pc 0x55d0 bp 0x7ff0 sp 0x7fe0 T0)\n"
                "    #0 0x55d0 in child /src/child.c:1:2\n\n"
                "SUMMARY: AddressSanitizer: SEGV /src/child.c:1:2 in child\n",
                (int)getpid());
        _exit(0);
    }
    if (waitpid(child, NULL, 0) != child) {
        return 98;
    }
    abort();
}
