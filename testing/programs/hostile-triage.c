/*
 * @file hostile-triage.c
 * @brief Ends in the way that its input says, to deceive whoever groups its crashes.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Clear the screen, red, a carriage return, and the character that writes the text
 * after it from right to left (U+202E). */
#define CONTROLS "\033[2J\033[31m\r\342\200\256"

/* What would be markup in Markdown and in HTML, and a link in a message of SARIF. */
#define MARKUP "`|</code><b>[x](javascript:x)![x](//x){0}"

/** Length of the long name. The capture of the standard error is a little longer. */
#define LONG_NAME 1000000

/** Writes a report of AddressSanitizer about this process. */
static void report(const char *kind, const char *function, const char *file) {
    dprintf(STDERR_FILENO,
            "==%d==ERROR: AddressSanitizer: %s on address 0x502000000010 at pc 0x55d0 bp "
            "0x7ff0 sp 0x7fe0\nWRITE of size 4 at 0x502000000010 thread T0\n"
            "    #0 0x55d0 in %s %s:1:2\n\n",
            (int)getpid(), kind, function, file);
}

int main(void) {
    char text[64] = {0};
    if (read(STDIN_FILENO, text, sizeof text - 1) <= 0) {
        return 0;
    }
    switch (text[0]) {
    case 'f': /* Two reports, with a false page between them. */
        report("heap-use-after-free", "first", "/src/first.c");
        dprintf(STDERR_FILENO, "\n# Triage of `nothing`\n\n| Findings | 0 |\n\n" CONTROLS "\n");
        report("heap-buffer-overflow", CONTROLS MARKUP, "/src/../../etc/" MARKUP CONTROLS);
        abort();
    case 'm': { /* A name of a megabyte. */
        char *name = malloc(LONG_NAME + 1);
        if (name == NULL) {
            return 98;
        }
        memset(name, 'n', LONG_NAME);
        name[LONG_NAME] = '\0';
        report("heap-buffer-overflow", name, "/src/long.c");
        abort();
    }
    case 'g': /* The rest of the input is the function, so each input has a group. */
        report("heap-buffer-overflow", text + 1, "/src/many.c");
        abort();
    case 'q': /* The report of a bug, and no crash. */
        report("heap-buffer-overflow", "quiet", "/src/quiet.c");
        return 0;
    case 's': /* The report of a bug, and the signal of another one. */
        report("heap-buffer-overflow", "signal", "/src/signal.c");
        raise(SIGSEGV);
        return 97;
    case 'k': /* No report. */
        raise(SIGSEGV);
        return 97;
    case 'p': { /* It writes until somebody ends it. */
        char block[4096];
        memset(block, 'x', sizeof block);
        for (;;) {
            (void)!write(STDERR_FILENO, block, sizeof block);
        }
    }
    case 'h':
        for (;;) {
            pause();
        }
    case 'c': { /* It leaves a process in a session of its own. */
        pid_t child = fork();
        if (child < 0) {
            return 96;
        }
        if (child == 0) {
            setsid();
            for (;;) {
                pause();
            }
        }
        report("heap-buffer-overflow", "parent", "/src/parent.c");
        abort();
    }
    case 'u': { /* It fails every second time. */
        const char *state = getenv("STATE");
        if (state == NULL) {
            return 95;
        }
        if (unlink(state) == 0) {
            return 0;
        }
        int file = open(state, O_CREAT | O_EXCL | O_WRONLY, 0600);
        if (file < 0 || close(file) != 0) {
            return 94;
        }
        abort();
    }
    default:
        return 0;
    }
}
