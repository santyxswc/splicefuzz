/*
 * @file session-main.c
 * @brief A program with a main of its own: says which process ran its constructors, and
 *        does what its input says.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.4.0
 * @copyright Apache-2.0
 */

#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#ifdef __cplusplus
/* An object of C++ whose constructor runs before main, like those of a library. */
struct Early {
    pid_t process;
    Early() : process(getpid()) {}
};
static Early early;
#define EARLY early.process
#else
static pid_t early;
#define EARLY early
#endif

static pid_t constructed;

__attribute__((constructor)) static void construct(void) {
    constructed = getpid();
    if (getenv("IGNORE_CHILDREN") != NULL) {
        signal(SIGCHLD, SIG_IGN);
    }
#ifndef __cplusplus
    early = constructed;
#endif
}

static int loops;

__attribute__((noinline)) static void visit(void) {
    __asm__ volatile("" : : : "memory");
    loops++;
}

int main(int argc, char **argv) {
    unsigned char input[256];
    int file = argc > 1 ? open(argv[1], O_RDONLY) : STDIN_FILENO;
    ssize_t size = read(file, input, sizeof input);
    if (size < 0) {
        return 99;
    }
    fprintf(stderr, "%s %s %zd\n", constructed == getpid() ? "same" : "other",
            EARLY == constructed ? "together" : "apart", size);
    if (size == 0) {
        return 0;
    }
    switch (input[0]) {
    case 'a':
        abort();
    case 'e':
        return size > 1 ? input[1] : 1;
    case 'h':
        for (;;) {
            pause();
        }
    case 'i':
        return signal(SIGCHLD, SIG_DFL) == SIG_IGN ? 30 : 31;
    case 'l':
        for (int i = 0; size > 1 && i < input[1]; i++) {
            visit();
        }
        return loops == 0;
    case 'v': {
        /* The variables and the pipes of the fuzzer are not for the program. */
        const char *names[] = {"SPLICEFUZZ_MAP_FD", "SPLICEFUZZ_CONTROL_FD", "SPLICEFUZZ_STATUS_FD",
                               "SPLICEFUZZ_INPUT_FD"};
        for (int i = 0; i < 4; i++) {
            const char *value = getenv(names[i]);
            if (value != NULL && *value != '\0') {
                return 10 + i;
            }
        }
        for (int descriptor = 3; descriptor < 256; descriptor++) {
            if (descriptor != file && fcntl(descriptor, F_GETFD) >= 0) {
                return 20;
            }
        }
        return 0;
    }
    default:
        return 2;
    }
}
