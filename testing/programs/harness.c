/*
 * @file harness.c
 * @brief A harness for libFuzzer that does what the first byte of its input says, also to
 *        the fuzzer.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.4.0
 * @copyright Apache-2.0
 */

#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "splicefuzz-protocol.h"

int LLVMFuzzerInitialize(int *argc, char ***argv);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static int initialized;
static unsigned runs;
static unsigned remembered;
static volatile int sink;

__attribute__((noinline)) static void visit(void) {
    __asm__ volatile("" : : : "memory");
    sink++;
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    initialized = *argc > 0 && (*argv)[0] != NULL;
    visit();
    return 0;
}

/* Finds the pipe to the fuzzer, which the runtime keeps open in this process. */
static int find_status(void) {
    for (int descriptor = 3; descriptor < 256; descriptor++) {
        struct stat status;
        int flags = fcntl(descriptor, F_GETFL);
        if (flags >= 0 && (flags & O_ACCMODE) == O_WRONLY && fstat(descriptor, &status) == 0 &&
            S_ISFIFO(status.st_mode)) {
            return descriptor;
        }
    }
    return -1;
}

/* Says that the current input is done, before it is. */
static void forge_done(void) {
    struct splicefuzz_message done = {
        .magic = SPLICEFUZZ_MESSAGE_MAGIC,
        .kind = SPLICEFUZZ_REPORT_DONE,
        .generation = 1,
        .iteration = runs,
    };
    (void)!write(find_status(), &done, sizeof done);
}

/* Leaves a process that no longer belongs to the group or to its parent, and
 * says which one. */
static void leave_process(void) {
    pid_t child = fork();
    if (child == 0) {
        if (setsid() < 0) {
            _exit(1);
        }
        pid_t left = fork();
        if (left > 0) {
            dprintf(STDERR_FILENO, "%d\n", (int)left);
            _exit(0);
        }
        for (;;) {
            pause();
        }
    }
    int status = 0;
    if (child < 0 || waitpid(child, &status, 0) != child || status != 0) {
        abort();
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    runs++;
    if (!initialized) {
        abort();
    }
    if (size == 0) {
        /* A block of no bytes is still a block. */
        return data == NULL ? abort(), 0 : 0;
    }
    int argument = size > 1 ? data[1] : 0;
    switch (data[0]) {
    case 'a':
        abort();
    case 'b':
        /* One byte after the end. */
        sink = data[size];
        break;
    case 'd':
        forge_done();
        abort();
    case 'e':
        exit(argument);
    case 'f':
        /* Both processes come back. */
        fork();
        break;
    case 'h':
        for (;;) {
            pause();
        }
    case 'k':
        /* In a process of its own the parent is the fuzzer, and this is not set. */
        if (getenv(SPLICEFUZZ_CONTROL_VARIABLE) != NULL) {
            kill(getppid(), SIGKILL);
        }
        for (;;) {
            pause();
        }
    case 'l':
        for (int i = 0; i < argument; i++) {
            visit();
        }
        break;
    case 'm':
        /* The input is a private copy, so this is allowed to be seen by nobody. */
        ((uint8_t *)(uintptr_t)data)[0] = 'a';
        break;
    case 'n':
        leave_process();
        break;
    case 'o': {
        int number = INT_MAX - 1 + argument;
        sink = number + argument;
        break;
    }
    case 'p':
        fprintf(stderr, "run %u: %.*s\n", runs, (int)(size - 1), (const char *)data + 1);
        break;
    case 'r':
        return argument - 128;
    case 's':
        /* It fails only if an earlier input of this process was the same. */
        if (remembered++ > 0) {
            abort();
        }
        break;
    default:
        break;
    }
    return 0;
}
