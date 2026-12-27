/*
 * @file planted-harness.c
 * @brief A harness for libFuzzer with two bugs that depend only on the input, and with more
 *        that depend on the process, if the variable STATE asks for one.
 * @details
 *          count   aborts in every 10th input of a process
 *          exit    aborts when the process exits, after an input that starts with a letter
 *                  from g to m
 *          kill    kills the forkserver in every input
 *          slow    needs half a second for an input that starts with a letter from g to m
 *
 *          If there is a file with the name in the variable FLAG, it is no forkserver.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.4.0
 * @copyright Apache-2.0
 */

#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "splicefuzz-protocol.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static unsigned runs;
static volatile unsigned sink;

__attribute__((constructor)) static void check_flag(void) {
    const char *flag = getenv("FLAG");
    if (flag != NULL && getenv(SPLICEFUZZ_CONTROL_VARIABLE) != NULL && access(flag, F_OK) == 0) {
        _exit(9);
    }
}

__attribute__((noinline)) static void visit(void) {
    __asm__ volatile("" : : : "memory");
    sink++;
}

/* What an input can do because of the ones before it, or to the fuzzer. */
static void depend(const char *state, uint8_t first) {
    if (strcmp(state, "count") == 0 && runs % 10 == 0) {
        abort();
    }
    int marked = first >= 'g' && first <= 'm';
    if (strcmp(state, "exit") == 0 && marked) {
        atexit(abort);
    }
    /* In a process of its own the parent is the fuzzer, and this is not set. */
    if (strcmp(state, "kill") == 0 && getenv(SPLICEFUZZ_CONTROL_VARIABLE) != NULL) {
        kill(getppid(), SIGKILL);
        for (;;) {
            pause();
        }
    }
    if (strcmp(state, "slow") == 0 && marked) {
        usleep(500000);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    const char *state = getenv("STATE");
    runs++;
    if (state != NULL) {
        depend(state, size > 0 ? data[0] : 0);
    }
    if (size == 0) {
        return 0;
    }
    if (data[0] >= 0xc0) {
        volatile int *nowhere = NULL;
        *nowhere = data[0];
    }
    if (data[0] >= 0x80) {
        abort();
    }
    for (size_t i = 0; i < size; i++) {
        if (data[i] == '=') {
            visit();
        }
    }
    return 0;
}
