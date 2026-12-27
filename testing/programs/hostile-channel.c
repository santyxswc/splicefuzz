/*
 * @file hostile-channel.c
 * @brief A forkserver that breaks the protocol in the way that its argument says.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.4.0
 * @copyright Apache-2.0
 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "splicefuzz-protocol.h"

#define GUARDS 7

static int control;
static int status;

static _Noreturn void hang(void) {
    for (;;) {
        pause();
    }
}

static void put(const void *bytes, size_t size) {
    if (write(status, bytes, size) != (ssize_t)size) {
        _exit(97);
    }
}

static void say(uint32_t kind, uint64_t generation, uint64_t iteration, uint32_t value) {
    struct splicefuzz_message message = {
        .magic = SPLICEFUZZ_MESSAGE_MAGIC,
        .kind = kind,
        .generation = generation,
        .iteration = iteration,
        .value = value,
    };
    put(&message, sizeof message);
}

static struct splicefuzz_message hello(void) {
    return (struct splicefuzz_message){
        .magic = SPLICEFUZZ_MESSAGE_MAGIC,
        .kind = SPLICEFUZZ_REPORT_HELLO,
        .value = SPLICEFUZZ_VERSION,
        .guards = GUARDS,
        .capabilities = SPLICEFUZZ_CAPABILITY_DRIVER,
    };
}

static struct splicefuzz_message hear(void) {
    struct splicefuzz_message message;
    if (read(control, &message, sizeof message) != sizeof message) {
        _exit(98);
    }
    return message;
}

static int number(const char *variable) {
    const char *value = getenv(variable);
    return value != NULL ? atoi(value) : -1;
}

/* What it says instead of a good hello. */
static void greet(const char *attack) {
    struct splicefuzz_message message = hello();
    if (strcmp(attack, "silent") == 0) {
        hang();
    }
    if (strcmp(attack, "exits") == 0) {
        _exit(5);
    }
    if (strcmp(attack, "closes") == 0) {
        close(control);
        close(status);
        hang();
    }
    if (strcmp(attack, "half") == 0) {
        put(&message, sizeof message / 2);
        hang();
    }
    if (strcmp(attack, "flood") == 0) {
        for (;;) {
            put("0123456789abcdef", 16);
        }
    }
    if (strcmp(attack, "magic") == 0) {
        message.magic++;
    } else if (strcmp(attack, "version") == 0) {
        message.value++;
    } else if (strcmp(attack, "guards") == 0) {
        message.guards++;
    } else if (strcmp(attack, "capabilities") == 0) {
        message.capabilities |= 0x80;
    } else if (strcmp(attack, "reserved") == 0) {
        message.reserved = 1;
    } else if (strcmp(attack, "first") == 0) {
        message = (struct splicefuzz_message){
            .magic = SPLICEFUZZ_MESSAGE_MAGIC,
            .kind = SPLICEFUZZ_REPORT_ENDED,
        };
    }
    put(&message, sizeof message);
}

/* A process of another session that has the pipes, and writes long after. */
static void leave_writer(void) {
    int ready[2];
    char byte;
    if (pipe(ready) != 0) {
        _exit(96);
    }
    if (fork() == 0) {
        setsid();
        (void)!write(ready[1], "x", 1);
        for (;;) {
            say(SPLICEFUZZ_REPORT_ENDED, 1, 0, 0);
            usleep(1000);
        }
    }
    (void)!read(ready[0], &byte, 1);
}

int main(int argc, char **argv) {
    const char *attack = argc > 1 ? argv[1] : "";
    uint32_t claimed = argc > 2 ? (uint32_t)atoi(argv[2]) : (uint32_t)getpid();
    control = number(SPLICEFUZZ_CONTROL_VARIABLE);
    status = number(SPLICEFUZZ_STATUS_VARIABLE);
    greet(attack);
    hear();
    if (strcmp(attack, "wrong-reader") == 0 && fork() == 0) {
        /* It takes the command that is for its parent, and says nothing. */
        hear();
        hang();
    }
    if (strcmp(attack, "wrong-reader") == 0) {
        hang();
    }
    if (strcmp(attack, "fills") == 0) {
        /* It writes to the pipe from which it should read. */
        char path[64];
        char zeros[4096] = {0};
        snprintf(path, sizeof path, "/proc/self/fd/%d", control);
        int full = open(path, O_WRONLY | O_NONBLOCK);
        while (write(full, zeros, sizeof zeros) > 0 || write(full, zeros, 1) > 0) {
        }
        /* The caller waits for this before it goes on. */
        fprintf(stderr, "full\n");
        hang();
    }
    for (;;) {
        struct splicefuzz_message command = hear();
        uint64_t child = command.generation;
        if (command.kind == SPLICEFUZZ_COMMAND_RUN) {
            if (strcmp(attack, "iteration") == 0) {
                say(SPLICEFUZZ_REPORT_DONE, child, command.iteration + 1, 0);
            } else if (strcmp(attack, "two-done") == 0) {
                say(SPLICEFUZZ_REPORT_DONE, child, command.iteration, 0);
                say(SPLICEFUZZ_REPORT_DONE, child, command.iteration, 0);
            } else {
                say(SPLICEFUZZ_REPORT_DONE, child, command.iteration, 0);
            }
            continue;
        }
        if (command.kind != SPLICEFUZZ_COMMAND_SPAWN) {
            hang();
        }
        if (strcmp(attack, "echo") == 0) {
            put(&command, sizeof command);
            hang();
        }
        if (strcmp(attack, "refuses") == 0) {
            say(SPLICEFUZZ_REPORT_REFUSED, 0, 0, SPLICEFUZZ_REFUSAL_FORK);
            _exit(1);
        }
        if (strcmp(attack, "leaves-writer") == 0) {
            leave_writer();
            _exit(0);
        }
        say(SPLICEFUZZ_REPORT_STARTED, child, 0, claimed);
        if (strcmp(attack, "generation") == 0) {
            say(SPLICEFUZZ_REPORT_ENDED, child + 1, 0, 0);
        } else if (strcmp(attack, "stopped") == 0) {
            say(SPLICEFUZZ_REPORT_ENDED, child, 0, 0x137f);
        } else if (strcmp(attack, "two-ended") == 0) {
            say(SPLICEFUZZ_REPORT_ENDED, child, 0, 0);
            say(SPLICEFUZZ_REPORT_ENDED, child, 0, 0);
        } else if (strcmp(attack, "early-done") == 0) {
            say(SPLICEFUZZ_REPORT_DONE, child, 1, 0);
        } else if (strcmp(attack, "half-end") == 0) {
            put("splm", 4);
            hang();
        } else if (strcmp(attack, "alive") == 0) {
            pid_t alive = fork();
            if (alive == 0) {
                setsid();
                hang();
            }
            fprintf(stderr, "%d\n", (int)alive);
            say(SPLICEFUZZ_REPORT_ENDED, child, 0, 0);
        }
        /* Any other attack is only the process that it claims to have. */
    }
}
