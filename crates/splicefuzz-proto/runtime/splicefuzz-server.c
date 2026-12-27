/**
 * @file splicefuzz-server.c
 * @brief The forkserver, and the side of a persistent child that talks to the
 *        fuzzer.
 * @details docs/protocol.md describes the messages and their order. It has the
 *          rules of splicefuzz-runtime.c: no heap, no stdio, and nothing changes
 *          without a fuzzer. It believes the fuzzer, and checks what it reads
 *          only to stop early if the two do not understand each other.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.4.0
 * @copyright Apache-2.0
 */

/* For prctl and MAP_ANONYMOUS. */
#define _GNU_SOURCE
#define _FILE_OFFSET_BITS 64

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "splicefuzz-protocol.h"
#include "splicefuzz-runtime.h"

/** @brief A position that the start of the program reached. */
struct splicefuzz_hit {
    /** @brief The position. */
    uint32_t position;
    /** @brief How often. */
    uint32_t count;
};

/** @brief What the forkserver and its children know. */
struct splicefuzz_server {
    /** @brief Where the commands come from, or -1 without a fuzzer. */
    int control;
    /** @brief Where the reports go. */
    int status;
    /** @brief Whether the program has the driver. */
    bool driver;
    /** @brief The input region, or NULL. */
    const uint8_t *input;
    /** @brief Its size. */
    size_t capacity;
    /** @brief What the start of the program reached. */
    const struct splicefuzz_hit *hits;
    /** @brief How many positions that is. */
    size_t hit_count;
    /** @brief The child of the last command. */
    uint64_t generation;
    /** @brief The input that a persistent child is running. */
    uint64_t iteration;
    /** @brief This process, if it is a persistent child. */
    pid_t self;
    /** @brief What the program wants to do about SIGCHLD. */
    struct sigaction on_child;
};

/** @brief The server of this process. */
static struct splicefuzz_server splicefuzz_server = {.control = -1, .status = -1};

/**
 * @brief Writes a report. If nobody can read it, the process ends.
 * @param[in] report The report, without its magic number.
 */
static void splicefuzz_report(struct splicefuzz_message report) {
    report.magic = SPLICEFUZZ_MESSAGE_MAGIC;
    const char *bytes = (const char *)&report;
    size_t written = 0;
    while (written < sizeof report) {
        ssize_t count =
            write(splicefuzz_server.status, bytes + written, sizeof report - written);
        if (count > 0) {
            written += (size_t)count;
        } else if (count == 0 || errno != EINTR) {
            _exit(1);
        }
    }
}

void splicefuzz_refuse(uint32_t reason) {
    splicefuzz_report((struct splicefuzz_message){
        .kind = SPLICEFUZZ_REPORT_REFUSED,
        .value = reason,
    });
    _exit(1);
}

/**
 * @brief Waits for a command. If the fuzzer is gone, the process ends.
 * @return The command.
 */
static struct splicefuzz_message splicefuzz_command(void) {
    struct splicefuzz_message command = {.magic = 0};
    char *bytes = (char *)&command;
    size_t received = 0;
    while (received < sizeof command) {
        ssize_t count =
            read(splicefuzz_server.control, bytes + received, sizeof command - received);
        if (count > 0) {
            received += (size_t)count;
        } else if (count == 0) {
            _exit(0);
        } else if (errno != EINTR) {
            _exit(1);
        }
    }
    if (command.magic != SPLICEFUZZ_MESSAGE_MAGIC) {
        splicefuzz_refuse(SPLICEFUZZ_REFUSAL_COMMAND);
    }
    return command;
}

/**
 * @brief Takes one end of a pipe from a variable.
 * @param[in] variable Name of the variable.
 * @param[in] access   O_RDONLY or O_WRONLY: which end it has to be.
 * @return The descriptor, which no program that this one executes will have, or
 *         -1.
 */
static int splicefuzz_take_pipe(const char *variable, int access) {
    int descriptor = splicefuzz_take_descriptor(variable);
    if (descriptor < 0) {
        return -1;
    }
    struct stat status;
    int flags = fcntl(descriptor, F_GETFL);
    if (flags < 0 || ((unsigned)flags & O_ACCMODE) != (unsigned)access || fstat(descriptor, &status) != 0 ||
        !S_ISFIFO(status.st_mode) || fcntl(descriptor, F_SETFD, FD_CLOEXEC) != 0) {
        splicefuzz_say("ignoring ", variable, ": it does not name that end of a pipe");
        return -1;
    }
    return descriptor;
}

void splicefuzz_open_channel(void) {
    struct splicefuzz_server *server = &splicefuzz_server;
    int control = splicefuzz_take_pipe(SPLICEFUZZ_CONTROL_VARIABLE, O_RDONLY);
    int status = splicefuzz_take_pipe(SPLICEFUZZ_STATUS_VARIABLE, O_WRONLY);
    server->input =
        splicefuzz_map_region(SPLICEFUZZ_INPUT_VARIABLE, 1, &server->capacity, PROT_READ);
    /* One without the other is of no use. */
    if (control >= 0 && status >= 0) {
        server->control = control;
        server->status = status;
    }
}

void splicefuzz_announce_driver(void) {
    splicefuzz_server.driver = true;
}

/**
 * @brief Takes the counts of the start of the program out of the map.
 * @details They belong to every input, because a program that is started again
 *          for each one has them each time. Every child puts them back.
 */
static void splicefuzz_remember_start(void) {
    size_t positions = 0;
    uint8_t *counts = splicefuzz_map_counts(&positions);
    size_t reached = 0;
    for (size_t i = 0; i < positions; i++) {
        reached += __atomic_load_n(&counts[i], __ATOMIC_RELAXED) != 0;
    }
    if (reached == 0) {
        return;
    }
    struct splicefuzz_hit *hits = mmap(NULL, reached * sizeof *hits, PROT_READ | PROT_WRITE,
                                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (hits == MAP_FAILED) {
        splicefuzz_refuse(SPLICEFUZZ_REFUSAL_MEMORY);
    }
    size_t taken = 0;
    /* A thread of the program can reach more of them meanwhile. */
    for (size_t i = 0; i < positions && taken < reached; i++) {
        uint8_t count = __atomic_exchange_n(&counts[i], 0, __ATOMIC_RELAXED);
        if (count != 0) {
            hits[taken].position = (uint32_t)i;
            hits[taken].count = count;
            taken++;
        }
    }
    splicefuzz_server.hits = hits;
    splicefuzz_server.hit_count = taken;
}

/** @brief Puts the counts of the start of the program in the map. */
static void splicefuzz_replay_start(void) {
    const struct splicefuzz_server *server = &splicefuzz_server;
    size_t positions = 0;
    uint8_t *counts = splicefuzz_map_counts(&positions);
    for (size_t i = 0; i < server->hit_count; i++) {
        uint8_t *count = &counts[server->hits[i].position];
        uint32_t sum = __atomic_load_n(count, __ATOMIC_RELAXED) + server->hits[i].count;
        __atomic_store_n(count, (uint8_t)(sum < UINT8_MAX ? sum : UINT8_MAX), __ATOMIC_RELAXED);
    }
}

/**
 * @brief Gives the input of a command.
 * @param[in] size How many bytes it says there are.
 * @return The input. If it is not all in the region, the process ends.
 */
static struct splicefuzz_input splicefuzz_input_of(uint32_t size) {
    if (size > splicefuzz_server.capacity) {
        splicefuzz_refuse(SPLICEFUZZ_REFUSAL_LENGTH);
    }
    return (struct splicefuzz_input){.data = splicefuzz_server.input, .size = size};
}

/**
 * @brief Says hello and reads how the children are going to be used.
 * @return Whether they are persistent. If the program cannot do what the fuzzer
 *         wants, the process ends.
 */
static bool splicefuzz_agree(void) {
    const struct splicefuzz_server *server = &splicefuzz_server;
    uint32_t capabilities = server->driver ? SPLICEFUZZ_CAPABILITY_DRIVER : 0;
    splicefuzz_report((struct splicefuzz_message){
        .kind = SPLICEFUZZ_REPORT_HELLO,
        .value = SPLICEFUZZ_VERSION,
        .guards = splicefuzz_guards(),
        .capabilities = capabilities,
    });
    struct splicefuzz_message mode = splicefuzz_command();
    if (mode.kind == SPLICEFUZZ_COMMAND_EXIT) {
        _exit(0);
    }
    if (mode.kind != SPLICEFUZZ_COMMAND_MODE) {
        splicefuzz_refuse(SPLICEFUZZ_REFUSAL_COMMAND);
    }
    bool persistent = mode.value == SPLICEFUZZ_MODE_PERSISTENT;
    if ((!persistent && mode.value != SPLICEFUZZ_MODE_SINGLE) || (persistent && !server->driver) ||
        mode.capabilities != capabilities) {
        splicefuzz_refuse(SPLICEFUZZ_REFUSAL_MODE);
    }
    if (server->driver && server->input == NULL) {
        splicefuzz_refuse(SPLICEFUZZ_REFUSAL_INPUT);
    }
    return persistent;
}

/**
 * @brief Prepares a child to be the program.
 * @param[in] server The process that created it.
 */
static void splicefuzz_become_child(pid_t server) {
    /* The kernel ends the forkserver when the fuzzer dies, and this one with
     * it. A child does not inherit that. */
    (void)prctl(PR_SET_PDEATHSIG, SIGKILL);
    if (getppid() != server) {
        _exit(0);
    }
    sigaction(SIGCHLD, &splicefuzz_server.on_child, NULL);
    splicefuzz_server.self = getpid();
}

/**
 * @brief Waits for a child, and says how it ended.
 * @param[in] child      The child.
 * @param[in] generation Its number.
 */
static void splicefuzz_watch(pid_t child, uint64_t generation) {
    splicefuzz_report((struct splicefuzz_message){
        .kind = SPLICEFUZZ_REPORT_STARTED,
        .generation = generation,
        .value = (uint32_t)child,
    });
    int status = 0;
    while (waitpid(child, &status, 0) != child) {
        if (errno != EINTR) {
            splicefuzz_refuse(SPLICEFUZZ_REFUSAL_WAIT);
        }
    }
    splicefuzz_report((struct splicefuzz_message){
        .kind = SPLICEFUZZ_REPORT_ENDED,
        .generation = generation,
        .value = (uint32_t)status,
    });
}

enum splicefuzz_role splicefuzz_serve(struct splicefuzz_input *input) {
    struct splicefuzz_server *server = &splicefuzz_server;
    if (server->control < 0) {
        /* A process for one input takes it now, as a child does. */
        splicefuzz_arm_log();
        return SPLICEFUZZ_STANDALONE;
    }
    splicefuzz_remember_start();
    bool persistent = splicefuzz_agree();
    /* If the program ignores the signal, or whoever started the fuzzer did, the
     * kernel reaps the children and there is no status to report. A handler of
     * the program could reap them too. */
    struct sigaction usual = {.sa_handler = SIG_DFL};
    sigaction(SIGCHLD, &usual, &server->on_child);
    pid_t self = getpid();
    for (;;) {
        struct splicefuzz_message command = splicefuzz_command();
        if (command.kind == SPLICEFUZZ_COMMAND_EXIT) {
            _exit(0);
        }
        if (command.kind == SPLICEFUZZ_COMMAND_RUN || command.kind == SPLICEFUZZ_COMMAND_RETIRE) {
            /* It was for a child that ended before it could read it. */
            continue;
        }
        if (command.kind != SPLICEFUZZ_COMMAND_SPAWN) {
            splicefuzz_refuse(SPLICEFUZZ_REFUSAL_COMMAND);
        }
        server->generation = command.generation;
        if (server->driver && !persistent) {
            *input = splicefuzz_input_of(command.value);
        }
        pid_t child = fork();
        if (child < 0) {
            splicefuzz_refuse(SPLICEFUZZ_REFUSAL_FORK);
        }
        if (child == 0) {
            splicefuzz_become_child(self);
            if (persistent) {
                return SPLICEFUZZ_PERSISTENT;
            }
            splicefuzz_replay_start();
            splicefuzz_arm_log();
            return SPLICEFUZZ_SINGLE;
        }
        splicefuzz_watch(child, command.generation);
    }
}

void splicefuzz_leave_channel(void) {
    close(splicefuzz_server.control);
    close(splicefuzz_server.status);
    splicefuzz_server.control = -1;
    splicefuzz_server.status = -1;
}

void splicefuzz_next(struct splicefuzz_input *input) {
    struct splicefuzz_server *server = &splicefuzz_server;
    struct splicefuzz_message command = splicefuzz_command();
    if (command.generation != server->generation) {
        splicefuzz_refuse(SPLICEFUZZ_REFUSAL_COMMAND);
    }
    if (command.kind == SPLICEFUZZ_COMMAND_RETIRE) {
        _exit(0);
    }
    if (command.kind != SPLICEFUZZ_COMMAND_RUN) {
        splicefuzz_refuse(SPLICEFUZZ_REFUSAL_COMMAND);
    }
    server->iteration = command.iteration;
    *input = splicefuzz_input_of(command.value);
    splicefuzz_replay_start();
    splicefuzz_arm_log();
}

void splicefuzz_done(void) {
    const struct splicefuzz_server *server = &splicefuzz_server;
    if (getpid() != server->self) {
        _exit(0);
    }
    /* Before the report: the fuzzer reads the log when it has it. */
    splicefuzz_disarm_log();
    splicefuzz_report((struct splicefuzz_message){
        .kind = SPLICEFUZZ_REPORT_DONE,
        .generation = server->generation,
        .iteration = server->iteration,
    });
}

/**
 * @brief Starts the forkserver in a program with a main of its own.
 * @details It has no priority, so it runs after every constructor that has one,
 *          and after those without one that are linked before it. This file is
 *          linked last. What still runs after it, runs in every child.
 */
__attribute__((constructor)) static void splicefuzz_start_server(void) {
    if (splicefuzz_server.driver) {
        return;
    }
    int saved = errno;
    struct splicefuzz_input unused = {.data = NULL, .size = 0};
    if (splicefuzz_serve(&unused) != SPLICEFUZZ_STANDALONE) {
        splicefuzz_leave_channel();
    }
    errno = saved;
}
