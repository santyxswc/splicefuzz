/**
 * @file splicefuzz-driver.c
 * @brief The main of a program that is a harness for libFuzzer: it has
 *        LLVMFuzzerTestOneInput, and no main of its own.
 * @details It is linked only if `splicefuzz cc` is asked for it. With a fuzzer
 *          it serves inputs, and without one it runs its files or its standard
 *          input. Unlike the rest of the runtime it uses the heap: the harness
 *          gets each input in a block of exactly its size, so that a sanitizer
 *          sees a read after its end.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.4.0
 * @copyright Apache-2.0
 */

#define _GNU_SOURCE
#define _FILE_OFFSET_BITS 64

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>

#include "splicefuzz-protocol.h"
#include "splicefuzz-runtime.h"

/* What the harness has. The names and the types are those of libFuzzer. The
 * second one is optional, and its address is then zero. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
__attribute__((weak)) int LLVMFuzzerInitialize(int *argc, char ***argv);

/** @brief Size of the first block for a file. */
#define SPLICEFUZZ_FIRST_BLOCK ((size_t)65536)

/** @brief Tells the server not to start before main. Both constructors with
 *         this priority run before the one that would start it. */
__attribute__((constructor(101))) static void splicefuzz_be_driver(void) {
    splicefuzz_announce_driver();
}

/**
 * @brief Copies an input to a block of its size.
 * @param[in] input The input.
 * @return The block, never NULL if there is memory, or NULL.
 */
static uint8_t *splicefuzz_copy(struct splicefuzz_input input) {
    /* A block of no bytes is wanted: a sanitizer sees a read of its first. */
    /* NOLINTNEXTLINE(clang-analyzer-optin.portability.UnixAPI) */
    uint8_t *copy = malloc(input.size);
    if (copy == NULL && input.size == 0) {
        /* The C library may do this. A harness may not expect it. */
        copy = malloc(1);
    }
    for (size_t i = 0; copy != NULL && i < input.size; i++) {
        copy[i] = input.data[i];
    }
    return copy;
}

/**
 * @brief Runs the harness once and frees the input.
 * @details What it returns is not used: -1 asks libFuzzer not to keep the input,
 *          and every value other than 0 is reserved.
 * @param[in] copy The input, in a block of its own.
 * @param[in] size How many bytes it has.
 */
static void splicefuzz_run(uint8_t *copy, size_t size) {
    (void)LLVMFuzzerTestOneInput(copy, size);
    free(copy);
}

/**
 * @brief Reads a file to its end.
 * @param[in]  descriptor The file.
 * @param[out] size       How many bytes it has.
 * @return The bytes, in a block that can be larger, or NULL with errno set.
 */
static uint8_t *splicefuzz_read_all(int descriptor, size_t *size) {
    size_t capacity = SPLICEFUZZ_FIRST_BLOCK;
    size_t length = 0;
    uint8_t *bytes = malloc(capacity);
    while (bytes != NULL) {
        ssize_t count = read(descriptor, bytes + length, capacity - length);
        if (count == 0) {
            *size = length;
            return bytes;
        }
        if (count < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        length += (size_t)count;
        if (length == capacity) {
            uint8_t *larger = capacity <= PTRDIFF_MAX / 2 ? realloc(bytes, capacity * 2) : NULL;
            if (larger == NULL) {
                break;
            }
            bytes = larger;
            capacity *= 2;
        }
    }
    free(bytes);
    return NULL;
}

/**
 * @brief Runs the harness once on what a descriptor has.
 * @param[in] descriptor The file.
 * @param[in] name       Its name, for a person.
 * @return Whether it could be read.
 */
static bool splicefuzz_run_file(int descriptor, const char *name) {
    size_t size = 0;
    uint8_t *bytes = descriptor < 0 ? NULL : splicefuzz_read_all(descriptor, &size);
    uint8_t *copy = NULL;
    if (bytes != NULL) {
        copy = splicefuzz_copy((struct splicefuzz_input){.data = bytes, .size = size});
        free(bytes);
    }
    if (copy == NULL) {
        splicefuzz_say("cannot read ", name, "");
        return false;
    }
    splicefuzz_run(copy, size);
    return true;
}

/**
 * @brief Does what a harness does without a fuzzer.
 * @param[in] argc Number of arguments.
 * @param[in] argv The files to run. If there is none, the standard input is run.
 * @return The exit code: 1 if a file cannot be read.
 */
static int splicefuzz_run_alone(int argc, char **argv) {
    bool files = false;
    for (int i = 1; i < argc; i++) {
        if (argv[i][0] == '-') {
            splicefuzz_say("ignoring ", argv[i], ": the driver has no options");
            continue;
        }
        files = true;
        int descriptor = open(argv[i], O_RDONLY | O_CLOEXEC);
        bool done = splicefuzz_run_file(descriptor, argv[i]);
        if (descriptor >= 0) {
            close(descriptor);
        }
        if (!done) {
            return 1;
        }
    }
    return files || splicefuzz_run_file(STDIN_FILENO, "the standard input") ? 0 : 1;
}

/**
 * @brief Runs the harness on inputs of the fuzzer, or alone.
 * @param[in] argc Number of arguments.
 * @param[in] argv The arguments. The harness can change both.
 * @return The exit code.
 */
int main(int argc, char **argv) {
    if (LLVMFuzzerInitialize != NULL) {
        (void)LLVMFuzzerInitialize(&argc, &argv);
    }
    struct splicefuzz_input input = {.data = NULL, .size = 0};
    enum splicefuzz_role role = splicefuzz_serve(&input);
    if (role == SPLICEFUZZ_STANDALONE) {
        return splicefuzz_run_alone(argc, argv);
    }
    do {
        if (role == SPLICEFUZZ_PERSISTENT) {
            splicefuzz_next(&input);
        }
        uint8_t *copy = splicefuzz_copy(input);
        if (copy == NULL) {
            splicefuzz_refuse(SPLICEFUZZ_REFUSAL_MEMORY);
        }
        if (role == SPLICEFUZZ_SINGLE) {
            splicefuzz_leave_channel();
        }
        splicefuzz_run(copy, input.size);
        if (role == SPLICEFUZZ_PERSISTENT) {
            splicefuzz_done();
        }
    } while (role == SPLICEFUZZ_PERSISTENT);
    return 0;
}
