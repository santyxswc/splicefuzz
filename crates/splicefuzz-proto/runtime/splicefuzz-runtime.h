/**
 * @file splicefuzz-runtime.h
 * @brief What the files of the runtime use of each other. None of it is visible
 *        outside the program that they are linked into.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.4.0
 * @copyright Apache-2.0
 */

#ifndef SPLICEFUZZ_RUNTIME_H
#define SPLICEFUZZ_RUNTIME_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/** @brief Keeps a name inside the program. */
#define SPLICEFUZZ_HIDDEN __attribute__((visibility("hidden")))

/** @brief What a process has to do after splicefuzz_serve. */
enum splicefuzz_role {
    /** @brief There is no fuzzer that sends commands. */
    SPLICEFUZZ_STANDALONE,
    /** @brief This is a child for one input. */
    SPLICEFUZZ_SINGLE,
    /** @brief This is a child for many inputs. */
    SPLICEFUZZ_PERSISTENT,
};

/** @brief An input in the memory of the fuzzer. It can only be read. */
struct splicefuzz_input {
    /** @brief The bytes. */
    const uint8_t *data;
    /** @brief How many there are. */
    size_t size;
};

/**
 * @brief Writes a line to the standard error, after the name of the project.
 * @param[in] first  How it starts.
 * @param[in] second What follows.
 * @param[in] third  How it ends.
 */
SPLICEFUZZ_HIDDEN void splicefuzz_say(const char *first, const char *second, const char *third);

/**
 * @brief Reads the number of a descriptor from a variable, and empties it.
 * @details A program that this one executes finds nothing.
 * @param[in] variable Name of the variable.
 * @return The number, or -1 if there is none or it is not a number. Nothing says
 *         that it is open.
 */
SPLICEFUZZ_HIDDEN int splicefuzz_take_descriptor(const char *variable);

/**
 * @brief Maps the region that a variable names, and takes both away.
 * @details The descriptor is closed and the variable is left empty. The program
 *          gets the numbers of descriptors that it would get without a fuzzer.
 * @param[in]  variable Name of the variable.
 * @param[in]  minimum  Smallest size that is accepted.
 * @param[out] size     Size of the region. Only written if there is one.
 * @param[in]  access   PROT_READ, and PROT_WRITE if it is written.
 * @return The region, or NULL if there is none or it cannot be used.
 */
SPLICEFUZZ_HIDDEN void *splicefuzz_map_region(const char *variable, size_t minimum, size_t *size,
                                              int access);

/**
 * @brief Tells how many guards have a number.
 * @return The number. It does not change once the map is fixed.
 */
SPLICEFUZZ_HIDDEN uint32_t splicefuzz_guards(void);

/**
 * @brief Tells where the counts are.
 * @param[out] positions How many there are. Zero without a region.
 * @return The first one.
 */
SPLICEFUZZ_HIDDEN uint8_t *splicefuzz_map_counts(size_t *positions);

/** @brief Takes the two pipes and the input region from the variables. */
SPLICEFUZZ_HIDDEN void splicefuzz_open_channel(void);

/** @brief Says that the program has the driver. The forkserver then waits for
 *         its main, instead of starting before it. */
SPLICEFUZZ_HIDDEN void splicefuzz_announce_driver(void);

/**
 * @brief Becomes the forkserver, if there is a fuzzer that wants one.
 * @details It returns at once without a fuzzer, and otherwise only in the
 *          children.
 * @param[out] input The input of a child for one input, if the program has the
 *                   driver. Otherwise it is not written.
 * @return What this process is.
 */
SPLICEFUZZ_HIDDEN enum splicefuzz_role splicefuzz_serve(struct splicefuzz_input *input);

/** @brief Closes the pipes, in a child that does not need them. */
SPLICEFUZZ_HIDDEN void splicefuzz_leave_channel(void);

/**
 * @brief Waits for the next input of a persistent child. If there is none, the
 *        process ends here.
 * @param[out] input The input.
 */
SPLICEFUZZ_HIDDEN void splicefuzz_next(struct splicefuzz_input *input);

/** @brief Says that the input was run. A process that the harness created and
 *         that came back from it ends here, and says nothing. */
SPLICEFUZZ_HIDDEN void splicefuzz_done(void);

/**
 * @brief Tells the fuzzer that this process cannot go on, and ends it.
 * @param[in] reason One of SPLICEFUZZ_REFUSAL_*.
 */
SPLICEFUZZ_HIDDEN _Noreturn void splicefuzz_refuse(uint32_t reason);

#endif
