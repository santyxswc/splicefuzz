/*
 * @file harness.c
 * @brief Runs a roadblock, which has a main and reads standard input, as a target of
 *        libFuzzer.
 * @details libFuzzer calls a function in its own process, and a roadblock is a program.
 *          The source of the roadblock is included here as it is, with another name for
 *          its main. Its standard input is a file in memory that has the input.
 *
 *          What a program leaves in its variables would be seen by the next input, which
 *          is not so with a process for each one. FORGET is the statement that undoes it.
 *          Only two-halves.c needs one: without it, one input with the first mark and a
 *          later one with the second would be its bug.
 *
 *          The function has no instrumentation, so that libFuzzer sees the edges and the
 *          comparisons of the roadblock and nothing else. For that the main of the
 *          roadblock must not be inlined into it: it would lose its own.
 *
 *          clang -O2 -fsanitize=fuzzer -DROADBLOCK='"magic-32.c"' -DFORGET='(void)0'
 *              -I targets/roadblocks bench/roadblocks/harness.c
 * @author Santiago Caicedo
 * @date 2026-12-30
 * @since 0.9.0
 * @copyright Apache-2.0
 */

#define _GNU_SOURCE
#include <stdint.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

__attribute__((noinline)) int roadblock_main(void);

#define main roadblock_main
#include ROADBLOCK
#undef main

/**
 * @brief Gives one input to the roadblock.
 *
 * @param[in] data The input.
 * @param[in] size Its length.
 *
 * @return 0, whatever the roadblock returned.
 */
__attribute__((no_sanitize("coverage"))) int LLVMFuzzerTestOneInput(const uint8_t *data,
                                                                    size_t size) {
    static int is_ready;
    if (!is_ready) {
        int file = memfd_create("input", 0);
        if (file < 0 || dup2(file, STDIN_FILENO) < 0) {
            _exit(3);
        }
        is_ready = 1;
    }
    if (ftruncate(STDIN_FILENO, 0) != 0 || pwrite(STDIN_FILENO, data, size, 0) != (ssize_t)size ||
        lseek(STDIN_FILENO, 0, SEEK_SET) != 0) {
        _exit(3);
    }
    FORGET;
    (void)roadblock_main();
    return 0;
}
