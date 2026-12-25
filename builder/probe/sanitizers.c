/*
 * @file sanitizers.c
 * @brief Program with one memory error and one undefined operation, chosen by
 *        its argument, and the coverage callbacks that clang calls.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NO_COVERAGE __attribute__((no_sanitize("coverage")))

static unsigned guards;
static unsigned edges;
static unsigned table_entries;
static unsigned comparisons;

/** @brief Numbers the guards of the program, once. */
NO_COVERAGE void __sanitizer_cov_trace_pc_guard_init(uint32_t *start, uint32_t *stop) {
    if (start == stop || *start != 0) {
        return;
    }
    for (uint32_t *guard = start; guard < stop; guard++) {
        *guard = ++guards;
    }
}

/** @brief Counts each edge the first time it is taken. */
NO_COVERAGE void __sanitizer_cov_trace_pc_guard(uint32_t *guard) {
    if (*guard != 0) {
        *guard = 0;
        edges++;
    }
}

/** @brief Counts the entries of the table: a pair of words for each guard. */
NO_COVERAGE void __sanitizer_cov_pcs_init(const uintptr_t *start, const uintptr_t *stop) {
    table_entries = (unsigned)((stop - start) / 2);
}

/** @brief Counts comparisons of two 32-bit values with a constant. */
NO_COVERAGE void __sanitizer_cov_trace_const_cmp4(uint32_t left, uint32_t right) {
    (void)left;
    (void)right;
    comparisons++;
}

/** @brief Reads one byte past a heap block. */
__attribute__((noinline)) static int read_past_end(size_t size) {
    volatile char *block = malloc(size);
    if (block == NULL) {
        return 0;
    }
    block[0] = 1;
    int value = block[size];
    free((void *)block);
    return value;
}

/** @brief Overflows a signed integer. */
__attribute__((noinline)) static int overflow_int(int value) {
    return value + INT_MAX;
}

/** @brief Runs the error named by the argument, or none, and prints the counters. */
int main(int argc, char **argv) {
    int value = argc;
    if (argc == 2 && strcmp(argv[1], "address") == 0) {
        value = read_past_end((size_t)argc * 8);
    } else if (argc == 2 && strcmp(argv[1], "undefined") == 0) {
        value = overflow_int(argc);
    }
    printf("value=%d guards=%u table=%u edges=%u comparisons=%u\n", value, guards, table_entries, edges,
           comparisons);
    return guards != 0 && guards == table_entries && edges != 0 && comparisons != 0 ? 0 : 1;
}
