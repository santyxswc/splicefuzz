/*
 * @file runtime-callbacks.c
 * @brief Calls the runtime as clang would, in ways that a real program rarely does.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "splicefuzz-protocol.h"

extern void __sanitizer_cov_trace_pc_guard_init(uint32_t *start, uint32_t *stop);
extern void __sanitizer_cov_pcs_init(const uintptr_t *start, const uintptr_t *stop);
extern void __sanitizer_cov_trace_pc_guard(uint32_t *guard);

enum { MANY = 300 };

static uint32_t first[5];
static uint32_t second[3];
static uint32_t late[2];
static uint32_t many[MANY][2];

/* An address in the table has to be in some module, and these are. */
static uintptr_t first_pcs[5][2];
static uintptr_t second_pcs[3][2];

static int is(const char *name) {
    const char *wanted = getenv("CASE");
    return wanted != NULL && strcmp(wanted, name) == 0;
}

static void announce(uint32_t *guards, size_t count, uintptr_t (*pcs)[2], size_t pairs) {
    for (size_t i = 0; i < pairs; i++) {
        pcs[i][0] = (uintptr_t)&pcs[i];
        pcs[i][1] = i == 0;
    }
    __sanitizer_cov_trace_pc_guard_init(guards, guards + count);
    if (pcs != NULL) {
        __sanitizer_cov_pcs_init((uintptr_t *)pcs, (uintptr_t *)(pcs + pairs));
    }
}

/* This file is linked before the runtime, so among constructors of the same
 * priority this one runs first. */
__attribute__((constructor(101))) static void before_the_runtime(void) {
    if (is("many")) {
        for (int i = 0; i < MANY; i++) {
            /* A module can register several times in a row. */
            announce(many[i], 2, NULL, 0);
            announce(many[i], 2, NULL, 0);
        }
        return;
    }
    if (is("huge")) {
        announce(first, 5, NULL, 0);
        /* More guards than a number of 32 bits can count. None is there. */
        uintptr_t start = 0x10000;
        __sanitizer_cov_trace_pc_guard_init((uint32_t *)start,
                                            (uint32_t *)(start + ((uintptr_t)5 << 32)));
        return;
    }
    /* Ranges without guards. */
    __sanitizer_cov_trace_pc_guard_init(first, first);
    __sanitizer_cov_trace_pc_guard_init(NULL, NULL);
    __sanitizer_cov_pcs_init(first_pcs[0], first_pcs[0]);
    announce(first, 5, first_pcs, 5);
    announce(second, 3, second_pcs, is("mismatch") ? 2 : 3);
    /* The same again, in another order. */
    announce(second, 3, second_pcs, is("mismatch") ? 2 : 3);
    announce(first, 5, first_pcs, 5);
}

static void print(const char *name, const uint32_t *guards, size_t count) {
    printf("%s", name);
    for (size_t i = 0; i < count; i++) {
        printf(" %u", (unsigned)guards[i]);
    }
    printf("\n");
}

int main(void) {
    if (is("many")) {
        print("255", many[255], 2);
        print("256", many[256], 2);
        __sanitizer_cov_trace_pc_guard(&many[255][1]);
        __sanitizer_cov_trace_pc_guard(&many[256][0]);
        return 0;
    }
    announce(late, 2, NULL, 0);
    announce(late, 2, NULL, 0);
    /* This one is known, so it is not late. */
    announce(first, 5, first_pcs, 5);
    __sanitizer_cov_trace_pc_guard(&first[0]);
    __sanitizer_cov_trace_pc_guard(&second[2]);
    __sanitizer_cov_trace_pc_guard(&late[1]);
    print("first", first, 5);
    print("second", second, 3);
    print("late", late, 2);
    return 0;
}
