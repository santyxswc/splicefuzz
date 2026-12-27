/**
 * @file splicefuzz-runtime.c
 * @brief The part of splicefuzz that is linked into the target: numbers the
 *        guards that clang emitted and counts their hits in memory that the
 *        fuzzer owns.
 * @details It is a guest in a program that knows nothing about it. It uses no
 *          heap and no stdio, has no lock that anybody waits for, and without a
 *          fuzzer it changes nothing. docs/protocol.md describes what it
 *          writes, and docs/adr/0006 why it is C. It is never instrumented.
 *          The forkserver is in splicefuzz-server.c, and the main of a harness
 *          in splicefuzz-driver.c.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

/* For dl_iterate_phdr and the seals of a file. */
#define _GNU_SOURCE
/* A size of 64 bits also on machines of 32. */
#define _FILE_OFFSET_BITS 64

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <link.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <unistd.h>

#include "splicefuzz-protocol.h"
#include "splicefuzz-runtime.h"

/* What clang calls. The names and the types are those of its documentation of
 * SanitizerCoverage. They are visible outside the program because the guards of
 * a shared library are served by the runtime of the program that loads it. */
/* NOLINTBEGIN(misc-use-internal-linkage) */
#define SPLICEFUZZ_CALLBACK __attribute__((visibility("default")))
SPLICEFUZZ_CALLBACK void __sanitizer_cov_trace_pc_guard_init(uint32_t *start, uint32_t *stop);
SPLICEFUZZ_CALLBACK void __sanitizer_cov_pcs_init(const uintptr_t *start, const uintptr_t *stop);
SPLICEFUZZ_CALLBACK void __sanitizer_cov_trace_pc_guard(uint32_t *guard);
/* NOLINTEND(misc-use-internal-linkage) */

/** @brief The seals of a region. A file without them is not one of the fuzzer,
 *         whatever the variable says, and nothing is written to it. */
#define SPLICEFUZZ_SEALS ((unsigned)F_SEAL_SHRINK | (unsigned)F_SEAL_GROW | (unsigned)F_SEAL_SEAL)

/** @brief What is remembered of a module: enough to know it again. */
struct splicefuzz_known {
    /** @brief Its first guard. */
    const uint32_t *start;
    /** @brief Number of its first guard. */
    uint32_t first;
    /** @brief How many guards it has. */
    uint32_t count;
};

/** @brief Everything that the runtime remembers. Its size is fixed. */
struct splicefuzz_state {
    /** @brief Whether some thread is changing what follows. Nobody waits. */
    bool busy;
    /** @brief Whether the variables were already read. */
    bool started;
    /** @brief Whether no module gets numbers any more. */
    bool fixed;
    /** @brief The coverage region, or NULL without a fuzzer. */
    struct splicefuzz_map_header *map;
    /** @brief How many positions the region has. Zero asks for a greeting. */
    size_t positions;
    /** @brief The table of addresses, or NULL if nobody asked for it. */
    struct splicefuzz_table_header *table;
    /** @brief How many entries fit in the table. */
    size_t entries;
    /** @brief How many guards have a number. */
    uint32_t guards;
    /** @brief How many modules are known. */
    size_t modules;
    /** @brief The module of the last call to the first callback. */
    const struct splicefuzz_known *last;
    /** @brief First guard of the last module that got no number. */
    const uint32_t *unnumbered;
    /** @brief The modules. */
    struct splicefuzz_known known[SPLICEFUZZ_MAX_MODULES];
};

/** @brief The state of this process. */
static struct splicefuzz_state splicefuzz_state;

/** @brief Where the counts go when there is no fuzzer. One byte is enough,
 *         because every guard then has the number 0. */
static uint8_t splicefuzz_nowhere;

/** @brief The counts. A guard is the position of its own. */
static uint8_t *splicefuzz_counts = &splicefuzz_nowhere;

/**
 * @brief Counts a hit of an edge. The count stays at 255.
 * @param[in] guard The guard of the edge.
 * @note Two threads can lose a hit between them. A lock or an atomic addition
 *       at every edge would cost more than the hit is worth.
 */
/* NOLINTNEXTLINE(readability-non-const-parameter) */
void __sanitizer_cov_trace_pc_guard(uint32_t *guard) {
    uint8_t *counts = __atomic_load_n(&splicefuzz_counts, __ATOMIC_RELAXED);
    uint8_t *count = counts + __atomic_load_n(guard, __ATOMIC_RELAXED);
    uint8_t hits = __atomic_load_n(count, __ATOMIC_RELAXED);
    __atomic_store_n(count, (uint8_t)(hits + (hits != UINT8_MAX)), __ATOMIC_RELAXED);
}

void splicefuzz_say(const char *first, const char *second, const char *third) {
    const char *words[] = {"splicefuzz: ", first, second, third, "\n"};
    struct iovec parts[sizeof words / sizeof *words];
    for (size_t i = 0; i < sizeof words / sizeof *words; i++) {
        size_t length = 0;
        while (words[i][length] != '\0') {
            length++;
        }
        /* The kernel only reads it. The type has no const. */
        parts[i].iov_base = (void *)words[i];
        parts[i].iov_len = length;
    }
    /* If it cannot be said, there is nobody left to tell. */
    ssize_t written = writev(STDERR_FILENO, parts, (int)(sizeof words / sizeof *words));
    (void)written;
}

/**
 * @brief Says on the standard error that a variable is not used.
 * @param[in] variable The variable.
 * @param[in] reason   What is wrong with it, after a colon and a space.
 */
static void splicefuzz_complain(const char *variable, const char *reason) {
    splicefuzz_say("ignoring ", variable, reason);
}

/**
 * @brief Reads the number of a descriptor.
 * @param[in] text Decimal digits and nothing else.
 * @return The number, or -1 if the text is anything else.
 */
static int splicefuzz_number(const char *text) {
    int number = 0;
    do {
        if (*text < '0' || *text > '9') {
            return -1;
        }
        int digit = *text - '0';
        if (number > (INT_MAX - digit) / 10) {
            return -1;
        }
        number = (number * 10) + digit;
        text++;
    } while (*text != '\0');
    return number;
}

int splicefuzz_take_descriptor(const char *variable) {
    /* Before main, and before anything of the program that could change it. */
    /* NOLINTNEXTLINE(concurrency-mt-unsafe) */
    char *value = getenv(variable);
    if (value == NULL || *value == '\0') {
        return -1;
    }
    int descriptor = splicefuzz_number(value);
    *value = '\0';
    if (descriptor < 0) {
        splicefuzz_complain(variable, ": it is not the number of a descriptor");
    }
    return descriptor;
}

void *splicefuzz_map_region(const char *variable, size_t minimum, size_t *size, int access) {
    int descriptor = splicefuzz_take_descriptor(variable);
    if (descriptor < 0) {
        return NULL;
    }
    int seals = fcntl(descriptor, F_GET_SEALS);
    if (seals < 0 || ((unsigned)seals & SPLICEFUZZ_SEALS) != SPLICEFUZZ_SEALS) {
        splicefuzz_complain(variable, ": it does not name a sealed memory file");
        return NULL;
    }
    struct stat status;
    if (fstat(descriptor, &status) != 0 || status.st_size < 0 ||
        (uintmax_t)status.st_size > PTRDIFF_MAX || (size_t)status.st_size < minimum) {
        splicefuzz_complain(variable, ": the memory file has a wrong size");
        return NULL;
    }
    size_t length = (size_t)status.st_size;
    void *region = mmap(NULL, length, access, MAP_SHARED, descriptor, 0);
    if (region == MAP_FAILED) {
        splicefuzz_complain(variable, ": the memory file cannot be mapped");
        return NULL;
    }
    close(descriptor);
    *size = length;
    return region;
}

/**
 * @brief Finds the fuzzer, the first time that anything needs it.
 * @details A shared library can register before the constructor of this file
 *          runs, so whoever comes first does it.
 * @pre The caller has the state for itself.
 */
static void splicefuzz_attach(void) {
    struct splicefuzz_state *state = &splicefuzz_state;
    if (state->started) {
        return;
    }
    state->started = true;
    size_t size = 0;
    struct splicefuzz_map_header *map =
        splicefuzz_map_region(SPLICEFUZZ_MAP_VARIABLE, SPLICEFUZZ_MAP_HEADER_LEN, &size,
                              PROT_READ | PROT_WRITE);
    if (map == NULL) {
        return;
    }
    state->positions = size - SPLICEFUZZ_MAP_HEADER_LEN;
    if (state->positions > 0) {
        __atomic_store_n(&splicefuzz_counts, (uint8_t *)map + SPLICEFUZZ_MAP_HEADER_LEN,
                         __ATOMIC_RELEASE);
    }
    size_t least = sizeof(struct splicefuzz_table_header) +
                   (SPLICEFUZZ_MAX_MODULES * sizeof(struct splicefuzz_module));
    state->table = splicefuzz_map_region(SPLICEFUZZ_TABLE_VARIABLE, least, &size, PROT_READ | PROT_WRITE);
    if (state->table != NULL) {
        state->entries = (size - least) / sizeof(struct splicefuzz_entry);
    }
    map->version = SPLICEFUZZ_VERSION;
    map->flags = 0;
    map->guards = 0;
    map->late_guards = 0;
    /* Whoever sees the magic number also sees the rest. */
    __atomic_thread_fence(__ATOMIC_RELEASE);
    *(volatile uint64_t *)&map->magic = SPLICEFUZZ_MAP_MAGIC;
    __atomic_store_n(&state->map, map, __ATOMIC_RELEASE);
}

/**
 * @brief Asks for the state, without waiting for it.
 * @return Whether the caller has it now, and has to give it back.
 */
static bool splicefuzz_enter(void) {
    return (bool)!__atomic_test_and_set(&splicefuzz_state.busy, __ATOMIC_ACQUIRE);
}

/** @brief Gives the state back. */
static void splicefuzz_leave(void) {
    __atomic_clear(&splicefuzz_state.busy, __ATOMIC_RELEASE);
}

/**
 * @brief Sets a flag of the coverage region.
 * @param[in,out] map  The region.
 * @param[in]     flag The flag.
 */
static void splicefuzz_flag(struct splicefuzz_map_header *map, uint32_t flag) {
    __atomic_fetch_or(&map->flags, flag, __ATOMIC_RELAXED);
}

/**
 * @brief Looks for a module that has already registered.
 * @param[in] start Its first guard.
 * @return The module, or NULL.
 */
static const struct splicefuzz_known *splicefuzz_find(const uint32_t *start) {
    const struct splicefuzz_state *state = &splicefuzz_state;
    for (size_t i = 0; i < state->modules; i++) {
        if (state->known[i].start == start) {
            return &state->known[i];
        }
    }
    return NULL;
}

/**
 * @brief Records a module that comes when the map is already fixed.
 * @details Its guards are not touched. The compiler left them at 0, and that is
 *          their position.
 * @param[in] start First guard of the module.
 * @param[in] count How many it has.
 */
static void splicefuzz_come_late(const uint32_t *start, uint32_t count) {
    struct splicefuzz_state *state = &splicefuzz_state;
    struct splicefuzz_map_header *map = __atomic_load_n(&state->map, __ATOMIC_ACQUIRE);
    if (map == NULL || splicefuzz_find(start) != NULL ||
        __atomic_exchange_n(&state->unnumbered, start, __ATOMIC_RELAXED) == start) {
        return;
    }
    __atomic_fetch_add(&map->late_guards, count, __ATOMIC_RELAXED);
    splicefuzz_flag(map, SPLICEFUZZ_MAP_FLAG_LATE_MODULE);
}

/**
 * @brief Gives the guards of a module their numbers.
 * @param[in,out] start First guard of the module.
 * @param[in]     count How many it has.
 * @pre The caller has the state for itself, and there is a region.
 */
static void splicefuzz_register(uint32_t *start, uint32_t count) {
    struct splicefuzz_state *state = &splicefuzz_state;
    state->last = splicefuzz_find(start);
    if (state->last != NULL || state->unnumbered == start) {
        return;
    }
    uint32_t first = state->guards + 1;
    state->guards += count;
    __atomic_store_n(&state->map->guards, state->guards, __ATOMIC_RELAXED);
    if (state->modules == SPLICEFUZZ_MAX_MODULES) {
        state->unnumbered = start;
        splicefuzz_flag(state->map, SPLICEFUZZ_MAP_FLAG_MODULE_LIMIT);
        return;
    }
    struct splicefuzz_known *known = &state->known[state->modules];
    known->start = start;
    known->first = first;
    known->count = count;
    state->modules++;
    state->last = known;
    if (state->positions == 0) {
        /* A greeting only counts. The guards stay at 0, because code of a
         * library can still run before the end. */
        return;
    }
    for (uint32_t i = 0; i < count; i++) {
        uint32_t number = first + i;
        if (number >= state->positions) {
            splicefuzz_flag(state->map, SPLICEFUZZ_MAP_FLAG_NO_ROOM);
            break;
        }
        __atomic_store_n(&start[i], number, __ATOMIC_RELAXED);
    }
}

/**
 * @brief Registers the guards of one module.
 * @param[in,out] start First guard of the module.
 * @param[in]     stop  One past the last guard.
 * @note Clang calls it from a constructor of each module, and can call it
 *       several times with the same guards.
 */
/* NOLINTNEXTLINE(readability-non-const-parameter) */
void __sanitizer_cov_trace_pc_guard_init(uint32_t *start, uint32_t *stop) {
    if (start == NULL || (uintptr_t)start >= (uintptr_t)stop) {
        return;
    }
    size_t guards = (size_t)(stop - start);
    /* No number of a guard may wrap around. This many guards are 16 GiB. */
    uint32_t count = guards < UINT32_MAX ? (uint32_t)guards : UINT32_MAX;
    int saved = errno;
    if (__atomic_load_n(&splicefuzz_state.fixed, __ATOMIC_ACQUIRE) || !splicefuzz_enter()) {
        splicefuzz_come_late(start, count);
        errno = saved;
        return;
    }
    splicefuzz_attach();
    if (splicefuzz_state.map != NULL) {
        if (count < UINT32_MAX - splicefuzz_state.guards) {
            splicefuzz_register(start, count);
        } else {
            splicefuzz_flag(splicefuzz_state.map, SPLICEFUZZ_MAP_FLAG_NO_ROOM);
        }
    }
    splicefuzz_leave();
    errno = saved;
}

/**
 * @brief Writes the addresses of the guards of one module to the table.
 * @param[in] start First of the pairs of an address and its flags.
 * @param[in] stop  One past the last pair.
 * @note Clang calls it right after the callback that registers the guards of
 *       the same module, and gives one pair for each guard. If the numbers do
 *       not agree, some file of the module was compiled without this table,
 *       and nothing says which guards the pairs belong to.
 */
void __sanitizer_cov_pcs_init(const uintptr_t *start, const uintptr_t *stop) {
    struct splicefuzz_state *state = &splicefuzz_state;
    if (start == NULL || (uintptr_t)start >= (uintptr_t)stop ||
        __atomic_load_n(&state->fixed, __ATOMIC_ACQUIRE) || !splicefuzz_enter()) {
        return;
    }
    const struct splicefuzz_known *module = state->last;
    if (state->table != NULL && module != NULL && (size_t)(stop - start) / 2 == module->count) {
        struct splicefuzz_entry *entries = (struct splicefuzz_entry *)(state->table + 1);
        for (size_t i = 0; i < module->count; i++) {
            size_t index = module->first - 1 + i;
            if (index >= state->entries) {
                break;
            }
            entries[index].address = start[2 * i];
            entries[index].flags = (uint32_t)start[(2 * i) + 1] & SPLICEFUZZ_ENTRY_FLAG_FUNCTION;
        }
    }
    splicefuzz_leave();
}

/**
 * @brief Writes one module to the table.
 * @param[in]     info What the loader knows about the module.
 * @param[in]     size Not used.
 * @param[in,out] data The table.
 * @return 0, which asks for the next module, or 1 if no more fit.
 */
static int splicefuzz_describe(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    struct splicefuzz_table_header *table = data;
    uintptr_t start = UINTPTR_MAX;
    uintptr_t end = 0;
    for (size_t i = 0; i < info->dlpi_phnum; i++) {
        const ElfW(Phdr) *header = &info->dlpi_phdr[i];
        if (header->p_type == PT_LOAD && header->p_memsz > 0) {
            uintptr_t first = info->dlpi_addr + header->p_vaddr;
            start = first < start ? first : start;
            end = first + header->p_memsz > end ? first + header->p_memsz : end;
        }
    }
    if (start >= end) {
        return 0;
    }
    if (table->modules == SPLICEFUZZ_MAX_MODULES) {
        table->flags |= SPLICEFUZZ_TABLE_FLAG_MODULE_LIMIT;
        return 1;
    }
    struct splicefuzz_entry *entries = (struct splicefuzz_entry *)(table + 1);
    struct splicefuzz_module *modules = (struct splicefuzz_module *)(entries + table->guards);
    struct splicefuzz_module *module = &modules[table->modules];
    module->bias = info->dlpi_addr;
    module->start = start;
    module->end = end;
    uint32_t length = 0;
    const char *path = info->dlpi_name != NULL ? info->dlpi_name : "";
    while (length < SPLICEFUZZ_MODULE_PATH_LEN && path[length] != '\0') {
        module->path[length] = path[length];
        length++;
    }
    module->path_len = length;
    module->flags = path[length] != '\0' ? SPLICEFUZZ_MODULE_FLAG_PATH_CUT : 0;
    table->modules++;
    return 0;
}

/**
 * @brief Completes the table of addresses.
 * @pre The caller has the state for itself, and there is a table.
 */
static void splicefuzz_complete_table(void) {
    struct splicefuzz_table_header *table = splicefuzz_state.table;
    table->version = SPLICEFUZZ_VERSION;
    table->flags = 0;
    table->guards = splicefuzz_state.guards;
    table->modules = 0;
    if (table->guards > splicefuzz_state.entries) {
        table->flags = SPLICEFUZZ_TABLE_FLAG_TOO_SMALL;
    } else {
        dl_iterate_phdr(splicefuzz_describe, table);
    }
    __atomic_thread_fence(__ATOMIC_RELEASE);
    *(volatile uint64_t *)&table->magic = SPLICEFUZZ_TABLE_MAGIC;
}

uint32_t splicefuzz_guards(void) {
    return splicefuzz_state.guards;
}

uint8_t *splicefuzz_map_counts(size_t *positions) {
    const struct splicefuzz_state *state = &splicefuzz_state;
    *positions = state->map != NULL ? state->positions : 0;
    return splicefuzz_counts;
}

/**
 * @brief Fixes the map, and ends the process if the fuzzer only asked for a
 *        greeting.
 * @details Clang registers the guards of a module in a constructor with the
 *          priority 2, and the constructors of the libraries that a program
 *          needs run before its own. With 101, the first priority that is not
 *          reserved, this one comes after all of those, and before the other
 *          constructors of the program and its main.
 */
__attribute__((constructor(101))) static void splicefuzz_start(void) {
    struct splicefuzz_state *state = &splicefuzz_state;
    int saved = errno;
    bool mine = splicefuzz_enter();
    if (mine) {
        splicefuzz_attach();
    }
    struct splicefuzz_map_header *map = __atomic_load_n(&state->map, __ATOMIC_ACQUIRE);
    if (map != NULL) {
        if (mine && state->table != NULL) {
            splicefuzz_complete_table();
        }
        splicefuzz_flag(map, SPLICEFUZZ_MAP_FLAG_FIXED);
        if (state->positions == 0) {
            _exit(0);
        }
    }
    __atomic_store_n(&state->fixed, true, __ATOMIC_RELEASE);
    if (mine) {
        splicefuzz_leave();
    }
    /* Here and not where the forkserver starts, so that no constructor of the
     * program finds the variables or gives the pipes to another program. */
    splicefuzz_open_channel();
    errno = saved;
}
