/*
 * @file hostile-map.c
 * @brief Attacks the memory that it shares with the fuzzer, in the way that its argument says.
 * @details With the variable GUARDS it first answers the greetings like a
 *          runtime with that many guards, so that the attack is on the memory
 *          of an execution. The attacks "table-..." are on the second greeting.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "splicefuzz-protocol.h"

#ifndef F_SEAL_FUTURE_WRITE
#define F_SEAL_FUTURE_WRITE 0x0010
#endif

/* Says how an attempt ended: 0, or the number of the error. */
static void report(const char *attempt, int result) {
    fprintf(stderr, "%s %d\n", attempt, result == 0 ? 0 : errno);
}

/* Announces a number of guards as the runtime would. */
static void announce(struct splicefuzz_map_header *map, uint32_t guards) {
    map->version = SPLICEFUZZ_VERSION;
    map->flags = SPLICEFUZZ_MAP_FLAG_FIXED;
    map->guards = guards;
    map->magic = SPLICEFUZZ_MAP_MAGIC;
}

/* Fills memory with bytes that only have to be varied. */
static void garbage(unsigned char *bytes, size_t size, uint32_t state) {
    for (size_t i = 0; i < size; i++) {
        state = state * 1103515245U + 12345U;
        bytes[i] = (unsigned char)(state >> 16);
    }
}

/* Answers a greeting, and attacks the table of addresses if it has to. */
static int greet(struct splicefuzz_map_header *map, uint32_t guards, const char *attack) {
    const char *variable = getenv(SPLICEFUZZ_TABLE_VARIABLE);
    struct stat status;
    if (variable != NULL && strcmp(attack, "table-other-guards") == 0) {
        guards--;
    } else if (variable != NULL && strcmp(attack, "table-garbage") == 0) {
        if (fstat(atoi(variable), &status) != 0) {
            return 96;
        }
        size_t size = (size_t)status.st_size;
        unsigned char *bytes =
            mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, atoi(variable), 0);
        if (bytes == MAP_FAILED) {
            return 95;
        }
        garbage(bytes, size, 1);
        struct splicefuzz_table_header *table = (struct splicefuzz_table_header *)bytes;
        table->magic = SPLICEFUZZ_TABLE_MAGIC;
        table->version = SPLICEFUZZ_VERSION;
    }
    announce(map, guards);
    return 0;
}

int main(int argc, char **argv) {
    const char *variable = getenv(SPLICEFUZZ_MAP_VARIABLE);
    struct stat status;
    if (argc < 2 || variable == NULL || fstat(atoi(variable), &status) != 0) {
        return 99;
    }
    const char *attack = argv[1];
    int region = atoi(variable);
    size_t size = (size_t)status.st_size;
    unsigned char *bytes = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, region, 0);
    if (bytes == MAP_FAILED) {
        return 98;
    }
    struct splicefuzz_map_header *map = (struct splicefuzz_map_header *)bytes;

    const char *guards = getenv("GUARDS");
    if (guards != NULL && size == SPLICEFUZZ_MAP_HEADER_LEN) {
        return greet(map, (uint32_t)strtoul(guards, NULL, 0), attack);
    }

    if (strcmp(attack, "resize") == 0) {
        report("shrink", ftruncate(region, 0));
        report("shrink-by-one", ftruncate(region, status.st_size - 1));
        report("grow", ftruncate(region, status.st_size + 4096));
        report("allocate", fallocate(region, 0, status.st_size, 4096));
        /* The descriptor is not the only way to the file. */
        char path[64];
        snprintf(path, sizeof path, "/proc/self/fd/%d", region);
        report("truncate", truncate(path, 0));
        report("open-and-truncate", open(path, O_RDWR | O_TRUNC) < 0 ? -1 : 0);
        announce(map, 7);
    } else if (strcmp(attack, "seal") == 0) {
        report("write", fcntl(region, F_ADD_SEALS, F_SEAL_WRITE));
        report("future-write", fcntl(region, F_ADD_SEALS, F_SEAL_FUTURE_WRITE));
        report("shrink", fcntl(region, F_ADD_SEALS, F_SEAL_SHRINK));
        announce(map, 7);
    } else if (strcmp(attack, "hole") == 0) {
        memset(bytes, 0xff, size);
        report("hole", fallocate(region, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, 0,
                                 status.st_size));
    } else if (strcmp(attack, "announce") == 0 && argc > 2) {
        announce(map, (uint32_t)strtoul(argv[2], NULL, 0));
    } else if (strcmp(attack, "garbage") == 0) {
        garbage(bytes, size, argc > 2 ? (uint32_t)strtoul(argv[2], NULL, 0) : 1);
        if (argc > 3) {
            /* The rest is believed only behind the right start. */
            map->magic = SPLICEFUZZ_MAP_MAGIC;
            map->version = SPLICEFUZZ_VERSION;
        }
    } else if (strcmp(attack, "unmap") == 0) {
        announce(map, 7);
        report("protect", mprotect(bytes, size, PROT_NONE));
        report("replace", mmap(bytes, size, PROT_READ | PROT_WRITE,
                               MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == MAP_FAILED);
        /* This is no longer the region. */
        memset(bytes, 0xff, size);
        report("unmap", munmap(bytes, size));
        report("close", close(region));
    } else if (strcmp(attack, "outlive") == 0) {
        pid_t child = fork();
        if (child == 0) {
            /* Out of the group that the fuzzer kills. */
            setsid();
            for (unsigned round = 1;; round++) {
                map->magic = round % 2 == 0 ? SPLICEFUZZ_MAP_MAGIC : round;
                map->guards = round;
                memset(bytes + SPLICEFUZZ_MAP_HEADER_LEN, (int)(round % 255 + 1),
                       size - SPLICEFUZZ_MAP_HEADER_LEN);
            }
        }
        /* Until the child has left the group and is writing. */
        while (__atomic_load_n(&map->guards, __ATOMIC_RELAXED) == 0) {
            usleep(100);
        }
        return child < 0;
    } else if (strcmp(attack, "version") == 0) {
        announce(map, 7);
        map->version = SPLICEFUZZ_VERSION + 1;
    } else if (strcmp(attack, "excuses") == 0) {
        announce(map, 7);
        map->flags |= SPLICEFUZZ_MAP_FLAG_LATE_MODULE | SPLICEFUZZ_MAP_FLAG_NO_ROOM;
        map->late_guards = 5;
    } else if (strcmp(attack, "silent") == 0) {
        /* The memory stays as it was. */
    } else {
        return 97;
    }
    return 0;
}
