/*
 * @file hostile-log.c
 * @brief Attacks its comparison log, in the way that the first byte of its input says.
 * @details It is a harness with the runtime of splicefuzz, which has given the
 *          descriptor back, so it looks for the memory in its own mappings.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.6.0
 * @copyright Apache-2.0
 */

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "splicefuzz-protocol.h"

static unsigned char *region;
static volatile int sink;

/* Finds shared memory of the size of a log. */
static unsigned char *find(void) {
    char line[512];
    unsigned char *found = NULL;
    FILE *maps = fopen("/proc/self/maps", "r");
    while (maps != NULL && fgets(line, sizeof line, maps) != NULL) {
        unsigned long start;
        unsigned long end;
        char access[5];
        if (sscanf(line, "%lx-%lx %4s", &start, &end, access) == 3 &&
            strcmp(access, "rw-s") == 0 && strstr(line, "memfd") != NULL &&
            end - start == ((SPLICEFUZZ_LOG_LEN + 4095) & ~(size_t)4095)) {
            found = (unsigned char *)start;
        }
    }
    if (maps != NULL) {
        fclose(maps);
    }
    return found;
}

/* Fills memory with bytes that only have to be varied. */
static void garbage(unsigned char *bytes, size_t size, uint32_t state) {
    for (size_t i = 0; i < size; i++) {
        state = state * 1103515245U + 12345U;
        bytes[i] = (unsigned char)(state >> 16);
    }
}

/* Fills every slot with a record that has the right form. */
static void fill(struct splicefuzz_record *records) {
    for (size_t i = 0; i < SPLICEFUZZ_LOG_RECORDS; i++) {
        struct splicefuzz_record record = {.offset = i,
                                           .length = SPLICEFUZZ_RECORD_NO_LIMIT,
                                           .kind = SPLICEFUZZ_RECORD_TEXT,
                                           .first_len = 5,
                                           .second_len = 4,
                                           .first = "\x1b[31m",
                                           .second = "\r\n\xff\""};
        records[i] = record;
    }
}

/* Never ends, and never leaves the header or a record as it was. */
static void *scribble(void *unused) {
    (void)unused;
    struct splicefuzz_log_header *log = (struct splicefuzz_log_header *)region;
    for (uint32_t round = 1;; round++) {
        log->magic = round % 2 == 0 ? SPLICEFUZZ_LOG_MAGIC : round;
        log->version = SPLICEFUZZ_VERSION;
        log->records = round;
        garbage(region + sizeof *log, SPLICEFUZZ_LOG_LEN - sizeof *log, round);
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
    }
    return NULL;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    region = find();
    if (size == 0 || region == NULL) {
        /* A new process has no log if nobody asked for one. */
        return 0;
    }
    struct splicefuzz_log_header *log = (struct splicefuzz_log_header *)region;
    struct splicefuzz_record *records = (struct splicefuzz_record *)(log + 1);
    switch (data[0]) {
    case 'n':
        /* Compares, and does nothing wrong. */
        sink = memcmp(data, "nobody", size < 6 ? size : 6);
        break;
    case 'g':
        /* Impossible kinds, lengths, flags and modules behind a right header. */
        log->records = SPLICEFUZZ_LOG_RECORDS;
        garbage((unsigned char *)records, SPLICEFUZZ_LOG_LEN - sizeof *log, 7);
        break;
    case 'f':
        log->records = SPLICEFUZZ_LOG_RECORDS;
        fill(records);
        break;
    case 'h':
        memset(log, 0xff, sizeof *log);
        break;
    case 'v':
        log->magic = SPLICEFUZZ_LOG_MAGIC;
        log->version = SPLICEFUZZ_VERSION + 1;
        break;
    case 'c':
        log->magic = SPLICEFUZZ_LOG_MAGIC;
        log->version = SPLICEFUZZ_VERSION;
        log->records = UINT32_MAX;
        break;
    case 'z':
        /* As if it had the log and never wrote it. */
        memset(region, 0, SPLICEFUZZ_LOG_LEN);
        break;
    case 'a':
        /* Asks itself to record. */
        log->armed = 1;
        fill(records);
        break;
    case 'r':
        /* Sets the number back, so that one place is used again and again. */
        for (unsigned round = 0; round < 6; round++) {
            log->records = 0;
            char text[] = "round-0";
            text[6] = (char)('0' + round);
            sink = strcmp(text, "always");
        }
        break;
    case 'w': {
        pthread_t thread;
        if (pthread_create(&thread, NULL, scribble, NULL) != 0) {
            exit(98);
        }
        break;
    }
    default:
        exit(97);
    }
    return 0;
}
