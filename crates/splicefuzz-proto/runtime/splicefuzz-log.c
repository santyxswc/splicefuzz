/**
 * @file splicefuzz-log.c
 * @brief Records what the program compares, in memory that the fuzzer owns.
 * @details It is only linked with `splicefuzz cc --cmp`. Clang calls it at each
 *          comparison of numbers and at each switch, and the linker sends it the
 *          calls to the functions that compare bytes. It records nothing until
 *          the fuzzer has armed the log for the input that is running.
 *
 *          It allocates nothing and calls nothing that is instrumented or that
 *          comes back here, so it can be called in a signal handler. Nobody waits:
 *          what comes while another comparison is being recorded is only counted.
 *          docs/protocol.md describes the log, and docs/adr/0013 the reasons.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.6.0
 * @copyright Apache-2.0
 */

/* For dl_iterate_phdr. */
#define _GNU_SOURCE
#define _FILE_OFFSET_BITS 64

#include <errno.h>
#include <link.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

#include "splicefuzz-protocol.h"
#include "splicefuzz-runtime.h"

/* What clang calls, with the names and types of its documentation, and what the
 * linker puts in the place of the functions of the C library. They are visible
 * for the libraries that the program loads. */
/* NOLINTBEGIN(misc-use-internal-linkage) */
#define SPLICEFUZZ_CALLBACK __attribute__((visibility("default")))
SPLICEFUZZ_CALLBACK void __sanitizer_cov_trace_cmp1(uint8_t first, uint8_t second);
SPLICEFUZZ_CALLBACK void __sanitizer_cov_trace_cmp2(uint16_t first, uint16_t second);
SPLICEFUZZ_CALLBACK void __sanitizer_cov_trace_cmp4(uint32_t first, uint32_t second);
SPLICEFUZZ_CALLBACK void __sanitizer_cov_trace_cmp8(uint64_t first, uint64_t second);
SPLICEFUZZ_CALLBACK void __sanitizer_cov_trace_const_cmp1(uint8_t first, uint8_t second);
SPLICEFUZZ_CALLBACK void __sanitizer_cov_trace_const_cmp2(uint16_t first, uint16_t second);
SPLICEFUZZ_CALLBACK void __sanitizer_cov_trace_const_cmp4(uint32_t first, uint32_t second);
SPLICEFUZZ_CALLBACK void __sanitizer_cov_trace_const_cmp8(uint64_t first, uint64_t second);
SPLICEFUZZ_CALLBACK void __sanitizer_cov_trace_switch(uint64_t value, uint64_t *cases);
SPLICEFUZZ_CALLBACK int __wrap_memcmp(const void *first, const void *second, size_t size);
SPLICEFUZZ_CALLBACK int __wrap_bcmp(const void *first, const void *second, size_t size);
SPLICEFUZZ_CALLBACK int __wrap_strcmp(const char *first, const char *second);
SPLICEFUZZ_CALLBACK int __wrap_strncmp(const char *first, const char *second, size_t size);
SPLICEFUZZ_CALLBACK int __wrap_strcasecmp(const char *first, const char *second);
SPLICEFUZZ_CALLBACK int __wrap_strncasecmp(const char *first, const char *second, size_t size);
/* NOLINTEND(misc-use-internal-linkage) */

/* The functions themselves. The linker gives them these names. */
extern int __real_memcmp(const void *first, const void *second, size_t size);
extern int __real_bcmp(const void *first, const void *second, size_t size);
extern int __real_strcmp(const char *first, const char *second);
extern int __real_strncmp(const char *first, const char *second, size_t size);
extern int __real_strcasecmp(const char *first, const char *second);
extern int __real_strncasecmp(const char *first, const char *second, size_t size);

/** @brief Keeps the compiler from putting a call to memcpy, memset or strlen in
 *         the place of a loop. The program can have its own, and a sanitizer
 *         has. */
#define SPLICEFUZZ_PLAIN __attribute__((no_builtin))

/** @brief Slots of the table of sites: twice as many as there are sites, so that
 *         a search always finds one. */
#define SPLICEFUZZ_SLOTS (2 * SPLICEFUZZ_LOG_SITES)
_Static_assert((SPLICEFUZZ_SLOTS & (SPLICEFUZZ_SLOTS - 1)) == 0, "a power of two");

/** @brief Marks the end of the records of a site. */
#define SPLICEFUZZ_NO_RECORD UINT16_MAX
_Static_assert(SPLICEFUZZ_LOG_RECORDS < SPLICEFUZZ_NO_RECORD, "an index fits");

/** @brief The smallest page of any machine. */
#define SPLICEFUZZ_PAGE ((uintptr_t)4096)

/** @brief A record, and the same bytes as words. */
union splicefuzz_image {
    /** @brief The record. */
    struct splicefuzz_record record;
    /** @brief Its words. */
    uint64_t words[sizeof(struct splicefuzz_record) / sizeof(uint64_t)];
};

/** @brief The word of a record that has its kind. */
#define SPLICEFUZZ_KIND_WORD (offsetof(struct splicefuzz_record, kind) / sizeof(uint64_t))

/** @brief Where a program or library is. */
struct splicefuzz_range {
    /** @brief Its first address. */
    uintptr_t start;
    /** @brief The address after its last one. */
    uintptr_t end;
    /** @brief What was added to the addresses of its file. */
    uintptr_t bias;
};

/** @brief A site that has recorded something. */
struct splicefuzz_site {
    /** @brief Its address. */
    uintptr_t address;
    /** @brief The input that it was seen in. With another number, the slot is
     *         free: nothing has to be cleared between two inputs. */
    uint32_t round;
    /** @brief How many records it has. */
    uint16_t count;
    /** @brief The last of them. */
    uint16_t last;
};

/** @brief What is remembered to fill the log. Its size is fixed. */
struct splicefuzz_recorder {
    /** @brief The region, or NULL if the fuzzer gave none. */
    struct splicefuzz_log_header *region;
    /** @brief Whether somebody is recording. */
    bool busy;
    /** @brief The number of the input. */
    uint32_t round;
    /** @brief How many sites it has seen. */
    size_t sites;
    /** @brief How many programs and libraries there are. */
    size_t modules;
    /** @brief Where they are, in the order of the table of addresses. */
    struct splicefuzz_range ranges[SPLICEFUZZ_MAX_MODULES];
    /** @brief The sites. */
    struct splicefuzz_site slots[SPLICEFUZZ_SLOTS];
    /** @brief For each record, the one before it of the same site. */
    uint16_t earlier[SPLICEFUZZ_LOG_RECORDS];
};

/** @brief The recorder of this process. */
static struct splicefuzz_recorder splicefuzz_recorder;

/** @brief The log while an input runs for which it was armed, and otherwise
 *         NULL. It is all that a comparison looks at when nobody asked. */
static struct splicefuzz_log_header *splicefuzz_armed;

/** @brief Tells the compiler that there is seldom a log. */
#define SPLICEFUZZ_SELDOM(log) __builtin_expect((log) != NULL, 0)

/**
 * @brief Tells whether comparisons are recorded.
 * @return The log, or NULL.
 */
static inline SPLICEFUZZ_PLAIN struct splicefuzz_log_header *splicefuzz_recording(void) {
    return __atomic_load_n(&splicefuzz_armed, __ATOMIC_RELAXED);
}

/**
 * @brief Remembers where a program or library is.
 * @param[in] info What the loader knows about it.
 * @param[in] size Not used.
 * @param[in] data Not used.
 * @return 0, which asks for the next one, or 1 if no more fit.
 */
static int splicefuzz_remember(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    (void)data;
    struct splicefuzz_recorder *recorder = &splicefuzz_recorder;
    struct splicefuzz_range range = {.start = 0, .end = 0, .bias = info->dlpi_addr};
    if (!splicefuzz_extent(info, &range.start, &range.end)) {
        return 0;
    }
    if (recorder->modules == SPLICEFUZZ_MAX_MODULES) {
        return 1;
    }
    recorder->ranges[recorder->modules] = range;
    recorder->modules++;
    return 0;
}

void splicefuzz_open_log(void) {
    size_t size = 0;
    struct splicefuzz_log_header *region = splicefuzz_map_region(
        SPLICEFUZZ_LOG_VARIABLE, SPLICEFUZZ_LOG_LEN, &size, PROT_READ | PROT_WRITE);
    if (region != NULL) {
        dl_iterate_phdr(splicefuzz_remember, NULL);
        splicefuzz_recorder.region = region;
    }
}

void splicefuzz_arm_log(void) {
    struct splicefuzz_recorder *recorder = &splicefuzz_recorder;
    struct splicefuzz_log_header *log = recorder->region;
    if (log == NULL || __atomic_load_n(&log->armed, __ATOMIC_ACQUIRE) == 0) {
        splicefuzz_disarm_log();
        return;
    }
    recorder->round++;
    if (recorder->round == 0) {
        /* After 2^32 inputs an old slot could pass for one of this input. */
        for (size_t i = 0; i < SPLICEFUZZ_SLOTS; i++) {
            recorder->slots[i].round = 0;
        }
        recorder->round = 1;
    }
    recorder->sites = 0;
    /* A handler that jumped out of a comparison of the last input kept it. */
    __atomic_clear(&recorder->busy, __ATOMIC_RELEASE);
    log->version = SPLICEFUZZ_VERSION;
    log->magic = SPLICEFUZZ_LOG_MAGIC;
    __atomic_store_n(&splicefuzz_armed, log, __ATOMIC_RELEASE);
}

void splicefuzz_disarm_log(void) {
    __atomic_store_n(&splicefuzz_armed, NULL, __ATOMIC_RELEASE);
}

/**
 * @brief Counts comparisons that are not recorded.
 * @param[in,out] counter Their counter.
 * @param[in]     count   How many there are.
 */
/* NOLINTNEXTLINE(readability-non-const-parameter) */
static SPLICEFUZZ_PLAIN void splicefuzz_count(uint64_t *counter, uint64_t count) {
    __atomic_fetch_add(counter, count, __ATOMIC_RELAXED);
}

/**
 * @brief Finds the slot of a site, or takes a free one.
 * @param[in] address The address of the site.
 * @return The slot, or NULL if there are too many sites. That does not depend on
 *         the address, which is another one in each run.
 * @pre The caller has the recorder for itself.
 */
static SPLICEFUZZ_PLAIN struct splicefuzz_site *splicefuzz_find_site(uintptr_t address) {
    struct splicefuzz_recorder *recorder = &splicefuzz_recorder;
    size_t slot = (size_t)(((uint64_t)address * UINT64_C(0x9e3779b97f4a7c15)) >> 32U);
    for (;; slot++) {
        struct splicefuzz_site *site = &recorder->slots[slot % SPLICEFUZZ_SLOTS];
        if (site->round != recorder->round) {
            if (recorder->sites == SPLICEFUZZ_LOG_SITES) {
                return NULL;
            }
            recorder->sites++;
            site->address = address;
            site->round = recorder->round;
            site->count = 0;
            site->last = SPLICEFUZZ_NO_RECORD;
            return site;
        }
        if (site->address == address) {
            return site;
        }
    }
}

/**
 * @brief Tells whether a site already has a record.
 * @details It looks at as many as the site has, and not until the chain ends. Who
 *          writes a smaller number of records in the log makes a place be used
 *          twice, and then the chain can be a circle.
 * @param[in] images The records of the log.
 * @param[in] site   The site.
 * @param[in] image  The record.
 * @return Whether an equal one is there.
 */
static SPLICEFUZZ_PLAIN bool splicefuzz_has_record(const union splicefuzz_image *images,
                                                   const struct splicefuzz_site *site,
                                                   const union splicefuzz_image *image) {
    uint16_t index = site->last;
    for (uint16_t left = site->count; left != 0 && index != SPLICEFUZZ_NO_RECORD; left--) {
        size_t word = 0;
        while (word < sizeof image->words / sizeof *image->words &&
               __atomic_load_n(&images[index].words[word], __ATOMIC_RELAXED) == image->words[word]) {
            word++;
        }
        if (word == sizeof image->words / sizeof *image->words) {
            return true;
        }
        index = splicefuzz_recorder.earlier[index];
    }
    return false;
}

/**
 * @brief Writes a record in the log, if there is room and it is not there.
 * @param[in,out] log   The log.
 * @param[in]     most  Most records of its site.
 * @param[in,out] image The record. It gets the place of the site.
 * @param[in]     address The address of the site.
 * @pre The caller has the recorder for itself.
 */
static SPLICEFUZZ_PLAIN void splicefuzz_insert(struct splicefuzz_log_header *log, size_t most,
                                               union splicefuzz_image *image, uintptr_t address) {
    struct splicefuzz_recorder *recorder = &splicefuzz_recorder;
    size_t module = 0;
    while (module < recorder->modules && (address < recorder->ranges[module].start ||
                                          address >= recorder->ranges[module].end)) {
        module++;
    }
    if (module == recorder->modules) {
        splicefuzz_count(&log->unplaced, 1);
        return;
    }
    image->record.module = (uint32_t)module;
    image->record.offset = address - recorder->ranges[module].bias;
    struct splicefuzz_site *site = splicefuzz_find_site(address);
    if (site == NULL) {
        splicefuzz_count(&log->full_sites, 1);
        return;
    }
    if (site->count >= most) {
        splicefuzz_count(&log->full_site, 1);
        return;
    }
    union splicefuzz_image *images = (union splicefuzz_image *)(log + 1);
    if (splicefuzz_has_record(images, site, image)) {
        splicefuzz_count(&log->repeated, 1);
        return;
    }
    /* A child that the program created has the same log, so the number is taken
     * in one step. It is never more than there are places. */
    uint32_t index = __atomic_load_n(&log->records, __ATOMIC_RELAXED);
    do {
        if (index >= SPLICEFUZZ_LOG_RECORDS) {
            splicefuzz_count(&log->full_log, 1);
            return;
        }
    } while (!__atomic_compare_exchange_n(&log->records, &index, index + 1, true, __ATOMIC_RELAXED,
                                          __ATOMIC_RELAXED));
    for (size_t i = 0; i < sizeof image->words / sizeof *image->words; i++) {
        if (i != SPLICEFUZZ_KIND_WORD) {
            __atomic_store_n(&images[index].words[i], image->words[i], __ATOMIC_RELAXED);
        }
    }
    /* A process that is killed before this leaves a record without a kind. */
    __atomic_store_n(&images[index].words[SPLICEFUZZ_KIND_WORD], image->words[SPLICEFUZZ_KIND_WORD],
                     __ATOMIC_RELEASE);
    recorder->earlier[index] = site->last;
    site->last = (uint16_t)index;
    site->count++;
}

/**
 * @brief Records a comparison, unless somebody else is recording.
 * @param[in,out] log    The log.
 * @param[in]     caller Where the call returns to. The address before it is in
 *                       the instruction that called, and is the one of the site.
 * @param[in]     most   Most records of the site.
 * @param[in,out] image  The record, without its place.
 */
static SPLICEFUZZ_PLAIN void splicefuzz_record(struct splicefuzz_log_header *log, const void *caller,
                                               size_t most, union splicefuzz_image *image) {
    struct splicefuzz_recorder *recorder = &splicefuzz_recorder;
    if (__atomic_test_and_set(&recorder->busy, __ATOMIC_ACQUIRE)) {
        splicefuzz_count(&log->contended, 1);
        return;
    }
    splicefuzz_insert(log, most, image, (uintptr_t)caller - 1);
    __atomic_clear(&recorder->busy, __ATOMIC_RELEASE);
}

/**
 * @brief Writes a number as the program has it in its memory.
 * @param[in]  value The number.
 * @param[out] bytes Where it goes.
 * @param[in]  width How many bytes it has.
 */
static SPLICEFUZZ_PLAIN void splicefuzz_put(uint64_t value, uint8_t *bytes, uint8_t width) {
    for (uint8_t i = 0; i < width; i++) {
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
        bytes[i] = (uint8_t)(value >> (8U * i));
#else
        bytes[i] = (uint8_t)(value >> (8U * (width - 1U - i)));
#endif
    }
}

/**
 * @brief Describes two numbers.
 * @param[out] image    The record.
 * @param[in]  width    How many bytes they have.
 * @param[in]  constant Whether the first one is a constant.
 * @param[in]  first    The first one.
 * @param[in]  second   The second one.
 */
static SPLICEFUZZ_PLAIN void splicefuzz_describe_numbers(union splicefuzz_image *image,
                                                         uint8_t width, bool constant,
                                                         uint64_t first, uint64_t second) {
    struct splicefuzz_record *record = &image->record;
    record->kind = SPLICEFUZZ_RECORD_INTEGER;
    record->width = width;
    record->flags = constant ? SPLICEFUZZ_RECORD_FLAG_CONSTANT : 0;
    record->first_len = width;
    record->second_len = width;
    splicefuzz_put(first, record->first, width);
    splicefuzz_put(second, record->second, width);
}

/**
 * @brief Records two numbers.
 * @param[in,out] log      The log.
 * @param[in]     caller   Where the call returns to.
 * @param[in]     width    How many bytes they have.
 * @param[in]     constant Whether the first one is a constant.
 * @param[in]     first    The first one.
 * @param[in]     second   The second one.
 */
static SPLICEFUZZ_PLAIN __attribute__((noinline)) void
splicefuzz_record_numbers(struct splicefuzz_log_header *log, const void *caller, uint8_t width,
                          bool constant, uint64_t first, uint64_t second) {
    union splicefuzz_image image = {.words = {0}};
    splicefuzz_describe_numbers(&image, width, constant, first, second);
    splicefuzz_record(log, caller, SPLICEFUZZ_LOG_SITE_RECORDS, &image);
}

/** @brief Defines a callback for numbers of one size. */
#define SPLICEFUZZ_COMPARE(name, type, constant)                                                   \
    SPLICEFUZZ_PLAIN void name(type first, type second) {                                          \
        struct splicefuzz_log_header *log = splicefuzz_recording();                                \
        if (SPLICEFUZZ_SELDOM(log)) {                                                              \
            splicefuzz_record_numbers(log, __builtin_return_address(0), sizeof(type), constant,    \
                                      first, second);                                              \
        }                                                                                          \
    }

SPLICEFUZZ_COMPARE(__sanitizer_cov_trace_cmp1, uint8_t, false)
SPLICEFUZZ_COMPARE(__sanitizer_cov_trace_cmp2, uint16_t, false)
SPLICEFUZZ_COMPARE(__sanitizer_cov_trace_cmp4, uint32_t, false)
SPLICEFUZZ_COMPARE(__sanitizer_cov_trace_cmp8, uint64_t, false)
SPLICEFUZZ_COMPARE(__sanitizer_cov_trace_const_cmp1, uint8_t, true)
SPLICEFUZZ_COMPARE(__sanitizer_cov_trace_const_cmp2, uint16_t, true)
SPLICEFUZZ_COMPARE(__sanitizer_cov_trace_const_cmp4, uint32_t, true)
SPLICEFUZZ_COMPARE(__sanitizer_cov_trace_const_cmp8, uint64_t, true)

/**
 * @brief Records the cases of a switch.
 * @param[in,out] log    The log.
 * @param[in]     caller Where the call returns to.
 * @param[in]     value  The value.
 * @param[in]     cases  How many cases there are, the bits of the value, and the
 *                       cases.
 */
static SPLICEFUZZ_PLAIN __attribute__((noinline)) void
splicefuzz_record_switch(struct splicefuzz_log_header *log, const void *caller, uint64_t value,
                         const uint64_t *cases) {
    uint64_t count = cases[0];
    uint64_t bits = cases[1];
    uint8_t width = 8;
    if (bits <= 8) {
        width = 1;
    } else if (bits <= 16) {
        width = 2;
    } else if (bits <= 32) {
        width = 4;
    }
    uint64_t kept = count < SPLICEFUZZ_LOG_SWITCH_RECORDS ? count : SPLICEFUZZ_LOG_SWITCH_RECORDS;
    for (uint64_t i = 0; i < kept; i++) {
        union splicefuzz_image image = {.words = {0}};
        splicefuzz_describe_numbers(&image, width, true, cases[2 + i], value);
        image.record.kind = SPLICEFUZZ_RECORD_CASE;
        splicefuzz_record(log, caller, SPLICEFUZZ_LOG_SWITCH_RECORDS, &image);
    }
    if (count > kept) {
        splicefuzz_count(&log->full_site, count - kept);
    }
}

/* NOLINTNEXTLINE(readability-non-const-parameter) */
SPLICEFUZZ_PLAIN void __sanitizer_cov_trace_switch(uint64_t value, uint64_t *cases) {
    struct splicefuzz_log_header *log = splicefuzz_recording();
    if (SPLICEFUZZ_SELDOM(log)) {
        splicefuzz_record_switch(log, __builtin_return_address(0), value, cases);
    }
}

/**
 * @brief Copies memory of this process that may not be there.
 * @details Only the kernel can try without ending the process.
 * @param[out] bytes Where it goes.
 * @param[in]  from  Where it is.
 * @param[in]  size  How much is wanted.
 * @return How much there was. Nothing, if the system does not allow it.
 */
static SPLICEFUZZ_PLAIN size_t splicefuzz_try_copy(uint8_t *bytes, const uint8_t *from, size_t size) {
    int saved = errno;
    struct iovec here = {.iov_base = bytes, .iov_len = size};
    /* The kernel only reads it. The type has no const. */
    struct iovec there = {.iov_base = (void *)from, .iov_len = size};
    long count = syscall(SYS_process_vm_readv, getpid(), &here, 1L, &there, 1L, 0L);
    errno = saved;
    return count > 0 ? (size_t)count : 0;
}

/**
 * @brief Copies the start of an operand.
 * @details The function that compared does not have to look at what comes after
 *          the first difference, and a program can count on it. So a page that it
 *          may not have touched is only read through the kernel.
 * @param[out] bytes Where it goes. What is not used stays as it is.
 * @param[in]  size  Most bytes that are wanted.
 * @param[in]  from  The operand.
 * @param[in]  sure  How many of them the function has read. At least one.
 * @param[in]  text  Whether it ends at a zero.
 * @param[out] whole Set if the zero was found.
 * @return How many were copied, without the zero.
 */
/* A program that compares more than a block has is not wrong until it reads it. */
__attribute__((no_sanitize("address"))) static SPLICEFUZZ_PLAIN size_t
splicefuzz_copy_operand(uint8_t *bytes, size_t size, const uint8_t *from, size_t sure, bool text,
                        bool *whole) {
    size_t length = 0;
    while (length < size) {
        if (length >= sure && (uintptr_t)(from + length) % SPLICEFUZZ_PAGE == 0) {
            size_t end = length + splicefuzz_try_copy(bytes + length, from + length, size - length);
            size_t kept = length;
            while (kept < end && !(text && bytes[kept] == 0)) {
                kept++;
            }
            *whole = kept < end;
            for (size_t i = kept; i < end; i++) {
                bytes[i] = 0;
            }
            return kept;
        }
        if (text && from[length] == 0) {
            *whole = true;
            break;
        }
        bytes[length] = from[length];
        length++;
    }
    return length;
}

/**
 * @brief Records two blocks of memory or two strings, which were compared.
 * @param[in,out] log    The log.
 * @param[in]     caller Where the call returns to.
 * @param[in]     flags  SPLICEFUZZ_RECORD_FLAG_IGNORES_CASE, or nothing.
 * @param[in]     text   Whether they end at a zero.
 * @param[in]     first  The first one.
 * @param[in]     second The second one.
 * @param[in]     limit  Most bytes that count. With zero there is no comparison.
 */
__attribute__((no_sanitize("address"))) static SPLICEFUZZ_PLAIN __attribute__((noinline)) void
splicefuzz_record_bytes(struct splicefuzz_log_header *log, const void *caller, uint8_t flags,
                        bool text, const uint8_t *first, const uint8_t *second, uint64_t limit) {
    if (limit == 0) {
        return;
    }
    /* One more than fits says whether a string goes on. */
    uint8_t copies[2][SPLICEFUZZ_RECORD_OPERAND_LEN + 1];
    size_t size = limit < sizeof copies[0] ? (size_t)limit : sizeof copies[0];
    size_t sure = 0;
    while (sure + 1 < size && first[sure] == second[sure] && !(text && first[sure] == 0)) {
        sure++;
    }
    sure++;
    union splicefuzz_image image = {.words = {0}};
    struct splicefuzz_record *record = &image.record;
    const uint8_t *operands[] = {first, second};
    uint8_t *fields[] = {record->first, record->second};
    uint8_t *lengths[] = {&record->first_len, &record->second_len};
    const uint8_t cuts[] = {SPLICEFUZZ_RECORD_FLAG_FIRST_CUT, SPLICEFUZZ_RECORD_FLAG_SECOND_CUT};
    for (size_t side = 0; side < 2; side++) {
        bool whole = false;
        size_t length =
            splicefuzz_copy_operand(copies[side], size, operands[side], sure, text, &whole);
        if (length > SPLICEFUZZ_RECORD_OPERAND_LEN) {
            length = SPLICEFUZZ_RECORD_OPERAND_LEN;
            flags |= cuts[side];
        } else if (!whole && length < limit) {
            flags |= cuts[side];
        }
        for (size_t i = 0; i < length; i++) {
            fields[side][i] = copies[side][i];
        }
        *lengths[side] = (uint8_t)length;
    }
    record->kind = text ? SPLICEFUZZ_RECORD_TEXT : SPLICEFUZZ_RECORD_MEMORY;
    record->flags = flags;
    record->length = limit;
    splicefuzz_record(log, caller, SPLICEFUZZ_LOG_SITE_RECORDS, &image);
}

/** @brief Records what a function of the C library has just compared. It comes
 *         after the function, so that a wrong pointer ends the program there. */
#define SPLICEFUZZ_RECORD_CALL(flags, text, limit)                                                 \
    do {                                                                                           \
        struct splicefuzz_log_header *log = splicefuzz_recording();                                \
        if (SPLICEFUZZ_SELDOM(log)) {                                                              \
            splicefuzz_record_bytes(log, __builtin_return_address(0), flags, text,                 \
                                    (const uint8_t *)first, (const uint8_t *)second, limit);       \
        }                                                                                          \
    } while (false)

SPLICEFUZZ_PLAIN int __wrap_memcmp(const void *first, const void *second, size_t size) {
    int result = __real_memcmp(first, second, size);
    SPLICEFUZZ_RECORD_CALL(0, false, size);
    return result;
}

SPLICEFUZZ_PLAIN int __wrap_bcmp(const void *first, const void *second, size_t size) {
    int result = __real_bcmp(first, second, size);
    SPLICEFUZZ_RECORD_CALL(0, false, size);
    return result;
}

SPLICEFUZZ_PLAIN int __wrap_strcmp(const char *first, const char *second) {
    int result = __real_strcmp(first, second);
    SPLICEFUZZ_RECORD_CALL(0, true, SPLICEFUZZ_RECORD_NO_LIMIT);
    return result;
}

SPLICEFUZZ_PLAIN int __wrap_strncmp(const char *first, const char *second, size_t size) {
    int result = __real_strncmp(first, second, size);
    SPLICEFUZZ_RECORD_CALL(0, true, size);
    return result;
}

SPLICEFUZZ_PLAIN int __wrap_strcasecmp(const char *first, const char *second) {
    int result = __real_strcasecmp(first, second);
    SPLICEFUZZ_RECORD_CALL(SPLICEFUZZ_RECORD_FLAG_IGNORES_CASE, true, SPLICEFUZZ_RECORD_NO_LIMIT);
    return result;
}

SPLICEFUZZ_PLAIN int __wrap_strncasecmp(const char *first, const char *second, size_t size) {
    int result = __real_strncasecmp(first, second, size);
    SPLICEFUZZ_RECORD_CALL(SPLICEFUZZ_RECORD_FLAG_IGNORES_CASE, true, size);
    return result;
}
