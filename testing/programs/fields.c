/*
 * @file fields.c
 * @brief A harness that reads a record with a field of each kind that the comparison log
 *        knows, one after the other.
 * @details What it compares depends only on the input. A record with every field right
 *          ends with SIGABRT.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.6.0
 * @copyright Apache-2.0
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static volatile unsigned sink;

/* The number that some bytes are in a file, with the most significant one first. */
static uint32_t number(const uint8_t *bytes, size_t size) {
    uint32_t value = 0;
    for (size_t i = 0; i < size; i++) {
        value = value << 8 | bytes[i];
    }
    return value;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char name[9] = {0};
    if (size < 20) {
        return 0;
    }
    if (number(data, 4) != 0x91a2b3c4U) {
        return 0;
    }
    sink++;
    switch (number(data + 4, 2)) {
    case 0x4d5e:
        sink += 2;
        return 0;
    case 0x7a8b:
        break;
    default:
        return 0;
    }
    memcpy(name, data + 6, 8);
    if (strcmp(name, "header") != 0) {
        return 0;
    }
    sink++;
    if (memcmp(data + 14, "\x1b" "[31m", 5) != 0) {
        return 0;
    }
    if (data[19] == 0x6b) {
        abort();
    }
    return 0;
}
