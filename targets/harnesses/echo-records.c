/*
 * @file echo-records.c
 * @brief A harness for libFuzzer with a read past the end of the input, which only
 *        AddressSanitizer sees.
 * @details The input is a list of records: a kind, a length and as many bytes as
 *          the length says. A record of the kind 'e' is answered with its own
 *          bytes.
 *
 *          The bug: the answer is made before the length is compared with what is
 *          left of the input. It is the mistake of CVE-2014-0160 (Heartbleed) in
 *          a few lines. The bytes that are read belong to somebody else, and
 *          without a sanitizer nothing happens.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.4.0
 * @copyright Apache-2.0
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

/* Where the answers go, so that the compiler keeps the copy. */
static volatile uint8_t sent;

/* Answers a record with its own bytes. */
static void answer(const uint8_t *value, size_t length) {
    uint8_t reply[UINT8_MAX];
    memcpy(reply, value, length);
    for (size_t i = 0; i < length; i++) {
        sent = reply[i];
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    size_t at = 0;
    while (size - at >= 2) {
        uint8_t kind = data[at];
        size_t length = data[at + 1];
        at += 2;
        if (kind == 'e') {
            answer(data + at, length);
        }
        /* Too late for the answer. */
        if (length > size - at) {
            return 0;
        }
        at += length;
    }
    return 0;
}
