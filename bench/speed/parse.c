/*
 * @file parse.c
 * @brief A harness with a little work: reads lines of the form `key=number`.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.4.0
 * @copyright Apache-2.0
 */

#include <stddef.h>
#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

/** @brief Where the result goes, so that the compiler keeps the work. */
static volatile uint32_t sink;

/**
 * @brief Reads a decimal number.
 *
 * @param[in] data The input.
 * @param[in] size Its length.
 * @param[in,out] at Position of the first digit; it is moved after the last.
 *
 * @return The number, modulo 2^32.
 */
static uint32_t number(const uint8_t *data, size_t size, size_t *at)
{
    uint32_t value = 0;
    while (*at < size && data[*at] >= '0' && data[*at] <= '9') {
        value = value * 10 + (uint32_t)(data[*at] - '0');
        (*at)++;
    }
    return value;
}

/**
 * @brief Adds up the numbers of the lines that have a key of letters. `#`
 *        starts a comment, and a line with anything else is skipped.
 *
 * @param[in] data The input.
 * @param[in] size Its length.
 *
 * @return 0.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    uint32_t total = 0;
    uint32_t hash = 0;
    size_t at = 0;
    while (at < size) {
        size_t start = at;
        while (at < size && ((data[at] >= 'a' && data[at] <= 'z') || data[at] == '_')) {
            hash = hash * 31 + data[at];
            at++;
        }
        if (at > start && at < size && data[at] == '=') {
            at++;
            if (at < size && data[at] == '-') {
                at++;
                total -= number(data, size, &at);
            } else {
                total += number(data, size, &at);
            }
        }
        while (at < size && data[at] != '\n') {
            at++;
        }
        at++;
    }
    sink = total ^ hash;
    return 0;
}
