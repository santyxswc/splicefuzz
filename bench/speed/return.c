/*
 * @file return.c
 * @brief A harness that returns at once: what is measured is the fuzzer.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.4.0
 * @copyright Apache-2.0
 */

#include <stddef.h>
#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

/**
 * @brief Does nothing with the input.
 *
 * @param[in] data The input.
 * @param[in] size Its length.
 *
 * @return 0.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    (void)data;
    (void)size;
    return 0;
}
