/*
 * @file main.c
 * @brief Makes a program of a harness: one input from the standard input.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.4.0
 * @copyright Apache-2.0
 */

#include <stddef.h>
#include <stdint.h>
#include <unistd.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

/** @brief The input. What does not fit is not read. */
static uint8_t input[65536];

/**
 * @brief Reads the standard input to its end and gives it to the harness.
 *
 * @return What the harness returns, or 1 if the input cannot be read.
 */
int main(void)
{
    size_t size = 0;
    while (size < sizeof input) {
        ssize_t got = read(STDIN_FILENO, input + size, sizeof input - size);
        if (got < 0) {
            return 1;
        }
        if (got == 0) {
            break;
        }
        size += (size_t)got;
    }
    return LLVMFuzzerTestOneInput(input, size);
}
