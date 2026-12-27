/*
 * @file harness.c
 * @brief Harness for cJSON_Minify.
 * @details The harness that the project has today only calls it with a text that
 *          was parsed before, and a text with the bug does not parse.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.4.0
 * @copyright Apache-2.0
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "cJSON.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

/**
 * @brief Removes the blanks and comments of the input, as a string.
 *
 * @param[in] data The input.
 * @param[in] size Its length.
 *
 * @return 0.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char *text = malloc(size + 1);
    if (text == NULL) {
        return 0;
    }
    if (size > 0) {
        memcpy(text, data, size);
    }
    text[size] = '\0';
    cJSON_Minify(text);
    free(text);
    return 0;
}
