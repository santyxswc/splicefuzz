/*
 * @file harness.c
 * @brief Harness for the compiler of regular expressions of Oniguruma 6.2.0.
 * @details The harnesses that the project has today use functions that this
 *          version does not have. As they do, this one takes the encoding from
 *          the input. The bug is only there with an encoding of one byte.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.4.0
 * @copyright Apache-2.0
 */

#include <stddef.h>
#include <stdint.h>

#include "oniguruma.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

/**
 * @brief Compiles the input as a regular expression and does not search.
 *
 * @param[in] data The encoding in the first byte, and the expression.
 * @param[in] size Its length.
 *
 * @return 0.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    regex_t *expression = NULL;
    OnigErrorInfo info;
    if (size < 1) {
        return 0;
    }
    OnigEncoding encoding = (data[0] & 1) ? ONIG_ENCODING_UTF8 : ONIG_ENCODING_ISO_8859_1;
    if (onig_new(&expression, data + 1, data + size, ONIG_OPTION_DEFAULT, encoding,
                 ONIG_SYNTAX_DEFAULT, &info) == ONIG_NORMAL) {
        onig_free(expression);
    }
    return 0;
}
