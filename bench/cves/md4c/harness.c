/*
 * @file harness.c
 * @brief Harness for the HTML renderer of MD4C 0.2.5.
 * @details The input has the layout that the harness of the project has today:
 *          the flags of the parser, the flags of the renderer, and the text.
 *          That one calls a function that this version does not have.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.4.0
 * @copyright Apache-2.0
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "render_html.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

/**
 * @brief Takes a piece of the output and does nothing with it.
 *
 * @param[in] text The piece.
 * @param[in] size Its length.
 * @param[in] context Not used.
 */
static void discard(const MD_CHAR *text, MD_SIZE size, void *context)
{
    (void)text;
    (void)size;
    (void)context;
}

/**
 * @brief Renders the input as HTML.
 *
 * @param[in] data The input.
 * @param[in] size Its length.
 *
 * @return 0.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    unsigned flags[2];
    if (size < sizeof flags) {
        return 0;
    }
    memcpy(flags, data, sizeof flags);
    /* The debug flag only prints. */
    md_render_html((const MD_CHAR *)data + sizeof flags, (MD_SIZE)(size - sizeof flags), discard,
                   NULL, flags[0], flags[1] & ~(unsigned)MD_RENDER_FLAG_DEBUG);
    return 0;
}
