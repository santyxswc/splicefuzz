/*
 * @file compare-library.c
 * @brief Compares inside a shared library.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.6.0
 * @copyright Apache-2.0
 */

#include <string.h>

int library_compares(const char *text, int number);

int library_compares(const char *text, int number) {
    if (strcmp(text, "library-text") == 0) {
        return 1;
    }
    return number == 0x11223344 ? 2 : 3;
}
