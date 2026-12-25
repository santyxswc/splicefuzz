/*
 * @file null-write.c
 * @brief Writes to the address zero.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

#include <stddef.h>

int main(void) {
    int *volatile address = NULL;
    *address = 1;
    return 0;
}
