/*
 * @file compare-many.c
 * @brief Compares at more places than the comparison log has room for.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.6.0
 * @copyright Apache-2.0
 */

#include <string.h>

static volatile int sink;

#define PLACE sink = strcmp(left, "many-places");
#define PLACES_8 PLACE PLACE PLACE PLACE PLACE PLACE PLACE PLACE
#define PLACES_64 PLACES_8 PLACES_8 PLACES_8 PLACES_8 PLACES_8 PLACES_8 PLACES_8 PLACES_8
#define PLACES_512                                                                                 \
    PLACES_64 PLACES_64 PLACES_64 PLACES_64 PLACES_64 PLACES_64 PLACES_64 PLACES_64
#define PLACES_4096                                                                                \
    PLACES_512 PLACES_512 PLACES_512 PLACES_512 PLACES_512 PLACES_512 PLACES_512 PLACES_512

/* The same 4096 calls with each string. */
static void many_places(const char *left) {
    PLACES_4096
}

int main(void) {
    many_places("round-1");
    many_places("round-2");
    many_places("round-3");
    return 0;
}
