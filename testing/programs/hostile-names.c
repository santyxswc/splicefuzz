/*
 * @file hostile-names.c
 * @brief Has a name in its debug information that would control a terminal.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

#include <stdlib.h>

/* The debug information joins this name to the directory of the compilation,
 * and testing/e2e/build.rs gives it one with control characters. */
#line 7 "evil.c"
__attribute__((noinline)) static int chosen(const char *text) {
    return atoi(text);
}

int main(int argc, char **argv) {
    return argc > 1 ? chosen(argv[1]) : 0;
}
