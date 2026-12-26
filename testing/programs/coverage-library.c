/*
 * @file coverage-library.c
 * @brief A shared library with a branch, and with a constructor that is instrumented too.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

extern int library_calls;
extern int library_branch(int number);

int library_calls;

/* It runs before the runtime of the program has fixed the map. */
__attribute__((constructor)) static void prepare(void) {
    library_calls = 100;
}

int library_branch(int number) {
    library_calls++;
    if (number > 5) {
        return number * 2;
    }
    return number - 1;
}
