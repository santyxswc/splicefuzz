/*
 * @file coverage-late.c
 * @brief Loads the shared library in its argument when it is already running, and calls it.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

#include <dlfcn.h>
#include <stdio.h>

int main(int argc, char **argv) {
    void *library = argc > 1 ? dlopen(argv[1], RTLD_NOW) : NULL;
    if (library == NULL) {
        const char *error = dlerror();
        fprintf(stderr, "%s\n", error != NULL ? error : "no library");
        return 99;
    }
    int (*branch)(int) = (int (*)(int))dlsym(library, "library_branch");
    if (branch == NULL) {
        return 98;
    }
    int sum = 0;
    for (int i = 0; i < 10; i++) {
        sum += branch(i);
    }
    printf("%d\n", sum);
    return 0;
}
