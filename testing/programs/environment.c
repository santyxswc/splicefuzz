/*
 * @file environment.c
 * @brief Prints its environment to standard error, one variable per line.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

#include <stdio.h>

extern char **environ;

int main(void) {
    for (char **variable = environ; *variable != NULL; variable++) {
        fprintf(stderr, "%s\n", *variable);
    }
    return 0;
}
