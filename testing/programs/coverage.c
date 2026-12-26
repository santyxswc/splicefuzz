/*
 * @file coverage.c
 * @brief Takes another path for each first byte of its standard input, and says so.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile unsigned visits;

/* Its first edge is hit once for each call, so the tests can look for a count. */
__attribute__((noinline)) static void visit(void) {
    visits = visits + 1;
}

/* Only the child of 'f' gets here. */
__attribute__((noinline)) static void visit_in_child(void) {
    visits = visits + 1;
}

static void *visit_often(void *unused) {
    for (int i = 0; i < 100000; i++) {
        visit();
    }
    return unused;
}

int main(void) {
    /* Not through stdio: some of the paths below never flush it. */
    (void)!write(STDOUT_FILENO, "main\n", 5);
    unsigned char input[64] = {0};
    if (read(STDIN_FILENO, input, sizeof input) < 0) {
        return 99;
    }
    switch (input[0]) {
    case 'a':
        (void)!write(STDOUT_FILENO, "a\n", 2);
        return 1;
    case 'b':
        (void)!write(STDOUT_FILENO, "b\n", 2);
        return 2;
    case 'l': /* A loop of as many rounds as the next byte says. */
        for (int i = 0; i < input[1]; i++) {
            visit();
        }
        return 0;
    case 's': /* More rounds than a byte can count. */
        for (int i = 0; i < 1000; i++) {
            visit();
        }
        return 0;
    case 'c':
        visit();
        raise(SIGSEGV);
        return 98;
    case 'e':
        visit();
        _exit(3);
    case 'h':
        visit();
        for (;;) {
            pause();
        }
    case 't': {
        pthread_t threads[4];
        for (int i = 0; i < 4; i++) {
            if (pthread_create(&threads[i], NULL, visit_often, NULL) != 0) {
                return 97;
            }
        }
        for (int i = 0; i < 4; i++) {
            pthread_join(threads[i], NULL);
        }
        return 0;
    }
    case 'f': {
        pid_t child = fork();
        if (child == 0) {
            visit_in_child();
            _exit(0);
        }
        waitpid(child, NULL, 0);
        visit();
        return 0;
    }
    case 'v': { /* What a program that this one executes would find. */
        const char *map = getenv("SPLICEFUZZ_MAP_FD");
        const char *table = getenv("SPLICEFUZZ_TABLE_FD");
        printf("[%s] [%s] %d\n", map != NULL ? map : "", table != NULL ? table : "",
               dup(STDIN_FILENO));
        return 0;
    }
    case 'o': { /* One byte past the end of a block, if the input has 16 more. */
        char *block = malloc(16);
        if (block == NULL) {
            return 96;
        }
        size_t length = strnlen((char *)input + 1, 17);
        memcpy(block, input + 1, length);
        fwrite(block, 1, 16, stdout);
        free(block);
        return 0;
    }
    case 'u': { /* A signed overflow, if the next byte is not zero. */
        int large = 0x7fffffff;
        large += input[1];
        printf("%d\n", large);
        return 0;
    }
    default:
        return 0;
    }
}
