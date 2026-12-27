/*
 * @file compare.c
 * @brief Compares in every way that the comparison log knows, as the first byte of
 *        its input says.
 * @details The rest of the input is not used, except where it is said. It exits with 0
 *          if every comparison had the right result, and with 1 if not. A program that
 *          was not built with `splicefuzz cc --cmp` does the same.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.6.0
 * @copyright Apache-2.0
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dlfcn.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef ALONE
extern int library_compares(const char *text, int number);
#endif

/* The optimizer knows nothing about what is in them. */
static volatile uint64_t number;
static volatile int zero;
static volatile int sink;
static char left[64];
static char right[64];

#define APART __attribute__((noinline))

/* Nobody asked for this one, whatever the input is. */
__attribute__((constructor)) static void before_main(void) {
    strcpy(left, "before-main");
    sink = strcmp(left, "never-in-a-log");
}

/* Both sides are variables, and then one is a constant. */
#define NUMBERS(type, constant)                                                                    \
    do {                                                                                           \
        volatile type first = (type)number;                                                        \
        volatile type second = (type)(number + 1);                                                 \
        type one = first;                                                                          \
        type two = second;                                                                         \
        failed |= one == two;                                                                      \
        failed |= one == (type)(constant);                                                         \
    } while (0)

APART static int numbers(void) {
    int failed = 0;
    number = UINT64_C(0x1122334455667788);
    NUMBERS(uint8_t, 0x42);
    NUMBERS(uint16_t, 0x4243);
    NUMBERS(uint32_t, 0x42434445);
    NUMBERS(uint64_t, UINT64_C(0x4243444546474849));
    return failed;
}

APART static int choose(int value) {
    switch (value) {
    case 1000:
        return 5;
    case -7:
        return 6;
    case 70000:
        return 9;
    default:
        return 0;
    }
}

#define CASE(n)                                                                                    \
    case (n) * 1000 + 17:                                                                          \
        return (n) ^ 5;
#define CASES(n)                                                                                   \
    CASE(n) CASE(n + 1) CASE(n + 2) CASE(n + 3) CASE(n + 4) CASE(n + 5) CASE(n + 6) CASE(n + 7)    \
    CASE(n + 8) CASE(n + 9)

/* A hundred cases. */
APART static int choose_of_many(int value) {
    switch (value) {
        CASES(0)
        CASES(10)
        CASES(20)
        CASES(30)
        CASES(40)
        CASES(50)
        CASES(60)
        CASES(70)
        CASES(80)
        CASES(90)
    default:
        return -1;
    }
}

static int sign(int value) {
    return (value > 0) - (value < 0);
}

APART static int bytes(void) {
    int failed = 0;
    memcpy(left, "ab\0cd", 5);
    memcpy(right, "ab\0cX", 5);
    failed |= sign(memcmp(left, right, 5)) != 1;
    failed |= memcmp(left, right, 0) != 0;
    failed |= bcmp(left, right, 4) != 0;
    strcpy(left, "Content-Length");
    failed |= sign(strcmp(left, "Host")) != -1;
    failed |= strncmp(left, "Content-Type", 8) != 0;
    failed |= strcasecmp(left, "content-length") != 0;
    failed |= sign(strncasecmp(left, "CONTEXT", 7)) != -1;
    memset(left, 'x', 63);
    memset(right, 'x', 63);
    right[40] = 'y';
    failed |= sign(memcmp(left, right, 63)) != -1;
    failed |= sign(strcmp(left, right)) != -1;
    return failed;
}

/* The strings differ before the memory ends, so it is right not to have a zero. */
APART static int edge(void) {
    long page = sysconf(_SC_PAGESIZE);
    char *pages =
        (char *)mmap(NULL, 2 * (size_t)page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (pages == MAP_FAILED || mprotect(pages + page, (size_t)page, PROT_NONE) != 0) {
        return 1;
    }
    char *last = pages + page - 4;
    memcpy(last, "abcd", 4);
    int failed = sign(strncmp(last, "abXdefgh", 100)) != 1;
    /* And here the zero is the last byte. */
    memcpy(last, "abc", 4);
    failed |= sign(strncmp(last, "abX", 100)) != 1;
    munmap(pages, 2 * (size_t)page);
    return failed;
}

APART static int one_place(int value) {
    snprintf(left, sizeof left, "value-%d", value);
    return strcmp(left, "one-place");
}

enum { THREADS = 4, TURNS = 5000 };

static void *compare_often(void *name) {
    char text[32];
    int equal = 0;
    for (int i = 0; i < TURNS; i++) {
        snprintf(text, sizeof text, "%s-%d", (const char *)name, i % 3);
        equal += strcmp(text, "thread") == 0;
    }
    return equal == 0 ? NULL : name;
}

APART static int threads(void) {
    static char names[THREADS][2] = {"a", "b", "c", "d"};
    pthread_t threads[THREADS];
    int failed = 0;
    for (int i = 0; i < THREADS; i++) {
        if (pthread_create(&threads[i], NULL, compare_often, names[i]) != 0) {
            abort();
        }
    }
    for (int i = 0; i < THREADS; i++) {
        void *result;
        failed |= pthread_join(threads[i], &result) != 0 || result != NULL;
    }
    return failed;
}

static volatile sig_atomic_t handled;

static void handler(int signal) {
    static char text[] = "handler";
    (void)signal;
    sink = strcmp(text, "in-a-handler");
    handled++;
}

/* The signal comes in the middle of a comparison sooner or later. */
APART static int interrupted(void) {
    struct itimerval often = {{0, 50}, {0, 50}};
    struct itimerval never = {{0, 0}, {0, 0}};
    signal(SIGALRM, handler);
    handled = 0;
    if (setitimer(ITIMER_REAL, &often, NULL) != 0) {
        return 1;
    }
    int failed = 0;
    while (handled < 200) {
        failed |= one_place(1) == 0;
    }
    return failed | (setitimer(ITIMER_REAL, &never, NULL) != 0);
}

APART static int in_a_child(void) {
    int status = 1;
    pid_t child = fork();
    if (child == 0) {
        _exit(strcmp(left, "in-the-child") == 0);
    }
    if (child < 0 || waitpid(child, &status, 0) != child) {
        return 1;
    }
    return status != 0 || strcmp(left, "in-the-parent") == 0;
}

#ifndef STATIC
/* The path of the library is the rest of the input. */
APART static int late(const char *path) {
    void *library = dlopen(path, RTLD_NOW);
    if (library == NULL) {
        return 1;
    }
    int (*compares)(const char *, int) = (int (*)(const char *, int))dlsym(library, "library_compares");
    return compares == NULL || compares("late", 5) != 3;
}
#endif

static int behave(const char *input) {
    int failed = 0;
    switch (input[0]) {
    case 'n':
        return numbers();
    case 's':
        return choose(zero - 8) != 0;
    case 'S':
        return choose_of_many(zero + 5) != -1;
    case 'b':
        return bytes();
    case 'e':
        return edge();
    case 'v':
        for (int i = 0; i < 100; i++) {
            failed |= one_place(i) == 0;
        }
        return failed;
    case 't':
        return threads();
    case 'i':
        return interrupted();
    case 'c':
        return in_a_child();
#ifndef STATIC
    case 'd':
        return late(input + 1);
#endif
    case 'x':
        strcpy(left, "before-the-crash");
        sink = strcmp(left, "crash");
        abort();
#ifndef ALONE
    case 'l':
        return library_compares("text", zero + 7) != 3;
#endif
    default:
        return 0;
    }
}

static char text[4096];

#ifdef HARNESS

int LLVMFuzzerInitialize(int *argc, char ***argv);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc;
    (void)argv;
    sink = strcmp(left, "never-in-a-log-either");
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size >= sizeof text) {
        return 0;
    }
    memcpy(text, data, size);
    text[size] = 0;
    if (behave(text) != 0) {
        exit(1);
    }
    return 0;
}

#else

int main(void) {
    ssize_t size = read(STDIN_FILENO, text, sizeof text - 1);
    return size < 0 ? 1 : behave(text);
}

#endif
