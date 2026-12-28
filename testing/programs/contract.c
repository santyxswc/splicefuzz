/*
 * @file contract.c
 * @brief Does what the first bytes of its input say, for the tests that every
 *        executor passes.
 * @details The input is the file in the second argument, or standard input. The
 *          first argument is not used: it marks the process, and its
 *          descendants, for whoever looks for them.
 *
 *          Input       Behaviour
 *          (empty)     The same as C
 *          C...        Write the length and a hash of the whole input, and exit
 *                      with a code computed from both
 *          E<code>     Exit with that code
 *          S<signal>   End by that signal
 *          A           Call abort
 *          P           Write through a bad pointer
 *          H           Write "ready" and never end
 *          T           The same, ignoring SIGTERM
 *          W...        Write the rest of the input and exit with 0
 *          R...        Write the rest of the input and call abort
 *          F           Write to a file until a write fails, or 4 MiB, and exit with 0
 *          M...        Try to change the input and exit with 0
 *          D<how><end> Leave a child, plain (p) or in its own session (s), write
 *                      "ready", and exit with 0 (e), abort (c) or hang (h)
 *
 *          Everything is written to standard error. Any other input exits with
 *          97. The codes from 90 to 96 mean that the program could not do its
 *          part. The same table is in testing/contract/src/table.rs, with what
 *          an executor has to say about each row.
 *
 *          With HARNESS it is a harness for libFuzzer that does the same. The
 *          function returns for an input that ends with 0, so the process goes on.
 *          Only a process that leaves a child exits, because then nobody has to
 *          look for the child of a process that is alive.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

enum { UNKNOWN = 97, TOO_LONG = 96, NO_INPUT = 95, NO_CHILD = 94, NO_FILE = 93 };

/* The battery counts on this size to know how much of a long text is kept. */
enum { BLOCK = 4096 };

/* Pages that are not used cost nothing. */
static unsigned char input[1 << 24];

/**
 * @brief Writes to standard error, whatever happens to it.
 * @param[in] bytes  What to write.
 * @param[in] length How much.
 */
static void report(const unsigned char *bytes, size_t length) {
    while (length > 0) {
        ssize_t count = write(STDERR_FILENO, bytes, length < BLOCK ? length : BLOCK);
        if (count <= 0) {
            return;
        }
        bytes += count;
        length -= (size_t)count;
    }
}

/**
 * @brief Writes the length and the FNV-1a hash of the input.
 * @param[in] length Length of the input.
 * @return Both of them folded to an exit code.
 */
static int checksum(size_t length) {
    uint32_t hash = 2166136261u;
    for (size_t i = 0; i < length; i++) {
        hash = (hash ^ input[i]) * 16777619u;
    }
    dprintf(STDERR_FILENO, "%zu %08x\n", length, hash);
    uint32_t mixed = hash ^ (uint32_t)length;
    return (int)((mixed ^ mixed >> 8 ^ mixed >> 16 ^ mixed >> 24) & 0xff);
}

/**
 * @brief Ends by a signal, whatever the parent did about it.
 * @param[in] number Number of the signal.
 * @return UNKNOWN, if the signal does not end a process.
 */
static int end_by(int number) {
    sigset_t set;
    signal(number, SIG_DFL);
    sigemptyset(&set);
    sigaddset(&set, number);
    sigprocmask(SIG_UNBLOCK, &set, NULL);
    raise(number);
    return UNKNOWN;
}

/**
 * @brief Says that everything is prepared, and never returns.
 */
static _Noreturn void hang(void) {
    report((const unsigned char *)"ready\n", 6);
    for (;;) {
        pause();
    }
}

/**
 * @brief Tries to change the input through its file.
 * @param[in] path Path of the file.
 * @note An executor can refuse all of it or let it happen to a copy. The verdict
 *       has to be the same, so the results are not looked at.
 */
static void tamper(const char *path) {
    int file = open(path, O_RDWR);
    if (file < 0) {
        return;
    }
    unsigned char *map = mmap(NULL, 1, PROT_READ | PROT_WRITE, MAP_SHARED, file, 0);
    if (map != MAP_FAILED) {
        map[0] = 'x';
    }
    (void)!pwrite(file, "xx", 2, 0);
    (void)!ftruncate(file, 1);
}

/**
 * @brief Leaves a child that never ends.
 * @param[in] session Whether the child starts a session, and with it leaves the
 *                    process group.
 * @note When it returns, the child is where it has to be.
 */
static void leave_child(int session) {
    int ready[2];
    char byte;
    if (pipe(ready) != 0) {
        _exit(NO_CHILD);
    }
    pid_t child = fork();
    if (child < 0) {
        _exit(NO_CHILD);
    }
    if (child == 0) {
        if (session && setsid() < 0) {
            _exit(NO_CHILD);
        }
        (void)!write(ready[1], "x", 1);
        for (;;) {
            pause();
        }
    }
    close(ready[1]);
    if (read(ready[0], &byte, 1) != 1) {
        _exit(NO_CHILD);
    }
}

/**
 * @brief Leaves a child and ends as the input says.
 * @param[in] how 'p' or 's'.
 * @param[in] end 'e', 'c' or 'h'.
 * @return The exit code.
 */
static int descend(unsigned char how, unsigned char end) {
    if ((how != 'p' && how != 's') || (end != 'e' && end != 'c' && end != 'h')) {
        return UNKNOWN;
    }
    leave_child(how == 's');
    if (end == 'h') {
        hang();
    }
    report((const unsigned char *)"ready\n", 6);
    if (end == 'c') {
        abort();
    }
    return 0;
}

/**
 * @brief Writes to a file in memory until a write fails, or 4 MiB.
 * @return The exit code.
 */
static int fill(void) {
    int file = memfd_create("contract", MFD_CLOEXEC);
    if (file < 0) {
        return NO_FILE;
    }
    for (int blocks = 0; blocks < 1024 && write(file, input, BLOCK) > 0; blocks++) {
    }
    close(file);
    return 0;
}

/**
 * @brief Does what the input says.
 * @param[in] length Length of the input.
 * @param[in] path   Path of its file.
 * @return The exit code.
 */
static int behave(size_t length, const char *path) {
    if (length == 0) {
        return checksum(length);
    }
    switch (input[0]) {
    case 'C':
        return checksum(length);
    case 'E':
        return length == 2 ? input[1] : UNKNOWN;
    case 'S':
        return length == 2 ? end_by(input[1]) : UNKNOWN;
    case 'A':
        abort();
    case 'P': {
        int *volatile address = (int *)8;
        *address = 1;
        return UNKNOWN;
    }
    case 'T':
        signal(SIGTERM, SIG_IGN);
        hang();
    case 'H':
        hang();
    case 'W':
        report(input + 1, length - 1);
        return 0;
    case 'R':
        report(input + 1, length - 1);
        abort();
    case 'F':
        return length == 1 ? fill() : UNKNOWN;
    case 'M':
        tamper(path);
        return 0;
    case 'D':
        return length == 3 ? descend(input[1], input[2]) : UNKNOWN;
    default:
        return UNKNOWN;
    }
}

#ifdef HARNESS

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size >= sizeof input) {
        _exit(TOO_LONG);
    }
    memcpy(input, data, size);
    if (size > 0 && input[0] == 'M') {
        /* There is no file with it, only the bytes that were given. */
        memset((void *)(uintptr_t)data, 'x', size);
        return 0;
    }
    int code = behave(size, "/proc/self/fd/0");
    if (code != 0 || (size > 0 && input[0] == 'D')) {
        exit(code);
    }
    return 0;
}

#else

/**
 * @brief Reads the whole input.
 * @param[in] file Descriptor of the input.
 * @return Its length.
 */
static size_t read_input(int file) {
    size_t length = 0;
    ssize_t count;
    while ((count = read(file, input + length, sizeof input - length)) > 0) {
        length += (size_t)count;
    }
    if (count < 0) {
        _exit(NO_INPUT);
    }
    if (length == sizeof input) {
        _exit(TOO_LONG);
    }
    return length;
}

int main(int argc, char **argv) {
    const char *path = argc > 2 ? argv[2] : "/proc/self/fd/0";
    int file = argc > 2 ? open(path, O_RDONLY) : STDIN_FILENO;
    if (file < 0) {
        return NO_INPUT;
    }
    return behave(read_input(file), path);
}

#endif
