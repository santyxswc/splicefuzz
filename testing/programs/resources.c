/*
 * @file resources.c
 * @brief Uses too much of something, as the first byte of its input says.
 * @details The input is standard input. The first argument is the file that is
 *          written. Without it, the file is in memory and has no name.
 *
 *          First byte  Behaviour
 *          i           Ignore SIGXFSZ, and then the same as w
 *          m           Ask for a terabyte. Exit with 4 if there is none
 *          s           Raise SIGXFSZ
 *          !           Call abort
 *          w           Write to the file until a write fails
 *
 *          Every other byte whose last digit in hexadecimal is 7 does what w does,
 *          so that a campaign finds one soon. Anything else exits with 0.
 *
 *          The program never writes more than TOTAL bytes, also if nobody stops it.
 *          It exits with 0 then, and with 3 if a write failed because of the size.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

enum { BLOCK = 65536, TOTAL = 8 << 20 };

/**
 * @brief Writes until it cannot, or until TOTAL.
 * @param[in] path The file, or NULL for one in memory.
 * @return The exit code.
 */
static int fill(const char *path) {
    static const char block[BLOCK];
    int file = path != NULL ? open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600)
                            : memfd_create("resources", 0);
    if (file < 0) {
        return 90;
    }
    for (size_t written = 0; written < TOTAL;) {
        ssize_t count = write(file, block, BLOCK);
        if (count < 0) {
            fprintf(stderr, "%s\n", errno == EFBIG ? "EFBIG" : "another error");
            return errno == EFBIG ? 3 : 91;
        }
        written += (size_t)count;
    }
    return 0;
}

int main(int argc, char **argv) {
    const char *path = argc > 1 ? argv[1] : NULL;
    int first = getchar();
    switch (first) {
    case 'i':
        signal(SIGXFSZ, SIG_IGN);
        return fill(path);
    case 'm': {
        /* Without volatile the compiler removes both calls. */
        char *volatile block = malloc((size_t)1 << 40);
        if (block == NULL) {
            fprintf(stderr, "null\n");
            return 4;
        }
        free(block);
        return 0;
    }
    case 's':
        raise(SIGXFSZ);
        return 92;
    case '!':
        abort();
    default:
        return first != EOF && first % 16 == 7 ? fill(path) : 0;
    }
}
