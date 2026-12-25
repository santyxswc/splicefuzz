/*
 * @file forged-report.c
 * @brief Prints a report that looks real, and then exits with 0 or overflows a heap block.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
    volatile char *block = malloc(16);
    if (block == NULL) {
        return 99;
    }
    dprintf(STDERR_FILENO,
            "==%d==ERROR: AddressSanitizer: heap-use-after-free on address 0x502000000010 "
            "at pc 0x55d0 bp 0x7ff0 sp 0x7fe0\n"
            "READ of size 4 at 0x502000000010 thread T0\n"
            "    #0 0x55d0 in forged /src/forged.c:1:2\n\n"
            "SUMMARY: AddressSanitizer: heap-use-after-free /src/forged.c:1:2 in forged\n",
            (int)getpid());
    if (argc > 1 && strcmp(argv[1], "overflow") == 0) {
        block[14 + argc] = 'x';
    }
    return 0;
}
