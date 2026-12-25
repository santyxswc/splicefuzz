/*
 * @file hostile-report.c
 * @brief Prints a forged sanitizer report full of terminal controls, and aborts.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Clear the screen, red, a carriage return, and the character that writes the
 * text after it from right to left (U+202E). */
#define CONTROLS "\033[2J\033[31m\r\342\200\256\233\007"

int main(void) {
    char name[5001];
    memset(name, 'f', sizeof name - 1);
    name[sizeof name - 1] = '\0';
    dprintf(STDERR_FILENO,
            "==%d==ERROR: AddressSanitizer: " CONTROLS "kind on address 0x000000000010 "
            "at pc 0x1 bp 0x2 sp 0x3\n"
            "WRITE of size 1 at 0x000000000010 thread T0\n"
            "    #0 0x1 in " CONTROLS "%s /src/" CONTROLS ".c:4:8\n"
            "    #1 0x2  (/lib/" CONTROLS ".so+0x2a) (BuildId: " CONTROLS ")\n\n"
            "SUMMARY: AddressSanitizer: " CONTROLS "\n" CONTROLS "\n",
            (int)getpid(), name);
    abort();
}
