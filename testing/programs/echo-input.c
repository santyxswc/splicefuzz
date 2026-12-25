/*
 * @file echo-input.c
 * @brief Copies the file in its argument, or standard input, to standard error, and\n *        exits with the number of bytes modulo 256.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

#include <fcntl.h>
#include <unistd.h>

int main(int argc, char **argv) {
    static char block[65536];
    unsigned char total = 0;
    ssize_t count;
    int input = argc > 1 ? open(argv[1], O_RDONLY) : STDIN_FILENO;
    if (input < 0) {
        return 99;
    }
    while ((count = read(input, block, sizeof block)) > 0) {
        for (ssize_t done = 0; done < count;) {
            ssize_t written = write(STDERR_FILENO, block + done, (size_t)(count - done));
            if (written <= 0) {
                return 98;
            }
            done += written;
        }
        total = (unsigned char)(total + count);
    }
    return total;
}
