/*
 * @file modify-input.c
 * @brief Tries to change the file in its argument in every way, and exits with 0 only\n *        if each one is refused. Otherwise the code says which one was not.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

#define _GNU_SOURCE
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

int main(int argc, char **argv) {
    struct stat before;
    struct stat after;
    if (argc < 2 || stat(argv[1], &before) != 0) {
        return 99;
    }
    int file = open(argv[1], O_RDWR);
    if (file < 0) {
        /* The attempts below would be refused for the wrong reason. */
        return 98;
    }
    if (write(file, "x", 1) >= 0) {
        return 1;
    }
    if (before.st_size > 0 && ftruncate(file, 0) == 0) {
        return 2;
    }
    if (ftruncate(file, before.st_size + 1) == 0) {
        return 3;
    }
    if (mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, file, 0) != MAP_FAILED) {
        return 4;
    }
    if (fallocate(file, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, 0, 4096) == 0) {
        return 5;
    }
    if (fcntl(file, F_ADD_SEALS, F_SEAL_FUTURE_WRITE) == 0) {
        return 6;
    }
    if (before.st_size > 0 && open(argv[1], O_RDWR | O_TRUNC) >= 0) {
        return 7;
    }
    if (stat(argv[1], &after) != 0 || after.st_size != before.st_size) {
        return 8;
    }
    return 0;
}
