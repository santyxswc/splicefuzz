/*
 * @file many-cases.c
 * @brief A bug behind one case of a switch with forty.
 * @details The obstacle: the first four bytes of the input are the number of a
 *          command. There are forty that the program knows, all over the 32 bits,
 *          and one of them leads to the bug. The others are new edges, and no step
 *          towards it.
 *
 *          The bug: a line of 24 bytes is copied into a name of 16, over the
 *          address of a function that is called next. The program ends with
 *          SIGSEGV, also without a sanitizer. targets/README.md has the exception.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.6.0
 * @copyright Apache-2.0
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

enum { NAME_SIZE = 16, LINE_SIZE = 24 };

struct session {
    char name[NAME_SIZE];
    void (*greet)(const char *name);
};

static void greet(const char *name) {
    printf("hello, %.*s\n", NAME_SIZE, name);
}

/* The number that four bytes are in memory. */
static uint32_t number(const char *bytes) {
    uint32_t value;
    memcpy(&value, bytes, sizeof value);
    return value;
}

/* Not inlined, so that the compiler does not see how much fits. */
__attribute__((noinline)) static void copy(char *to, const char *from, size_t size) {
    for (size_t i = 0; i < size; i++) {
        to[i] = from[i];
    }
}

int main(void) {
    char line[LINE_SIZE] = {0};
    if (read(STDIN_FILENO, line, LINE_SIZE) < 0) {
        return 1;
    }
    switch (number(line)) {
    case 0xcc1855feU:
        return 2;
    case 0x93e5dfe8U:
        return 3;
    case 0xd36b9496U:
        return 4;
    case 0x15a03569U:
        return 5;
    case 0x7d2b3abeU:
        return 6;
    case 0xc420a473U:
        return 7;
    case 0x43f9a039U:
        return 8;
    case 0x0a6d3737U:
        return 9;
    case 0x011d9a88U:
        return 10;
    case 0x264499c7U:
        return 11;
    case 0xaaae7a34U:
        return 12;
    case 0x9723d7cfU:
        return 13;
    case 0x79629522U:
        return 14;
    case 0xf82c2c26U:
        return 15;
    case 0xc37db4ecU:
        return 16;
    case 0xbd1e3ac1U:
        return 17;
    case 0x60877031U:
        return 18;
    case 0x52c34250U:
        return 19;
    case 0xc627e279U:
        return 20;
    case 0x069a91e1U:
        return 21;
    case 0x46cf8aa4U:
        return 22;
    case 0x7e24b396U:
        return 23;
    case 0xce4a5557U:
        return 24;
    case 0x33b7228fU:
        return 25;
    case 0xbbd5ccc2U:
        return 26;
    case 0xe05ca32eU:
        return 27;
    case 0x6afc5360U:
        return 28;
    case 0xea1b4ad1U:
        break;
    case 0x8ace5ef7U:
        return 30;
    case 0x8b0c5100U:
        return 31;
    case 0xaf9af169U:
        return 32;
    case 0x191e290aU:
        return 33;
    case 0x326774feU:
        return 34;
    case 0x913c2ac9U:
        return 35;
    case 0x8eb9b92cU:
        return 36;
    case 0xb413fc7eU:
        return 37;
    case 0xcf1c9c17U:
        return 38;
    case 0xbb98666aU:
        return 39;
    case 0x44f9300cU:
        return 40;
    case 0xaab3d1a2U:
        return 41;
    default:
        return 0;
    }

    struct session session = {.greet = greet};
    copy(session.name, line, LINE_SIZE);
    session.greet(session.name);
    return 0;
}
