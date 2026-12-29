/*
 * @file landlocked.c
 * @brief Runs a program below some layers of Landlock that deny next to nothing. The
 *        kernel has a limit on their number.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

#define _GNU_SOURCE
#include <stdint.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

/* LANDLOCK_ACCESS_FS_MAKE_BLOCK, which needs a privilege anyway. */
static const uint64_t denied = 1u << 11;

int main(int argc, char **argv) {
    if (argc < 3 || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return 99;
    }
    for (int layers = atoi(argv[1]); layers > 0; layers--) {
        long rules = syscall(SYS_landlock_create_ruleset, &denied, sizeof denied, 0);
        if (rules < 0 || syscall(SYS_landlock_restrict_self, rules, 0) != 0) {
            return 98;
        }
        close((int)rules);
    }
    execv(argv[2], argv + 2);
    return 97;
}
