/*
 * @file limits.c
 * @brief Prints the limits and the process attributes that the fuzzer sets.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

#include <stdio.h>
#include <sys/prctl.h>
#include <sys/resource.h>

int main(void) {
    struct rlimit core;
    int death = -1;
    if (getrlimit(RLIMIT_CORE, &core) != 0 || prctl(PR_GET_PDEATHSIG, &death) != 0) {
        return 99;
    }
    fprintf(stderr, "core %lld %lld\n", (long long)core.rlim_cur, (long long)core.rlim_max);
    fprintf(stderr, "no_new_privs %d\n", prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0));
    fprintf(stderr, "pdeathsig %d\n", death);
    return 0;
}
