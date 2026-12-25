/*
 * @file raise.c
 * @brief Ends by the signal in its argument, whatever handler was set.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

#include <signal.h>
#include <stdlib.h>

int main(int argc, char **argv) {
    int number = argc > 1 ? atoi(argv[1]) : SIGABRT;
    sigset_t set;
    signal(number, SIG_DFL);
    sigemptyset(&set);
    sigaddset(&set, number);
    sigprocmask(SIG_UNBLOCK, &set, NULL);
    raise(number);
    return 99;
}
