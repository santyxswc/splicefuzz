/*
 * @file ignore-signals.c
 * @brief Sleeps without end and ignores every signal that can be ignored.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

#include <signal.h>
#include <unistd.h>

int main(void) {
    for (int number = 1; number <= 64; number++) {
        signal(number, SIG_IGN);
    }
    for (;;) {
        pause();
    }
}
