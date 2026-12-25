/*
 * @file busy-loop.c
 * @brief Uses the processor without end.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

int main(void) {
    volatile unsigned long count = 0;
    for (;;) {
        count = count + 1;
    }
}
