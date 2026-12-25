/*
 * @file recursion.c
 * @brief Calls itself until the stack ends.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

/** @brief Uses some stack and calls itself while the depth is positive. */
static int descend(int depth) {
    volatile char frame[1024];
    frame[0] = (char)depth;
    return depth > 0 ? descend(depth + (depth < 1000)) + frame[0] : 0;
}

int main(int argc, char **argv) {
    (void)argv;
    return descend(argc) == 0;
}
