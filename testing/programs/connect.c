/*
 * @file connect.c
 * @brief Sends its PID to the Unix socket in its argument and hangs with the\n *        connection open.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

#include <stdio.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

int main(int argc, char **argv) {
    struct sockaddr_un address = {.sun_family = AF_UNIX};
    int connection = socket(AF_UNIX, SOCK_STREAM, 0);
    if (argc < 2 || connection < 0) {
        return 99;
    }
    snprintf(address.sun_path, sizeof address.sun_path, "%s", argv[1]);
    if (connect(connection, (struct sockaddr *)&address, sizeof address) != 0) {
        return 98;
    }
    dprintf(connection, "%d\n", (int)getpid());
    for (;;) {
        pause();
    }
}
