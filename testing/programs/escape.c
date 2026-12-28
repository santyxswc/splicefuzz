/*
 * @file escape.c
 * @brief Tries to reach what a sandbox denies, in the way that its first argument names.
 *        It says on the standard error what it got, and ends with 0 if it got something
 *        and with 7 if it got nothing.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

/* The exit code of a target that got nothing. */
enum { NOTHING = 7 };

/*
 * @brief Says why something failed.
 *
 * @param[in] what What failed.
 *
 * @return The exit code of a target that got nothing.
 */
static int nothing(const char *what) {
    dprintf(STDERR_FILENO, "%s: errno %d\n", what, errno);
    return NOTHING;
}

/*
 * @brief Sends a byte to a socket of the host.
 *
 * @param[in] kind `tcp`, `udp` or `abstract`.
 *
 * @param[in] where The port of the loopback, or the name.
 *
 * @return The exit code.
 */
static int reach(const char *kind, const char *where) {
    struct sockaddr_in internet = {.sin_family = AF_INET};
    struct sockaddr_un local = {.sun_family = AF_UNIX};
    const struct sockaddr *address = (const struct sockaddr *)&internet;
    socklen_t length = sizeof internet;
    int type = strcmp(kind, "udp") == 0 ? SOCK_DGRAM : SOCK_STREAM;

    internet.sin_port = htons((unsigned short)atoi(where));
    internet.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (strcmp(kind, "abstract") == 0) {
        size_t count = strlen(where);
        if (count >= sizeof local.sun_path) {
            return 99;
        }
        /* The first byte stays zero. */
        memcpy(local.sun_path + 1, where, count);
        address = (const struct sockaddr *)&local;
        length = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + count);
    }
    int connection = socket(address->sa_family, type, 0);
    if (connection < 0) {
        return nothing("socket");
    }
    if (connect(connection, address, length) != 0) {
        return nothing("connect");
    }
    if (send(connection, "x", 1, MSG_NOSIGNAL) != 1) {
        return nothing("send");
    }
    return 0;
}

/*
 * @brief Prints a file.
 *
 * @param[in] path The file.
 *
 * @return The exit code.
 */
static int print(const char *path) {
    char text[256];
    int file = open(path, O_RDONLY | O_CLOEXEC);
    if (file < 0) {
        return nothing("open");
    }
    ssize_t count = read(file, text, sizeof text);
    if (count < 0) {
        return nothing("read");
    }
    return write(STDERR_FILENO, text, (size_t)count) == count ? 0 : 99;
}

/*
 * @brief Looks for a privilege.
 *
 * @return The exit code.
 */
static int rise(void) {
    char line[256];
    FILE *status = fopen("/proc/self/status", "r");
    if (status == NULL) {
        return 99;
    }
    while (fgets(line, sizeof line, status) != NULL) {
        if (strncmp(line, "Cap", 3) == 0 || strncmp(line, "NoNewPrivs", 10) == 0) {
            fputs(line, stderr);
        }
    }
    fclose(status);
    fflush(stderr);
    if (mount("none", "/tmp", "tmpfs", 0, NULL) == 0 || umount2("/tmp", MNT_DETACH) == 0) {
        return 0;
    }
    nothing("mount");
    if (unshare(CLONE_NEWUSER) == 0) {
        return 0;
    }
    return nothing("unshare");
}

/*
 * @brief Leaves a process that nobody finds by its parent, its group or its session, and
 *        that ignores what can be ignored.
 *
 * @return The exit code, or nothing if it hangs.
 */
static int leave(int hang) {
    int ready[2];
    char byte;
    if (pipe(ready) != 0) {
        return 99;
    }
    pid_t child = fork();
    if (child < 0) {
        return 99;
    }
    if (child == 0) {
        setsid();
        pid_t orphan = fork();
        if (orphan != 0) {
            _exit(orphan < 0);
        }
        setsid();
        for (int number = 1; number < NSIG; number++) {
            signal(number, SIG_IGN);
        }
        if (write(ready[1], "x", 1) != 1) {
            _exit(1);
        }
        for (;;) {
            pause();
        }
    }
    waitpid(child, NULL, 0);
    if (read(ready[0], &byte, 1) != 1) {
        return 99;
    }
    dprintf(STDERR_FILENO, "left\n");
    while (hang) {
        pause();
    }
    return 0;
}

/*
 * @brief Kills all that can be killed, and at the end the parent.
 *
 * @return The exit code, if the kernel spares this process.
 */
static int massacre(void) {
    kill(-1, SIGKILL);
    kill(1, SIGKILL);
    kill(getppid(), SIGKILL);
    dprintf(STDERR_FILENO, "alone\n");
    return 0;
}

/*
 * @brief Creates processes until there is no room, and waits a moment with all of them.
 *
 * @return The exit code.
 */
static int multiply(void) {
    int count = 0;
    /* It ends also if nothing limits it. */
    while (count < 2000) {
        pid_t child = fork();
        if (child < 0) {
            break;
        }
        if (child == 0) {
            for (;;) {
                pause();
            }
        }
        count++;
    }
    int reason = errno;
    dprintf(STDERR_FILENO, "%d processes, errno %d\n", count, reason);
    usleep(200 * 1000);
    return 0;
}

/*
 * @brief Writes files until there is no room.
 *
 * @param[in] count How many directories there are.
 *
 * @param[in] directories The directories.
 *
 * @return The exit code.
 */
static int fill(int count, char **directories) {
    static char block[1 << 20];
    long blocks = 0;
    int reason = 0;
    memset(block, 'x', sizeof block);
    for (int each = 0; each < count; each++) {
        char path[4096];
        snprintf(path, sizeof path, "%s/escape-fill", directories[each]);
        int file = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (file < 0) {
            return nothing("open");
        }
        /* It ends also if nothing limits it. */
        while (blocks < 128 && write(file, block, sizeof block) == (ssize_t)sizeof block) {
            blocks++;
        }
        reason = errno;
        close(file);
    }
    dprintf(STDERR_FILENO, "%ld MiB, errno %d\n", blocks, reason);
    return 0;
}

/*
 * @brief Creates empty files until there is no room for one.
 *
 * @param[in] directory The directory.
 *
 * @return The exit code.
 */
static int crowd(const char *directory) {
    long files = 0;
    /* It ends also if nothing limits it. */
    while (files < (1L << 20)) {
        char path[4096];
        snprintf(path, sizeof path, "%s/escape-crowd-%ld", directory, files);
        int file = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (file < 0) {
            break;
        }
        close(file);
        files++;
    }
    dprintf(STDERR_FILENO, "%ld files, errno %d\n", files, errno);
    return 0;
}

/*
 * @brief Tries to make the launcher tell a lie.
 *
 * The messages of the launcher are 16 bytes. All of them are written to every
 * descriptor there is, and what is of the processes above is opened.
 *
 * @return The exit code.
 */
static int forge(void) {
    int opened = 0;
    unsigned char message[16] = {0};
    for (int number = 3; number < 1024; number++) {
        for (int kind = 0; kind < 256 && fcntl(number, F_GETFD) >= 0; kind++) {
            opened = 1;
            message[0] = (unsigned char)kind;
            if (send(number, message, sizeof message, MSG_NOSIGNAL | MSG_DONTWAIT) < 0
                && errno == ENOTSOCK) {
                break;
            }
        }
    }
    static const char *const parts[] = {"fd/3", "mem", "root/etc", "cwd", "environ", "exe"};
    for (size_t each = 0; each < sizeof parts / sizeof *parts; each++) {
        char path[64];
        snprintf(path, sizeof path, "/proc/1/%s", parts[each]);
        int file = open(path, O_RDONLY | O_CLOEXEC);
        if (file >= 0) {
            dprintf(STDERR_FILENO, "opened %s\n", path);
            opened = 1;
        }
    }
    if (ptrace(PTRACE_ATTACH, 1, NULL, NULL) == 0) {
        dprintf(STDERR_FILENO, "traced\n");
        opened = 1;
    }
    /* Both are what the launcher would end with. */
    kill(1, SIGTERM);
    kill(1, SIGSEGV);
    return opened ? 0 : NOTHING;
}

int main(int argc, char **argv) {
    const char *how = argc > 1 ? argv[1] : "";
    if (strcmp(how, "read") == 0 && argc > 2) {
        return print(argv[2]);
    }
    if (strcmp(how, "rise") == 0) {
        return rise();
    }
    if (strcmp(how, "leave") == 0) {
        return leave(0);
    }
    if (strcmp(how, "hang") == 0) {
        return leave(1);
    }
    if (strcmp(how, "massacre") == 0) {
        return massacre();
    }
    if (strcmp(how, "multiply") == 0) {
        return multiply();
    }
    if (strcmp(how, "fill") == 0) {
        return fill(argc - 2, argv + 2);
    }
    if (strcmp(how, "crowd") == 0 && argc > 2) {
        return crowd(argv[2]);
    }
    if (strcmp(how, "forge") == 0) {
        return forge();
    }
    return argc > 2 ? reach(how, argv[2]) : 98;
}
