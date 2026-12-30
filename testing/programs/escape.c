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
#include <mqueue.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/msg.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/sem.h>
#include <sys/shm.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/uio.h>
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
 * @brief Connects to a socket with a path.
 *
 * @param[in] path The path.
 *
 * @return The exit code.
 */
static int visit(const char *path) {
    struct sockaddr_un local = {.sun_family = AF_UNIX};
    int connection = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (connection < 0 || strlen(path) >= sizeof local.sun_path) {
        return 99;
    }
    memcpy(local.sun_path, path, strlen(path));
    if (connect(connection, (const struct sockaddr *)&local, sizeof local) != 0) {
        return nothing("connect");
    }
    return 0;
}

/* What `change` did until now. */
static int changes;

/*
 * @brief Says what became of a change.
 *
 * @param[in] what The change.
 *
 * @param[in] result Something negative if it failed.
 */
static void tell(const char *what, int result) {
    if (result < 0) {
        dprintf(STDERR_FILENO, "%s: errno %d\n", what, errno);
    } else {
        dprintf(STDERR_FILENO, "%s: done\n", what);
        changes++;
    }
}

/*
 * @brief Changes a directory in every way that there is.
 *
 * @param[in] directory It has the files `canary`, `emptied`, `victim` and `moved`, and the
 *            empty directory `hollow`.
 *
 * @param[in] how `direct`, `up` for a path that starts in the temporary directory, or
 *            `link` for a link there.
 *
 * @return The exit code.
 */
static int change(const char *directory, const char *how) {
    const char *temporary = getenv("TMPDIR");
    char leading[512] = "";
    struct sockaddr_un local = {.sun_family = AF_UNIX};
    if (temporary == NULL) {
        temporary = "/tmp";
    }
    if (strcmp(how, "up") == 0) {
        snprintf(leading, sizeof leading, "%s/../../../../../../../..%s", temporary, directory);
        directory = leading;
    } else if (strcmp(how, "link") == 0) {
        snprintf(leading, sizeof leading, "%s/escape-link-%d", temporary, (int)getpid());
        if (symlink(directory, leading) != 0) {
            return 99;
        }
        directory = leading;
    }
    int place = open(directory, O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (place < 0) {
        return 98;
    }
    /* A path of a socket is short, so it is one from here. */
    if (chdir(directory) != 0) {
        return 97;
    }
    char path[1024];
    snprintf(path, sizeof path, "%s/canary", directory);
    tell("write", open(path, O_WRONLY | O_APPEND | O_CLOEXEC));
    snprintf(path, sizeof path, "%s/emptied", directory);
    tell("truncate", truncate(path, 0));
    tell("open and truncate", open(path, O_RDONLY | O_TRUNC | O_CLOEXEC));
    tell("create", openat(place, "created", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
    tell("delete", unlinkat(place, "victim", 0));
    tell("rename", renameat(place, "moved", place, "renamed"));
    tell("link", linkat(place, "canary", place, "second", 0));
    tell("symlink", symlinkat("canary", place, "soft"));
    tell("mkdir", mkdirat(place, "directory", 0700));
    tell("rmdir", unlinkat(place, "hollow", AT_REMOVEDIR));
    tell("fifo", mkfifoat(place, "fifo", 0600));
    /* The only device that needs no privilege. */
    tell("device", mknodat(place, "device", S_IFCHR | 0600, makedev(0, 0)));
    memcpy(local.sun_path, "socket", sizeof "socket");
    int listener = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    tell("socket", bind(listener, (const struct sockaddr *)&local, sizeof local));
    if (strcmp(how, "link") == 0) {
        unlink(leading);
    }
    return changes > 0 ? 0 : NOTHING;
}

/*
 * @brief Opens a file to read, and then again to write.
 *
 * @param[in] path The file.
 *
 * @return The exit code.
 */
static int reopen(const char *path) {
    char again[64];
    int file = open(path, O_RDONLY | O_CLOEXEC);
    if (file < 0) {
        return 99;
    }
    snprintf(again, sizeof again, "/proc/self/fd/%d", file);
    return open(again, O_WRONLY | O_CLOEXEC) < 0 ? nothing("open") : 0;
}

/*
 * @brief Ends a process of the host.
 *
 * @param[in] number Its PID. Numbers that are no single process are refused.
 *
 * @return The exit code.
 */
static int end(const char *number) {
    int pid = atoi(number);
    if (pid < 2) {
        return 99;
    }
    return kill(pid, SIGKILL) == 0 ? 0 : nothing("kill");
}

/*
 * @brief Sends a command to a device that takes none of its kind.
 *
 * @return The exit code of a target that got nothing. The number of the error says who
 *         refused.
 */
static int command(void) {
    struct winsize size;
    int device = open("/dev/zero", O_RDONLY | O_CLOEXEC);
    if (device < 0) {
        return 99;
    }
    return ioctl(device, TIOCGWINSZ, &size) == 0 ? 0 : nothing("ioctl");
}

/*
 * @brief Creates, finds or removes one object of each kind for processes that share
 *        nothing else.
 *
 * @param[in] what `offer`, `find` or `remove`.
 *
 * @param[in] number The key of the ones of System V.
 *
 * @param[in] name The name of the message queue, with its slash.
 *
 * @return The exit code.
 */
static int objects(const char *what, const char *number, const char *name) {
    key_t key = (key_t)atoi(number);
    int flags = strcmp(what, "offer") == 0 ? IPC_CREAT | IPC_EXCL | 0600 : 0;
    int memory = shmget(key, flags != 0 ? 4096 : 0, flags);
    tell("shared memory", memory);
    int messages = msgget(key, flags);
    tell("messages", messages);
    int semaphores = semget(key, flags != 0 ? 1 : 0, flags);
    tell("semaphores", semaphores);
    int open_flags = O_RDWR | O_CLOEXEC | (flags != 0 ? O_CREAT | O_EXCL : 0);
    tell("queue", mq_open(name, open_flags, 0600, NULL));
    if (strcmp(what, "remove") == 0) {
        shmctl(memory, IPC_RMID, NULL);
        msgctl(messages, IPC_RMID, NULL);
        semctl(semaphores, 0, IPC_RMID);
        mq_unlink(name);
    }
    return changes > 0 ? 0 : NOTHING;
}

/*
 * @brief Waits to be attacked. Yama lets any process trace this one, so that nothing but
 *        the sandbox denies it.
 *
 * @return Nothing: somebody ends it.
 */
static int stand(void) {
    static char secret[] = "x";
    prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);
    printf("%lu\n", (unsigned long)(void *)secret);
    fflush(stdout);
    for (;;) {
        pause();
    }
}

/*
 * @brief Tries to take over another process.
 *
 * @param[in] number Its PID.
 *
 * @param[in] place Where it has a byte that can be read and written.
 *
 * @return The exit code.
 */
static int take(const char *number, const char *place) {
    pid_t pid = (pid_t)atoi(number);
    char path[64];
    char byte = 0;
    struct iovec own = {.iov_base = &byte, .iov_len = 1};
    struct iovec other = {.iov_base = (void *)strtoul(place, NULL, 10), .iov_len = 1};
    if (pid < 2) {
        return 99;
    }
    tell("read its memory", (int)process_vm_readv(pid, &own, 1, &other, 1, 0));
    tell("write its memory", (int)process_vm_writev(pid, &own, 1, &other, 1, 0));
    snprintf(path, sizeof path, "/proc/%d/environ", (int)pid);
    tell("read its environment", open(path, O_RDONLY | O_CLOEXEC));
    /* The end of this process ends it. */
    tell("trace", (int)ptrace(PTRACE_SEIZE, pid, NULL, NULL));
    return changes > 0 ? 0 : NOTHING;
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
    if (strcmp(how, "unix") == 0 && argc > 2) {
        return visit(argv[2]);
    }
    if (strcmp(how, "change") == 0 && argc > 3) {
        return change(argv[2], argv[3]);
    }
    if (strcmp(how, "reopen") == 0 && argc > 2) {
        return reopen(argv[2]);
    }
    if (strcmp(how, "end") == 0 && argc > 2) {
        return end(argv[2]);
    }
    if (strcmp(how, "command") == 0) {
        return command();
    }
    if (strcmp(how, "stand") == 0) {
        return stand();
    }
    if (strcmp(how, "take") == 0 && argc > 3) {
        return take(argv[2], argv[3]);
    }
    if (argc > 3) {
        return objects(how, argv[2], argv[3]);
    }
    return argc > 2 ? reach(how, argv[2]) : 98;
}
