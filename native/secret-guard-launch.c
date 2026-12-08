/* The Linux backend's launcher. It has three modes:
 *
 *   secret-guard-launch --probe
 *     Checks that this host can run the backend. Prints "ok" or the reason it
 *     cannot, and exits 0 or 1.
 *
 *   secret-guard-launch --scan < request
 *     Walks directory trees in parallel and prints the entries whose path may
 *     match a secret pattern. src/bubblewrap.ts makes every decision; this
 *     mode only narrows the paths it has to look at.
 *
 *   secret-guard-launch --spec FILE -c COMMAND [NAME [ARGUMENT...]]
 *     Runs COMMAND with zsh under bubblewrap, with the layout that FILE
 *     describes. NAME and the ARGUMENTs become $0 and the positional
 *     parameters, as with zsh -c.
 *
 *   secret-guard-launch --spec FILE -- PROGRAM [ARGUMENT...]
 *     Runs PROGRAM the same way, under the deletion layout and filter.
 *
 * In the last mode, the launcher reads and deletes the specification that the
 * resolver wrote, creates placeholders for missing protected paths, and forks.
 * The child enters a new user and mount namespace, pins the protected entries
 * as mounts on themselves, builds the seccomp filter, and executes bubblewrap
 * with its arguments and the filter as open file descriptors. The parent stays
 * in the host namespace, forwards signals, removes the placeholders once no
 * other launcher needs them, and exits with the command's status.
 *
 * Every setup step fails closed: the command does not start, and the message
 * names the step and the path.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <linux/landlock.h>
#include <linux/magic.h>
#include <linux/mount.h>
#include <linux/openat2.h>
#include <pthread.h>
#include <sched.h>
#include <seccomp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef SECRET_GUARD_BWRAP
#error "build with -DSECRET_GUARD_BWRAP='\"/absolute/path/to/bwrap\"'"
#endif
#ifndef SECRET_GUARD_ZSH
#error "build with -DSECRET_GUARD_ZSH='\"/absolute/path/to/zsh\"'"
#endif

#if defined(__x86_64__)
#define EXTRA_ARCHES {SCMP_ARCH_X86, SCMP_ARCH_X32}
#elif defined(__aarch64__)
#define EXTRA_ARCHES {SCMP_ARCH_ARM}
#else
#error "secret-guard-launch supports x86_64 and aarch64 only"
#endif

#ifndef AT_RECURSIVE
#define AT_RECURSIVE 0x8000
#endif
#ifndef LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET
#define LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET (1ULL << 0)
#endif

/* Keep in sync with src/bubblewrap.ts. */
#define SPEC_HEADER "secret-guard-spec 2"
#define PLACEHOLDER_TARGET "/proc/secret-guard-placeholder"
#define HIDDEN_MARKER ".secret-guard-hidden"
#define MAX_SPEC_BYTES (64u << 20)
#define SETUP_FAILED 125

/* The placeholder lock while this process holds it, so that a failure still removes the placeholders. */
static int held_lock = -1, held_registry = -1;
static pid_t lock_owner;
static void release_placeholders(int lock, int registry);

/* In the child, the pipe that tells the parent the command never started. */
static int setup_report = -1;

static void abandon(void) {
    if (setup_report >= 0) {
        char failed = 1;
        if (write(setup_report, &failed, 1) != 1) {}
    }
    if (held_lock < 0 || getpid() != lock_owner) return;
    int lock = held_lock;
    held_lock = -1;
    release_placeholders(lock, held_registry);
}

static void fail(const char *step, const char *path) {
    int saved = errno;
    fprintf(stderr, "secret-guard: launcher: %s%s%s: %s\n", step, path ? " " : "", path ? path : "",
            saved ? strerror(saved) : "failed");
    abandon();
    _exit(SETUP_FAILED);
}

static void refuse(const char *step, const char *detail) {
    fprintf(stderr, "secret-guard: launcher: %s: %s\n", step, detail);
    abandon();
    _exit(SETUP_FAILED);
}

static char *read_all(int fd, size_t limit, size_t *length) {
    size_t capacity = 65536, used = 0;
    char *buffer = malloc(capacity + 1);
    if (!buffer) return NULL;
    for (;;) {
        if (used == capacity) {
            if (capacity >= limit) {
                free(buffer);
                errno = EFBIG;
                return NULL;
            }
            capacity *= 2;
            char *grown = realloc(buffer, capacity + 1);
            if (!grown) {
                free(buffer);
                return NULL;
            }
            buffer = grown;
        }
        ssize_t count = read(fd, buffer + used, capacity - used);
        if (count < 0 && errno == EINTR) continue;
        if (count < 0) {
            free(buffer);
            return NULL;
        }
        if (count == 0) break;
        used += (size_t)count;
    }
    buffer[used] = '\0';
    *length = used;
    return buffer;
}

static int write_all(int fd, const void *data, size_t length) {
    const char *cursor = data;
    while (length > 0) {
        ssize_t count = write(fd, cursor, length);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) return -1;
        cursor += count;
        length -= (size_t)count;
    }
    return 0;
}

/* ---- namespaces and pins ------------------------------------------------ */

struct item {
    char kind;
    char *path;
    int skipped;
    unsigned long long device;
    unsigned long long inode;
};

struct spec {
    int deletion;
    char *lock;
    char *registry;
    char *empty;
    struct item *items;
    size_t item_count;
    char **arguments;
    size_t argument_count;
};

static void write_file(const char *path, const char *text) {
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0 || write_all(fd, text, strlen(text)) != 0) fail("cannot write", path);
    close(fd);
}

/* A user and mount namespace in which this process may mount, mapped to the caller's own IDs. */
static void enter_namespace(void) {
    uid_t uid = getuid();
    gid_t gid = getgid();
    if (unshare(CLONE_NEWUSER | CLONE_NEWNS) != 0) fail("cannot create a user and mount namespace", NULL);
    char map[64];
    write_file("/proc/self/setgroups", "deny");
    snprintf(map, sizeof map, "%u %u 1\n", uid, uid);
    write_file("/proc/self/uid_map", map);
    snprintf(map, sizeof map, "%u %u 1\n", gid, gid);
    write_file("/proc/self/gid_map", map);
    if (syscall(SYS_mount, "none", "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0) fail("cannot make mounts private", "/");
}

/*
 * Mounts an entry on itself, so it can no longer be deleted, renamed or
 * replaced. AT_SYMLINK_NOFOLLOW, and no MOVE_MOUNT_T_SYMLINKS, keep a final
 * symlink as the mount point instead of its target. A read-only pin also
 * makes the entry and everything beneath it unwritable. The clone and the
 * mount point come from one descriptor, so both are the same entry.
 */
static void pin(const char *path, int readonly) {
    int target = open(path, O_PATH | O_NOFOLLOW | O_CLOEXEC);
    // The resolver found every pinned path, so a missing one has moved since.
    if (target < 0 && errno == ENOENT) refuse("a protected path changed while the command was prepared; retry", path);
    if (target < 0) fail("cannot pin", path);
    int tree = (int)syscall(SYS_open_tree, target, "",
                            OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | AT_EMPTY_PATH | AT_RECURSIVE);
    if (tree < 0) fail("cannot pin", path);
    if (readonly) {
        struct mount_attr attr = {.attr_set = MOUNT_ATTR_RDONLY};
        if (syscall(SYS_mount_setattr, tree, "", AT_EMPTY_PATH | AT_RECURSIVE, &attr, sizeof attr) != 0)
            fail("cannot make read-only", path);
    }
    if (syscall(SYS_move_mount, tree, "", target, "", MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH) != 0)
        fail("cannot pin", path);
    close(tree);
    close(target);
}

/*
 * Opens the entry the scan found at `path`. A different entry there, or none,
 * means the layout no longer fits: a mask placed by path could miss the file
 * it was meant for, which may now lie elsewhere.
 */
static int open_identified(const char *path, unsigned long long device, unsigned long long inode, int directory) {
    int fd = open(path, O_PATH | O_NOFOLLOW | O_CLOEXEC | (directory ? O_DIRECTORY : 0));
    struct stat info;
    if (fd < 0 || fstat(fd, &info) != 0 || (unsigned long long)info.st_dev != device ||
        (unsigned long long)info.st_ino != inode)
        refuse("a protected path changed while the command was prepared; retry", path);
    return fd;
}

static void attach(int tree, int target, const char *path) {
    if (syscall(SYS_move_mount, tree, "", target, "", MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH) != 0)
        fail("cannot cover", path);
}

static void make_readonly(int mount, int recursive, const char *path) {
    struct mount_attr attr = {.attr_set = MOUNT_ATTR_RDONLY};
    if (syscall(SYS_mount_setattr, mount, "", AT_EMPTY_PATH | (recursive ? AT_RECURSIVE : 0), &attr, sizeof attr) != 0)
        fail("cannot make read-only", path);
}

/* Covers the file the scan found with a read-only copy of the empty file. */
static void mask(int empty, const struct item *item) {
    int target = open_identified(item->path, item->device, item->inode, 0);
    int tree = (int)syscall(SYS_open_tree, empty, "", OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | AT_EMPTY_PATH);
    if (tree < 0) fail("cannot cover", item->path);
    make_readonly(tree, 0, item->path);
    attach(tree, target, item->path);
    close(tree);
    close(target);
}

/* Creates the missing directories of `relative` beneath `directory` and returns one for its last parent. */
static int make_parents(int directory, char *relative, char **name) {
    int current = fcntl(directory, F_DUPFD_CLOEXEC, 0);
    if (current < 0) fail("cannot duplicate a descriptor", NULL);
    char *component = relative;
    for (char *slash; (slash = strchr(component, '/'));) {
        *slash = '\0';
        if (mkdirat(current, component, 0755) != 0 && errno != EEXIST) fail("cannot create", component);
        int next = openat(current, component, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next < 0) fail("cannot open", component);
        *slash = '/';
        close(current);
        current = next;
        component = slash + 1;
    }
    *name = component;
    return current;
}

/*
 * Brings an entry of the covered directory back inside the empty one. The
 * entry is reached through the covered directory's own descriptor, which
 * still leads to the original contents.
 */
static void restore(int original, int cover, const char *base, const char *path) {
    size_t base_length = strlen(base);
    if (strncmp(path, base, base_length) != 0 || path[base_length] != '/' || path[base_length + 1] == '\0')
        refuse("malformed specification", path);
    struct open_how how = {.flags = O_PATH | O_NOFOLLOW | O_CLOEXEC, .resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS};
    int source = (int)syscall(SYS_openat2, original, path + base_length + 1, &how, sizeof how);
    if (source < 0) {
        if (errno == ENOENT) return;
        fail("cannot restore", path);
    }
    struct stat info;
    if (fstat(source, &info) != 0) fail("cannot restore", path);
    char *relative = strdup(path + base_length + 1);
    if (!relative) refuse("cannot restore", "out of memory");
    char *name;
    int parent = make_parents(cover, relative, &name);
    if (S_ISLNK(info.st_mode)) {
        char target[PATH_MAX];
        ssize_t length = readlinkat(source, "", target, sizeof target - 1);
        if (length < 0) fail("cannot restore", path);
        target[length] = '\0';
        if (symlinkat(target, parent, name) != 0) fail("cannot restore", path);
    } else {
        int made = S_ISDIR(info.st_mode) ? mkdirat(parent, name, 0755) : mknodat(parent, name, S_IFREG | 0644, 0);
        if (made != 0) fail("cannot restore", path);
        int mountpoint = openat(parent, name, O_PATH | O_NOFOLLOW | O_CLOEXEC);
        int tree = (int)syscall(SYS_open_tree, source, "",
                                OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | AT_EMPTY_PATH | AT_RECURSIVE);
        if (mountpoint < 0 || tree < 0) fail("cannot restore", path);
        attach(tree, mountpoint, path);
        close(tree);
        close(mountpoint);
    }
    free(relative);
    close(parent);
    close(source);
}

/*
 * Hides the directory the scan found under an empty read-only tmpfs that
 * holds only the marker file and the restored entries. Returns the number of
 * items consumed after the directory's own.
 */
static size_t hide(const struct spec *spec, size_t index) {
    const struct item *item = &spec->items[index];
    const char *marker = spec->items[index + 1].path;
    int original = open_identified(item->path, item->device, item->inode, 1);

    int context = (int)syscall(SYS_fsopen, "tmpfs", FSOPEN_CLOEXEC);
    if (context < 0) fail("cannot create a file system for", item->path);
    if (syscall(SYS_fsconfig, context, FSCONFIG_SET_STRING, "mode", "0755", 0) != 0 ||
        syscall(SYS_fsconfig, context, FSCONFIG_SET_STRING, "size", "1m", 0) != 0 ||
        syscall(SYS_fsconfig, context, FSCONFIG_CMD_CREATE, NULL, NULL, 0) != 0)
        fail("cannot create a file system for", item->path);
    int cover = (int)syscall(SYS_fsmount, context, FSMOUNT_CLOEXEC, MOUNT_ATTR_NODEV | MOUNT_ATTR_NOSUID);
    if (cover < 0) fail("cannot create a file system for", item->path);
    close(context);

    int source = open(marker, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    size_t length;
    char *text = source < 0 ? NULL : read_all(source, 65536, &length);
    if (!text) fail("cannot read", marker);
    close(source);
    int copy = openat(cover, HIDDEN_MARKER, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0444);
    if (copy < 0 || write_all(copy, text, length) != 0) fail("cannot write the marker in", item->path);
    close(copy);
    free(text);

    attach(cover, original, item->path);
    size_t consumed = 1;
    while (index + 1 + consumed < spec->item_count && spec->items[index + 1 + consumed].kind == 'b') {
        restore(original, cover, item->path, spec->items[index + 1 + consumed].path);
        consumed++;
    }
    make_readonly(cover, 0, item->path);
    close(cover);
    close(original);
    return consumed;
}

/* ---- seccomp ------------------------------------------------------------ */

#define DENY(context, name) add_rule(context, SCMP_ACT_ERRNO(EPERM), SCMP_SYS(name), #name)

static void add_rule(scmp_filter_ctx context, uint32_t action, int number, const char *name) {
    int result = seccomp_rule_add(context, action, number, 0);
    if (result < 0) {
        errno = -result;
        fail("cannot build the seccomp filter for", name);
    }
}

static void add_argument_rule(scmp_filter_ctx context, uint32_t action, int number, const char *name,
                              struct scmp_arg_cmp comparison) {
    int result = seccomp_rule_add(context, action, number, 1, comparison);
    if (result < 0) {
        errno = -result;
        fail("cannot build the seccomp filter for", name);
    }
}

static void deny_writable_open(scmp_filter_ctx context, int number, unsigned argument, const char *name) {
    add_argument_rule(context, SCMP_ACT_ERRNO(EPERM), number, name,
                      SCMP_CMP(argument, SCMP_CMP_MASKED_EQ, O_ACCMODE, O_WRONLY));
    add_argument_rule(context, SCMP_ACT_ERRNO(EPERM), number, name,
                      SCMP_CMP(argument, SCMP_CMP_MASKED_EQ, O_ACCMODE, O_RDWR));
    add_argument_rule(context, SCMP_ACT_ERRNO(EPERM), number, name,
                      SCMP_CMP(argument, SCMP_CMP_MASKED_EQ, O_CREAT, O_CREAT));
    add_argument_rule(context, SCMP_ACT_ERRNO(EPERM), number, name,
                      SCMP_CMP(argument, SCMP_CMP_MASKED_EQ, O_TRUNC, O_TRUNC));
}

/*
 * The filter bubblewrap applies before it executes the program. It covers the
 * native architecture and the compatibility ones the kernel also accepts, so a
 * 32-bit system call cannot bypass it. Returns a file descriptor holding the
 * compiled program.
 */
static int build_filter(int deletion) {
    scmp_filter_ctx context = seccomp_init(SCMP_ACT_ALLOW);
    if (!context) refuse("cannot build the seccomp filter", "seccomp_init failed");
    const uint32_t extra[] = EXTRA_ARCHES;
    for (size_t index = 0; index < sizeof extra / sizeof *extra; index++) {
        int result = seccomp_arch_add(context, extra[index]);
        if (result < 0 && result != -EEXIST) {
            errno = -result;
            fail("cannot add a seccomp architecture", NULL);
        }
    }

    DENY(context, io_uring_setup);
    DENY(context, io_uring_enter);
    DENY(context, io_uring_register);
    DENY(context, keyctl);
    DENY(context, add_key);
    DENY(context, request_key);
    DENY(context, perf_event_open);
    /* 32-bit x86 multiplexes sockets through one call whose arguments seccomp cannot read. */
    DENY(context, socketcall);
    add_argument_rule(context, SCMP_ACT_ERRNO(EPERM), SCMP_SYS(socket), "socket", SCMP_A0(SCMP_CMP_EQ, AF_VSOCK));
    add_argument_rule(context, SCMP_ACT_ERRNO(EPERM), SCMP_SYS(unshare), "unshare",
                      SCMP_A0(SCMP_CMP_MASKED_EQ, CLONE_NEWUSER, CLONE_NEWUSER));
    add_argument_rule(context, SCMP_ACT_ERRNO(EPERM), SCMP_SYS(clone), "clone",
                      SCMP_A0(SCMP_CMP_MASKED_EQ, CLONE_NEWUSER, CLONE_NEWUSER));
    /* clone3 passes its flags in memory seccomp cannot read. ENOSYS makes libc fall back to clone. */
    add_rule(context, SCMP_ACT_ERRNO(ENOSYS), SCMP_SYS(clone3), "clone3");

    if (deletion) {
        /* Delete only: no creation, data writes, truncation, renames, links or metadata changes. */
        deny_writable_open(context, SCMP_SYS(open), 1, "open");
        deny_writable_open(context, SCMP_SYS(openat), 2, "openat");
        add_rule(context, SCMP_ACT_ERRNO(ENOSYS), SCMP_SYS(openat2), "openat2");
        DENY(context, creat);
        DENY(context, open_by_handle_at);
        DENY(context, mkdir);
        DENY(context, mkdirat);
        DENY(context, mknod);
        DENY(context, mknodat);
        DENY(context, symlink);
        DENY(context, symlinkat);
        DENY(context, link);
        DENY(context, linkat);
        DENY(context, rename);
        DENY(context, renameat);
        DENY(context, renameat2);
        DENY(context, truncate);
        DENY(context, ftruncate);
        DENY(context, fallocate);
        DENY(context, chmod);
        DENY(context, fchmod);
        DENY(context, fchmodat);
        DENY(context, fchmodat2);
        DENY(context, chown);
        DENY(context, fchown);
        DENY(context, lchown);
        DENY(context, fchownat);
        DENY(context, utime);
        DENY(context, utimes);
        DENY(context, utimensat);
        DENY(context, futimesat);
        DENY(context, setxattr);
        DENY(context, lsetxattr);
        DENY(context, fsetxattr);
        DENY(context, removexattr);
        DENY(context, lremovexattr);
        DENY(context, fremovexattr);
        /* Binding a Unix socket creates a file. */
        DENY(context, bind);
    }

    int fd = memfd_create("secret-guard-seccomp", 0);
    if (fd < 0) fail("cannot create the seccomp filter file", NULL);
    int result = seccomp_export_bpf(context, fd);
    if (result < 0) {
        errno = -result;
        fail("cannot export the seccomp filter", NULL);
    }
    seccomp_release(context);
    if (lseek(fd, 0, SEEK_SET) != 0) fail("cannot rewind the seccomp filter", NULL);
    return fd;
}

/* ---- Landlock ----------------------------------------------------------- */

struct ruleset_attr {
    uint64_t handled_access_fs;
    uint64_t handled_access_net;
    uint64_t scoped;
};

static int landlock_abi(void) {
    long abi = syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
    return abi < 0 ? 0 : (int)abi;
}

/*
 * Abstract Unix sockets belong to the network namespace, which the command
 * shares with the host, not to the file system. Landlock ABI 6 (Linux 6.12)
 * can scope them to the sandbox. Older kernels leave them reachable.
 */
static void scope_abstract_sockets(void) {
    if (landlock_abi() < 6) return;
    struct ruleset_attr attr = {.scoped = LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET};
    int ruleset = (int)syscall(SYS_landlock_create_ruleset, &attr, sizeof attr, 0);
    if (ruleset < 0) fail("cannot create a Landlock ruleset", NULL);
    if (syscall(SYS_landlock_restrict_self, ruleset, 0) != 0) fail("cannot scope abstract Unix sockets", NULL);
    close(ruleset);
}

/* ---- probe -------------------------------------------------------------- */

static int probe(void) {
    char release[256] = "";
    int fd = open("/proc/sys/kernel/osrelease", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t count = read(fd, release, sizeof release - 1);
        release[count > 0 ? count : 0] = '\0';
        close(fd);
    }
    /* WSL1 reports "Microsoft" and emulates the kernel interface without namespaces. */
    if (strstr(release, "Microsoft")) {
        puts("WSL1 is not supported; convert the distribution to WSL2 with `wsl --set-version <name> 2`");
        return 1;
    }
    if (access(SECRET_GUARD_BWRAP, X_OK) != 0) {
        printf("needs bubblewrap at %s: %s\n", SECRET_GUARD_BWRAP, strerror(errno));
        return 1;
    }
    if (access(SECRET_GUARD_ZSH, X_OK) != 0) {
        printf("needs zsh at %s: %s\n", SECRET_GUARD_ZSH, strerror(errno));
        return 1;
    }
    if (prctl(PR_GET_SECCOMP) < 0) {
        printf("needs seccomp filters: %s\n", strerror(errno));
        return 1;
    }

    int report[2];
    if (pipe2(report, O_CLOEXEC) != 0) {
        printf("cannot create a pipe: %s\n", strerror(errno));
        return 1;
    }
    pid_t child = fork();
    if (child < 0) {
        printf("cannot fork: %s\n", strerror(errno));
        return 1;
    }
    if (child == 0) {
        close(report[0]);
        const char *reason = NULL;
        char detail[200];
        if (unshare(CLONE_NEWUSER | CLONE_NEWNS) != 0)
            reason = "needs unprivileged user namespaces, which this kernel or its security module refuses";
        else {
            int tree = (int)syscall(SYS_open_tree, AT_FDCWD, "/", OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | AT_RECURSIVE);
            struct mount_attr attr = {0};
            if (tree < 0 && errno == ENOSYS) reason = "needs open_tree and move_mount (Linux 5.2 or later)";
            else if (tree < 0) {
                /* Ubuntu 23.10 and later create the namespace but deny the capabilities to mount in it. */
                snprintf(detail, sizeof detail,
                         "cannot mount in an unprivileged user namespace (%s); AppArmor or another security "
                         "module restricts them",
                         strerror(errno));
                reason = detail;
            } else if (syscall(SYS_mount_setattr, -1, "", AT_EMPTY_PATH, &attr, sizeof attr) != 0 && errno == ENOSYS)
                reason = "needs mount_setattr (Linux 5.12 or later)";
        }
        if (reason) (void)!write(report[1], reason, strlen(reason));
        _exit(0);
    }
    close(report[1]);
    char reason[256];
    ssize_t count = read(report[0], reason, sizeof reason - 1);
    reason[count > 0 ? count : 0] = '\0';
    int status;
    while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
    if (count > 0) {
        puts(reason);
        return 1;
    }
    puts("ok");
    return 0;
}

/* ---- scan --------------------------------------------------------------- */

/*
 * The request is a sequence of NUL-terminated records, each a tag letter and
 * a value:
 *
 *   R<path>     a directory tree to walk
 *   X<path>     a directory not to enter
 *   p<0|1>      starts a pattern; 1 when a directory matching it is pruned
 *   c<literal>  the pattern's match contains the literal
 *   s<literal>  the path starts with the literal
 *   e<literal>  the path ends with the literal
 *
 * A path is a candidate when, for some pattern, every literal holds. A
 * directory is also tested with a trailing slash. A pattern without literals
 * makes every path a candidate.
 *
 * The output is a sequence of NUL-terminated records:
 *
 *   F<dev> <ino>\t<path>  a candidate regular file
 *   O<dev> <ino>\t<path>  a candidate that is neither a file, a directory nor a symlink
 *   D<path>  a candidate directory, walked further
 *   P<dev> <ino>\t<path>  a candidate directory matching a pruning pattern, not walked
 *   H<path>  a directory that cannot be listed, not walked
 *   I<path>  a directory with case-insensitive lookup, not walked
 *   U<magic>\t<path>  a file system of unknown lookup semantics, not walked
 *
 * Symlinks are never followed.
 */

enum { CONTAINS, STARTS, ENDS };

struct literal {
    int kind;
    const char *text;
    size_t length;
};

struct pattern {
    int prune;
    struct literal *literals;
    size_t count;
};

struct work {
    char *path;
    dev_t parent_device;
    struct work *next;
};

static struct {
    struct pattern *patterns;
    size_t pattern_count;
    char **excluded;
    size_t excluded_count;
    pthread_mutex_t lock;
    pthread_cond_t ready;
    struct work *queue;
    int busy;
    int failed;
} scan = {.lock = PTHREAD_MUTEX_INITIALIZER, .ready = PTHREAD_COND_INITIALIZER};

static int literal_holds(const struct literal *literal, const char *path, size_t length) {
    switch (literal->kind) {
    case STARTS:
        return length >= literal->length && memcmp(path, literal->text, literal->length) == 0;
    case ENDS:
        return length >= literal->length && memcmp(path + length - literal->length, literal->text, literal->length) == 0;
    default:
        return memmem(path, length, literal->text, literal->length) != NULL;
    }
}

/* 0 for no match, 1 for a match, 2 for a match of a pruning pattern. */
static int candidate(const char *path, size_t length) {
    int found = 0;
    for (size_t index = 0; index < scan.pattern_count; index++) {
        const struct pattern *pattern = &scan.patterns[index];
        size_t held = 0;
        while (held < pattern->count && literal_holds(&pattern->literals[held], path, length)) held++;
        if (held < pattern->count) continue;
        if (pattern->prune) return 2;
        found = 1;
    }
    return found;
}

struct output {
    char buffer[1 << 16];
    size_t used;
};

static pthread_mutex_t output_lock = PTHREAD_MUTEX_INITIALIZER;

static void flush_output(struct output *output) {
    if (output->used == 0) return;
    pthread_mutex_lock(&output_lock);
    if (write_all(STDOUT_FILENO, output->buffer, output->used) != 0) __atomic_store_n(&scan.failed, 1, __ATOMIC_RELAXED);
    pthread_mutex_unlock(&output_lock);
    output->used = 0;
}

static void emit(struct output *output, char tag, const char *prefix, const char *path) {
    size_t prefix_length = prefix ? strlen(prefix) : 0;
    size_t length = strlen(path);
    if (output->used + length + prefix_length + 2 > sizeof output->buffer) flush_output(output);
    if (length + prefix_length + 2 > sizeof output->buffer) {
        __atomic_store_n(&scan.failed, 1, __ATOMIC_RELAXED);
        return;
    }
    output->buffer[output->used++] = tag;
    if (prefix) {
        memcpy(output->buffer + output->used, prefix, prefix_length);
        output->used += prefix_length;
    }
    memcpy(output->buffer + output->used, path, length + 1);
    output->used += length + 1;
}

/* A record prefixed with the entry's device and inode, which the launcher checks before it covers the entry. */
static void emit_identified(struct output *output, char tag, int directory, const char *name, const char *path) {
    struct stat info;
    if (fstatat(directory, name, &info, AT_SYMLINK_NOFOLLOW) != 0) return;
    char identity[48];
    snprintf(identity, sizeof identity, "%llu %llu\t", (unsigned long long)info.st_dev, (unsigned long long)info.st_ino);
    emit(output, tag, identity, path);
}

static void enqueue(char *path, dev_t parent_device) {
    struct work *item = malloc(sizeof *item);
    if (!item) {
        __atomic_store_n(&scan.failed, 1, __ATOMIC_RELAXED);
        free(path);
        return;
    }
    item->path = path;
    item->parent_device = parent_device;
    pthread_mutex_lock(&scan.lock);
    item->next = scan.queue;
    scan.queue = item;
    pthread_cond_signal(&scan.ready);
    pthread_mutex_unlock(&scan.lock);
}

static int excluded(const char *path) {
    for (size_t index = 0; index < scan.excluded_count; index++)
        if (strcmp(path, scan.excluded[index]) == 0) return 1;
    return 0;
}

/* Lookup semantics are known only for these file systems; casefold is a per-directory flag on some. */
static int known_file_system(long type, int *casefold_capable) {
    *casefold_capable = 0;
    switch ((unsigned long)type) {
    case EXT4_SUPER_MAGIC: /* also ext2 and ext3 */
    case TMPFS_MAGIC:
    case F2FS_SUPER_MAGIC:
        *casefold_capable = 1;
        return 1;
    case BTRFS_SUPER_MAGIC:
    case XFS_SUPER_MAGIC:
    case OVERLAYFS_SUPER_MAGIC:
    case RAMFS_MAGIC:
    case 0x2fc12fc1: /* zfs */
    case 0xca451a4e: /* bcachefs */
        return 1;
    default:
        return 0;
    }
}

static void walk(const char *directory, dev_t parent_device, struct output *output) {
    int fd = open(directory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        if (errno != ENOENT) emit(output, 'H', NULL, directory);
        return;
    }
    struct stat info;
    if (fstat(fd, &info) != 0) {
        emit(output, 'H', NULL, directory);
        close(fd);
        return;
    }
    struct statfs file_system;
    int casefold_capable = 0;
    if (info.st_dev != parent_device) {
        if (fstatfs(fd, &file_system) != 0) {
            emit(output, 'H', NULL, directory);
            close(fd);
            return;
        }
        if (!known_file_system(file_system.f_type, &casefold_capable)) {
            char magic[32];
            snprintf(magic, sizeof magic, "%lx\t", (unsigned long)file_system.f_type);
            emit(output, 'U', magic, directory);
            close(fd);
            return;
        }
    } else {
        casefold_capable = 1;
    }
    if (casefold_capable) {
        int flags = 0;
        if (ioctl(fd, FS_IOC_GETFLAGS, &flags) == 0 && (flags & FS_CASEFOLD_FL)) {
            emit(output, 'I', NULL, directory);
            close(fd);
            return;
        }
    }

    DIR *stream = fdopendir(fd);
    if (!stream) {
        emit(output, 'H', NULL, directory);
        close(fd);
        return;
    }
    size_t base = strlen(directory);
    char path[PATH_MAX + 2];
    struct dirent *entry;
    errno = 0;
    while ((entry = readdir(stream))) {
        const char *name = entry->d_name;
        if (name[0] == '.' && (name[1] == '\0' || (name[1] == '.' && name[2] == '\0'))) continue;
        size_t name_length = strlen(name);
        size_t prefix = base == 1 ? 0 : base;
        if (prefix + 1 + name_length + 1 > PATH_MAX) {
            /* Too deep to name in one path: hide the directory rather than leave it unscanned. */
            emit(output, 'H', NULL, directory);
            break;
        }
        memcpy(path, directory, prefix);
        path[prefix] = '/';
        memcpy(path + prefix + 1, name, name_length + 1);
        size_t length = prefix + 1 + name_length;

        unsigned char type = entry->d_type;
        if (type == DT_UNKNOWN) {
            struct stat child;
            if (fstatat(dirfd(stream), name, &child, AT_SYMLINK_NOFOLLOW) != 0) continue;
            type = S_ISDIR(child.st_mode) ? DT_DIR : S_ISLNK(child.st_mode) ? DT_LNK
                 : S_ISREG(child.st_mode) ? DT_REG : DT_FIFO;
        }
        if (type == DT_LNK) continue;
        if (type == DT_DIR) {
            if (excluded(path)) continue;
            path[length] = '/';
            path[length + 1] = '\0';
            int match = candidate(path, length + 1);
            path[length] = '\0';
            if (match != 2) {
                int own = candidate(path, length);
                if (own > match) match = own;
            }
            if (match == 2) {
                emit_identified(output, 'P', dirfd(stream), name, path);
                continue;
            }
            if (match) emit(output, 'D', NULL, path);
            char *copy = strdup(path);
            if (!copy) __atomic_store_n(&scan.failed, 1, __ATOMIC_RELAXED);
            else enqueue(copy, info.st_dev);
            continue;
        }
        if (candidate(path, length)) emit_identified(output, type == DT_REG ? 'F' : 'O', dirfd(stream), name, path);
    }
    closedir(stream);
}

static void *scan_worker(void *argument) {
    (void)argument;
    struct output *output = malloc(sizeof *output);
    if (!output) {
        __atomic_store_n(&scan.failed, 1, __ATOMIC_RELAXED);
        return NULL;
    }
    output->used = 0;
    for (;;) {
        pthread_mutex_lock(&scan.lock);
        while (!scan.queue && scan.busy > 0) pthread_cond_wait(&scan.ready, &scan.lock);
        if (!scan.queue) {
            pthread_cond_broadcast(&scan.ready);
            pthread_mutex_unlock(&scan.lock);
            break;
        }
        struct work *item = scan.queue;
        scan.queue = item->next;
        scan.busy++;
        pthread_mutex_unlock(&scan.lock);

        walk(item->path, item->parent_device, output);
        free(item->path);
        free(item);

        pthread_mutex_lock(&scan.lock);
        scan.busy--;
        if (scan.busy == 0 && !scan.queue) pthread_cond_broadcast(&scan.ready);
        pthread_mutex_unlock(&scan.lock);
    }
    flush_output(output);
    free(output);
    return NULL;
}

static int run_scan(void) {
    size_t length;
    char *request = read_all(STDIN_FILENO, MAX_SPEC_BYTES, &length);
    if (!request) {
        fprintf(stderr, "secret-guard: scan: cannot read the request: %s\n", strerror(errno));
        return 2;
    }
    if (length == 0 || request[length - 1] != '\0') {
        fprintf(stderr, "secret-guard: scan: the request is not NUL-terminated\n");
        return 2;
    }
    size_t records = 0;
    for (size_t index = 0; index < length; index++) records += request[index] == '\0';
    scan.patterns = calloc(records, sizeof *scan.patterns);
    struct literal *literals = calloc(records, sizeof *literals);
    scan.excluded = calloc(records, sizeof *scan.excluded);
    char **roots = calloc(records, sizeof *roots);
    if (!scan.patterns || !literals || !scan.excluded || !roots) {
        fprintf(stderr, "secret-guard: scan: out of memory\n");
        return 2;
    }
    size_t root_count = 0, literal_count = 0;
    for (char *record = request; record < request + length; record += strlen(record) + 1) {
        char tag = record[0];
        const char *value = record + (tag ? 1 : 0);
        struct pattern *current = scan.pattern_count ? &scan.patterns[scan.pattern_count - 1] : NULL;
        switch (tag) {
        case 'R':
        case 'X':
            if (value[0] != '/') {
                fprintf(stderr, "secret-guard: scan: not an absolute path: %s\n", value);
                return 2;
            }
            if (tag == 'R') roots[root_count++] = (char *)value;
            else scan.excluded[scan.excluded_count++] = (char *)value;
            break;
        case 'p':
            scan.patterns[scan.pattern_count].prune = value[0] == '1';
            scan.patterns[scan.pattern_count].literals = literals + literal_count;
            scan.pattern_count++;
            break;
        case 'c':
        case 's':
        case 'e':
            if (!current || value[0] == '\0') {
                fprintf(stderr, "secret-guard: scan: a literal outside a pattern\n");
                return 2;
            }
            literals[literal_count].kind = tag == 's' ? STARTS : tag == 'e' ? ENDS : CONTAINS;
            literals[literal_count].text = value;
            literals[literal_count].length = strlen(value);
            literal_count++;
            current->count++;
            break;
        default:
            fprintf(stderr, "secret-guard: scan: unknown record %c\n", tag ? tag : '0');
            return 2;
        }
    }

    for (size_t index = 0; index < root_count; index++) {
        char *copy = strdup(roots[index]);
        if (!copy) return 2;
        /* A device number no directory has, so every root's file system is checked. */
        enqueue(copy, (dev_t)-1);
    }
    long processors = sysconf(_SC_NPROCESSORS_ONLN);
    int threads = processors < 1 ? 1 : processors > 8 ? 8 : (int)processors;
    pthread_t workers[8];
    int started = 0;
    for (; started < threads; started++)
        if (pthread_create(&workers[started], NULL, scan_worker, NULL) != 0) break;
    if (started == 0) {
        fprintf(stderr, "secret-guard: scan: cannot start a thread\n");
        return 2;
    }
    for (int index = 0; index < started; index++) pthread_join(workers[index], NULL);
    if (scan.failed) {
        fprintf(stderr, "secret-guard: scan: incomplete (out of memory or output error)\n");
        return 2;
    }
    return 0;
}

/* ---- launch ------------------------------------------------------------- */


/*
 * The resolver writes the specification into the guard's cache directory,
 * which no guarded command may write. It is a sequence of NUL-terminated
 * records after the header, each a tag letter and a value:
 *
 *   m<shell|delete>      which seccomp filter applies
 *   L<path>              the lock file that orders placeholder cleanup
 *   G<path>              the registry of placeholders
 *   E<path>              the empty file that covers a masked file
 *   l<path>              a missing path: create a dangling symlink there and pin it
 *   w<path>              a missing path: quarantine whatever the command creates there
 *   n<path>              pin an existing entry
 *   r<path>              pin an existing entry read-only, with everything beneath it
 *   M<dev> <ino> <path>  cover a file with the empty file
 *   h<dev> <ino> <path>  hide a directory under an empty read-only one, followed by
 *   k<path>              the marker file it holds, and
 *   b<path>              each entry beneath it that is restored
 *   a<argument>          one bubblewrap argument
 *
 * The launcher applies l, n, r, M and h in the order given, so a parent comes
 * before the entries beneath it.
 */
static void read_spec(const char *file, struct spec *spec) {
    int fd = open(file, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) fail("cannot open the specification", file);
    struct stat info;
    if (fstat(fd, &info) != 0) fail("cannot inspect the specification", file);
    if (!S_ISREG(info.st_mode) || info.st_uid != getuid() || (info.st_mode & 077) != 0)
        refuse("refusing the specification, which is not a private file of this user", file);
    size_t length;
    char *text = read_all(fd, MAX_SPEC_BYTES, &length);
    if (!text) fail("cannot read the specification", file);
    close(fd);
    if (unlink(file) != 0) fail("cannot remove the specification", file);
    if (length == 0 || text[length - 1] != '\0' || strcmp(text, SPEC_HEADER) != 0)
        refuse("malformed specification", file);

    size_t records = 0;
    for (size_t index = 0; index < length; index++) records += text[index] == '\0';
    spec->items = calloc(records, sizeof *spec->items);
    spec->arguments = calloc(records + 1, sizeof *spec->arguments);
    if (!spec->items || !spec->arguments) refuse("cannot read the specification", "out of memory");
    int mode = 0;
    char previous = 0;
    for (char *record = text + strlen(text) + 1; record < text + length; record += strlen(record) + 1) {
        char tag = record[0];
        char *value = record + (tag ? 1 : 0);
        struct item *item = &spec->items[spec->item_count];
        switch (tag) {
        case 'm':
            if (strcmp(value, "shell") != 0 && strcmp(value, "delete") != 0) refuse("unknown mode", value);
            spec->deletion = strcmp(value, "delete") == 0;
            mode = 1;
            break;
        case 'L':
            spec->lock = value;
            break;
        case 'G':
            spec->registry = value;
            break;
        case 'E':
            if (value[0] != '/') refuse("not an absolute path in the specification", value);
            spec->empty = value;
            break;
        case 'M':
        case 'h': {
            int offset = 0;
            if (sscanf(value, "%llu %llu %n", &item->device, &item->inode, &offset) != 2 || offset <= 0)
                refuse("malformed specification", file);
            value += offset;
        }
            /* fall through */
        case 'l':
        case 'w':
        case 'n':
        case 'r':
        case 'k':
        case 'b':
            if (value[0] != '/') refuse("not an absolute path in the specification", value);
            if (tag == 'k' && previous != 'h') refuse("malformed specification", file);
            if (tag == 'b' && previous != 'k' && previous != 'b') refuse("malformed specification", file);
            item->kind = tag;
            item->path = value;
            spec->item_count++;
            break;
        case 'a':
            spec->arguments[spec->argument_count++] = value;
            break;
        default:
            refuse("malformed specification", file);
        }
        if (tag == 'h' && (record + strlen(record) + 1 >= text + length || record[strlen(record) + 1] != 'k'))
            refuse("malformed specification", file);
        previous = tag;
    }
    if (!mode || !spec->lock || spec->lock[0] != '/' || !spec->registry || spec->registry[0] != '/')
        refuse("incomplete specification", file);
    for (size_t index = 0; index < spec->item_count; index++)
        if (spec->items[index].kind == 'M' && !spec->empty) refuse("incomplete specification", file);
}

/* ---- placeholders ------------------------------------------------------- */

struct record {
    char type;
    unsigned long long device;
    unsigned long long inode;
    const char *path;
};

static struct record *read_registry(int fd, size_t *count, char **storage) {
    if (lseek(fd, 0, SEEK_SET) != 0) return NULL;
    size_t length;
    char *text = read_all(fd, MAX_SPEC_BYTES, &length);
    if (!text) return NULL;
    size_t capacity = 0;
    for (size_t index = 0; index < length; index++) capacity += text[index] == '\0';
    struct record *records = calloc(capacity + 1, sizeof *records);
    if (!records) return NULL;
    *count = 0;
    /* A record without its terminator is still being appended. */
    for (char *line = text; line < text + length && memchr(line, '\0', (size_t)(text + length - line));
         line += strlen(line) + 1) {
        struct record *record = &records[*count];
        int offset = 0;
        if (sscanf(line, "%c %llu %llu %n", &record->type, &record->device, &record->inode, &offset) == 3 &&
            offset > 0 && line[offset] == '/')
            record->path = line + offset, (*count)++;
    }
    *storage = text;
    return records;
}

static int registered(int registry, const char *path, const struct stat *info) {
    size_t count;
    char *storage = NULL;
    struct record *records = read_registry(registry, &count, &storage);
    if (!records) fail("cannot read the placeholder registry", NULL);
    int found = 0;
    for (size_t index = 0; index < count && !found; index++)
        found = strcmp(records[index].path, path) == 0 && records[index].device == (unsigned long long)info->st_dev &&
                records[index].inode == (unsigned long long)info->st_ino;
    free(records);
    free(storage);
    return found;
}

static int is_placeholder(const char *path) {
    char target[sizeof PLACEHOLDER_TARGET + 1];
    ssize_t length = readlink(path, target, sizeof target);
    return length == (ssize_t)strlen(PLACEHOLDER_TARGET) && memcmp(target, PLACEHOLDER_TARGET, (size_t)length) == 0;
}

/*
 * A missing protected path gets a placeholder on the host, so a pin has an
 * entry to mount on. The placeholder is a symlink to a path that cannot
 * exist, so the command still finds nothing there and cannot create anything
 * through it. Another launcher may already have created it, possibly with
 * another cache directory or before it was killed; this launcher then
 * registers it as well, so that it is removed once no launcher needs it. If
 * the path now exists for another reason, the layout no longer fits it.
 */
/*
 * Whether the user owns the directory that kept a placeholder from being
 * created at `path`: the first one whose entries the user cannot look up, or
 * else the parent. A command running as the user could change its mode and
 * create the path after all.
 */
static int owned_blocker(const char *path, char *blocker, size_t size) {
    size_t length = strlen(path);
    if (length >= PATH_MAX || size < 2) return 0;
    char prefix[PATH_MAX];
    strcpy(blocker, "/");
    for (size_t index = 1; index < length; index++) {
        if (path[index] != '/') continue;
        memcpy(prefix, path, index);
        prefix[index] = '\0';
        struct stat info;
        if (lstat(prefix, &info) != 0) break;
        if (index >= size) return 0;
        memcpy(blocker, prefix, index + 1);
    }
    struct stat info;
    return lstat(blocker, &info) == 0 && info.st_uid == geteuid();
}

static void create_placeholder(struct item *item, int registry) {
    int created = symlink(PLACEHOLDER_TARGET, item->path);
    int error = errno;
    if (created != 0 && (error == EACCES || error == EPERM)) {
        char blocker[PATH_MAX];
        if (owned_blocker(item->path, blocker, sizeof blocker)) {
            fprintf(stderr, "secret-guard: cannot protect %s, which no command may create, because %s does not let "
                            "you create or look up entries in it. A command may have changed its permissions. Restore "
                            "them from your own terminal, for example with: chmod u+rwx %s\n",
                    item->path, blocker, blocker);
            abandon();
            _exit(SETUP_FAILED);
        }
    }
    if (created != 0 && (error == EACCES || error == EPERM || error == EROFS)) {
        /* Another user's directory, or a read-only file system: the command cannot create the path either. */
        item->skipped = 1;
        return;
    }
    struct stat info;
    if (created != 0 && error != EEXIST) {
        errno = error;
        fail("cannot create a placeholder", item->path);
    }
    if (lstat(item->path, &info) != 0) fail("cannot inspect a placeholder", item->path);
    if (!S_ISLNK(info.st_mode) || (created != 0 && !is_placeholder(item->path)))
        refuse("a protected path appeared while the command was prepared; retry", item->path);
    if (created != 0 && registered(registry, item->path, &info)) return;
    char line[PATH_MAX + 80];
    int length = snprintf(line, sizeof line, "%c %llu %llu %s", item->kind, (unsigned long long)info.st_dev,
                          (unsigned long long)info.st_ino, item->path);
    if (length < 0 || (size_t)length >= sizeof line || write_all(registry, line, (size_t)length + 1) != 0)
        fail("cannot register a placeholder", item->path);
}

/* Called while no other launcher holds the lock: every registered placeholder is unused. */
static void remove_placeholders(int registry) {
    size_t count;
    char *storage = NULL;
    struct record *records = read_registry(registry, &count, &storage);
    if (!records) return;
    for (size_t index = 0; index < count; index++) {
        const struct record *record = &records[index];
        struct stat info;
        if (lstat(record->path, &info) != 0 || (unsigned long long)info.st_dev != record->device ||
            (unsigned long long)info.st_ino != record->inode)
            continue;
        if (record->type == 'l' && S_ISLNK(info.st_mode) && is_placeholder(record->path)) (void)unlink(record->path);
    }
    free(records);
    free(storage);
    if (ftruncate(registry, 0) != 0)
        fprintf(stderr, "secret-guard: launcher: cannot clear the placeholder registry: %s\n", strerror(errno));
}

/*
 * Drops this launcher's shared lock and removes the placeholders if no other
 * launcher holds it. Unlocking first means that of several launchers ending
 * together, the last one always gets the exclusive lock.
 */
static void release_placeholders(int lock, int registry) {
    if (flock(lock, LOCK_UN) == 0 && flock(lock, LOCK_EX | LOCK_NB) == 0) remove_placeholders(registry);
}

/* ---- the child ---------------------------------------------------------- */

static void clear_cloexec(int fd) {
    int flags = fcntl(fd, F_GETFD);
    if (flags < 0 || fcntl(fd, F_SETFD, flags & ~FD_CLOEXEC) != 0) fail("cannot pass a descriptor", NULL);
}

static void start_sandbox(const struct spec *spec, char **program) {
    enter_namespace();
    int empty = -1;
    if (spec->empty) {
        empty = open(spec->empty, O_PATH | O_NOFOLLOW | O_CLOEXEC);
        if (empty < 0) fail("cannot open", spec->empty);
    }
    for (size_t index = 0; index < spec->item_count; index++) {
        const struct item *item = &spec->items[index];
        if (item->skipped || item->kind == 'w') continue;
        if (item->kind == 'M') mask(empty, item);
        else if (item->kind == 'h') index += hide(spec, index);
        else pin(item->path, item->kind == 'r');
    }
    if (empty >= 0) close(empty);

    int filter = build_filter(spec->deletion);
    int arguments = memfd_create("secret-guard-bwrap-args", 0);
    if (arguments < 0) fail("cannot create the bubblewrap argument file", NULL);
    for (size_t index = 0; index < spec->argument_count; index++)
        if (write_all(arguments, spec->arguments[index], strlen(spec->arguments[index]) + 1) != 0)
            fail("cannot write the bubblewrap arguments", NULL);
    char number[16];
    snprintf(number, sizeof number, "%d", filter);
    if (write_all(arguments, "--seccomp", sizeof "--seccomp") != 0 || write_all(arguments, number, strlen(number) + 1) != 0)
        fail("cannot write the bubblewrap arguments", NULL);
    if (lseek(arguments, 0, SEEK_SET) != 0) fail("cannot rewind the bubblewrap arguments", NULL);
    clear_cloexec(filter);
    clear_cloexec(arguments);

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) fail("cannot set no_new_privs", NULL);
    scope_abstract_sockets();

    size_t count = 0;
    while (program[count]) count++;
    char **argv = calloc(count + 5, sizeof *argv);
    if (!argv) refuse("cannot start bubblewrap", "out of memory");
    char descriptor[16];
    snprintf(descriptor, sizeof descriptor, "%d", arguments);
    argv[0] = "bwrap";
    argv[1] = "--args";
    argv[2] = descriptor;
    argv[3] = "--";
    for (size_t index = 0; index < count; index++) argv[4 + index] = program[index];
    execv(SECRET_GUARD_BWRAP, argv);
    fail("cannot execute", SECRET_GUARD_BWRAP);
}

/* ---- the parent --------------------------------------------------------- */

/*
 * Renames `name` in `parent` to a random name beside it, which `target`
 * receives. The command could have created a predictable name first.
 */
static int rename_aside(int parent, const char *name, char *target, size_t size) {
    int renamed = -1;
    for (int attempt = 0; attempt < 8 && renamed != 0; attempt++) {
        unsigned char random[8];
        if (getrandom(random, sizeof random, 0) != (ssize_t)sizeof random) return -1;
        int length = snprintf(target, size, "%s.secret-guard-quarantine-%lld-%02x%02x%02x%02x%02x%02x%02x%02x", name,
                              (long long)time(NULL), random[0], random[1], random[2], random[3], random[4], random[5],
                              random[6], random[7]);
        if (length < 0 || (size_t)length >= size) {
            errno = ENAMETOOLONG;
            return -1;
        }
        renamed = renameat2(parent, name, parent, target, RENAME_NOREPLACE);
        if (renamed != 0 && errno != EEXIST) return -1;
    }
    return renamed;
}

/* Directories whose mode the quarantine changed, with the modes to set back. */
struct repairs {
    size_t count;
    int fd[64];
    mode_t mode[64];
};

/*
 * Adds `bits` to the mode of the directory `fd`. The command may have removed
 * them to keep a watched path from being checked or moved. On failure, errno
 * keeps the error that made the repair necessary.
 */
static int grant(struct repairs *repairs, int fd, mode_t bits) {
    int cause = errno;
    struct stat info;
    if (repairs->count == sizeof repairs->fd / sizeof *repairs->fd || fstat(fd, &info) != 0 ||
        (info.st_mode & bits) == bits) {
        errno = cause;
        return -1;
    }
    int copy = fcntl(fd, F_DUPFD_CLOEXEC, 0);
    char self[64];
    snprintf(self, sizeof self, "/proc/self/fd/%d", copy);
    if (copy < 0 || chmod(self, (info.st_mode & 07777) | bits) != 0) {
        if (copy >= 0) close(copy);
        errno = cause;
        return -1;
    }
    repairs->fd[repairs->count] = copy;
    repairs->mode[repairs->count++] = info.st_mode & 07777;
    return 0;
}

/* Sets back the modes that `grant` changed, the latest first. */
static void undo(struct repairs *repairs) {
    while (repairs->count > 0) {
        size_t index = --repairs->count;
        char self[64], directory[PATH_MAX];
        snprintf(self, sizeof self, "/proc/self/fd/%d", repairs->fd[index]);
        if (chmod(self, repairs->mode[index]) != 0) {
            int saved = errno;
            ssize_t length = readlink(self, directory, sizeof directory - 1);
            directory[length < 0 ? 0 : length] = '\0';
            fprintf(stderr, "secret-guard: cannot restore the mode of %s: %s\n", directory, strerror(saved));
        }
        close(repairs->fd[index]);
    }
}

/*
 * Moves a watched path aside. Returns 1 when it did, 0 when nothing exists
 * there, and -1 when the path could not be checked or moved. The path is
 * walked without following symlinks, so a directory replaced by one fails the
 * walk. The command may have removed search or write permission from a
 * directory on the way to keep the path in place, so such a directory gets it
 * back for the move and then its mode back.
 */
static int move_aside(const char *path, char *target, size_t size) {
    struct repairs repairs = {0};
    if (path[0] != '/') {
        errno = EINVAL;
        return -1;
    }
    int directory = open("/", O_PATH | O_DIRECTORY | O_CLOEXEC);
    int result = -1;
    for (const char *name = path + 1; directory >= 0;) {
        const char *slash = strchr(name, '/');
        size_t length = slash ? (size_t)(slash - name) : strlen(name);
        char component[NAME_MAX + 1];
        if (length == 0 || length > NAME_MAX) {
            errno = EINVAL;
            break;
        }
        memcpy(component, name, length);
        component[length] = '\0';
        struct stat info;
        int found = fstatat(directory, component, &info, AT_SYMLINK_NOFOLLOW);
        if (found != 0 && errno == EACCES && grant(&repairs, directory, S_IXUSR) == 0)
            found = fstatat(directory, component, &info, AT_SYMLINK_NOFOLLOW);
        if (found != 0) {
            if (errno == ENOENT) result = 0;
            break;
        }
        if (!slash) {
            int renamed = rename_aside(directory, component, target, size);
            if (renamed != 0 && (errno == EACCES || errno == EPERM) &&
                grant(&repairs, directory, S_IWUSR | S_IXUSR) == 0)
                renamed = rename_aside(directory, component, target, size);
            result = renamed == 0 ? 1 : -1;
            break;
        }
        if (!S_ISDIR(info.st_mode)) {
            /* A file where a directory was leaves nothing at the path; a symlink could lead anywhere. */
            if (S_ISLNK(info.st_mode)) errno = ELOOP;
            else result = 0;
            break;
        }
        int next = openat(directory, component, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        close(directory);
        directory = next;
        name = slash + 1;
    }
    int saved = errno;
    if (directory >= 0) close(directory);
    undo(&repairs);
    errno = saved;
    return result;
}

/*
 * A missing protected path inside the checkout gets no placeholder, which Git
 * would list. Once the sandbox has exited, no process of the command is left,
 * so whatever now exists there was created during the command. It is moved
 * aside, where OpenCode does not load it. Returns whether anything was found
 * there or could not be checked.
 */
static int quarantine(const struct spec *spec) {
    int flagged = 0;
    for (size_t index = 0; index < spec->item_count; index++) {
        const struct item *item = &spec->items[index];
        if (item->kind != 'w') continue;
        char target[NAME_MAX + 1];
        int moved = move_aside(item->path, target, sizeof target);
        if (moved == 0) continue;
        if (moved < 0) {
            fprintf(stderr, "secret-guard: cannot check or move aside %s, which OpenCode loads at its next start: %s. "
                            "Remove whatever the command left there before you restart OpenCode.\n",
                    item->path, strerror(errno));
        } else {
            fprintf(stderr, "secret-guard: the command created %s, which OpenCode loads at its next start. "
                            "It was moved to %s beside it.\n", item->path, target);
        }
        flagged = 1;
    }
    return flagged;
}

static volatile sig_atomic_t child_pid;

static void forward(int signal_number) {
    if (child_pid > 0) kill((pid_t)child_pid, signal_number);
}

static int launch(const char *file, int deletion, char **program) {
    struct spec spec = {0};
    read_spec(file, &spec);
    if (spec.deletion != deletion) refuse("the specification is for another mode", file);
    unsetenv("WSL_INTEROP");

    int lock = open(spec.lock, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (lock < 0) fail("cannot open the lock", spec.lock);
    while (flock(lock, LOCK_SH) != 0)
        if (errno != EINTR) fail("cannot take the lock", spec.lock);
    int registry = open(spec.registry, O_RDWR | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (registry < 0) fail("cannot open the placeholder registry", spec.registry);
    held_lock = lock, held_registry = registry, lock_owner = getpid();
    for (size_t index = 0; index < spec.item_count; index++)
        if (spec.items[index].kind == 'l') create_placeholder(&spec.items[index], registry);
    /*
     * Whatever appears at a watched path once this check passes was created
     * while the command ran, almost always by the command itself.
     */
    for (size_t index = 0; index < spec.item_count; index++) {
        struct item *item = &spec.items[index];
        struct stat info;
        if (item->kind != 'w' || lstat(item->path, &info) != 0) continue;
        /*
         * Another command's placeholder, such as one for a file in
         * ~/.config/opencode while that directory is this checkout, stays
         * there while that command runs. It is kept as this command's too.
         */
        if (S_ISLNK(info.st_mode) && is_placeholder(item->path)) {
            item->kind = 'l';
            create_placeholder(item, registry);
            continue;
        }
        refuse("a protected path appeared while the command was prepared; retry", item->path);
    }

    int report[2];
    if (pipe2(report, O_CLOEXEC) != 0) fail("cannot create a pipe", NULL);
    sigset_t all, previous;
    sigfillset(&all);
    sigprocmask(SIG_BLOCK, &all, &previous);
    pid_t child = fork();
    if (child < 0) fail("cannot fork", NULL);
    if (child == 0) {
        close(report[0]);
        setup_report = report[1];
        sigprocmask(SIG_SETMASK, &previous, NULL);
        start_sandbox(&spec, program);
    }
    close(report[1]);
    child_pid = child;
    const int forwarded[] = {SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGUSR1, SIGUSR2};
    for (size_t index = 0; index < sizeof forwarded / sizeof *forwarded; index++) {
        struct sigaction action = {.sa_handler = forward, .sa_flags = SA_RESTART};
        sigemptyset(&action.sa_mask);
        sigaction(forwarded[index], &action, NULL);
    }
    sigprocmask(SIG_SETMASK, &previous, NULL);

    int status = 0;
    while (waitpid(child, &status, 0) < 0)
        if (errno != EINTR) fail("cannot wait for the sandbox", NULL);

    held_lock = -1;
    release_placeholders(lock, registry);
    close(registry);
    close(lock);
    int result = WIFEXITED(status) ? WEXITSTATUS(status) : WIFSIGNALED(status) ? 128 + WTERMSIG(status) : SETUP_FAILED;
    // A command that never started created nothing; what appeared meanwhile is the user's.
    char failed;
    ssize_t reported;
    while ((reported = read(report[0], &failed, 1)) < 0 && errno == EINTR) {}
    close(report[0]);
    if (reported != 1 && quarantine(&spec) && result == 0) result = 1;
    return result;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--probe") == 0) return probe();
    if (argc == 2 && strcmp(argv[1], "--scan") == 0) return run_scan();
    if (argc >= 5 && strcmp(argv[1], "--spec") == 0 && strcmp(argv[3], "-c") == 0) {
        const char *file = argv[2];
        argv[2] = SECRET_GUARD_ZSH;
        return launch(file, 0, argv + 2);
    }
    if (argc >= 5 && strcmp(argv[1], "--spec") == 0 && strcmp(argv[3], "--") == 0 && argv[4][0] == '/')
        return launch(argv[2], 1, argv + 4);
    fprintf(stderr, "usage: secret-guard-launch --probe | --scan | --spec FILE -c COMMAND [NAME [ARGUMENT...]] | --spec FILE -- /PROGRAM [ARGUMENT...]\n");
    return 2;
}
