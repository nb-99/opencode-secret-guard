// PROTOTYPE for issue #65, feasibility test 2: pin directory entries (including
// symlinks) as mount points in a private user+mount namespace, then exec.
// Usage: pinmount [--pin PATH | --ro PATH]... -- COMMAND [ARGS...]
//   --pin PATH  bind PATH onto itself without following a final symlink:
//               the entry can no longer be unlinked, renamed or replaced.
//   --ro PATH   the same, and the bound copy is read-only.
// The uid stays the caller's, so capabilities end at execve.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/mount.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static void die(const char *what, const char *path) {
    fprintf(stderr, "pinmount: %s %s: %s\n", what, path ? path : "", strerror(errno));
    exit(125);
}

static void write_file(const char *path, const char *text) {
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0 || write(fd, text, strlen(text)) != (ssize_t)strlen(text)) die("write", path);
    close(fd);
}

static void pin(const char *path, int readonly) {
    int tree = syscall(SYS_open_tree, AT_FDCWD, path, OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | AT_SYMLINK_NOFOLLOW);
    if (tree < 0) die("open_tree", path);
    if (readonly) {
        struct mount_attr attr = { .attr_set = MOUNT_ATTR_RDONLY };
        if (syscall(SYS_mount_setattr, tree, "", AT_EMPTY_PATH, &attr, sizeof attr) < 0) die("mount_setattr", path);
    }
    // No MOVE_MOUNT_T_SYMLINKS: a final symlink is the mount point, not its target.
    if (syscall(SYS_move_mount, tree, "", AT_FDCWD, path, MOVE_MOUNT_F_EMPTY_PATH) < 0) die("move_mount", path);
    close(tree);
}

int main(int argc, char **argv) {
    uid_t uid = getuid();
    gid_t gid = getgid();
    if (unshare(CLONE_NEWUSER | CLONE_NEWNS) < 0) die("unshare", NULL);
    char map[64];
    write_file("/proc/self/setgroups", "deny");
    snprintf(map, sizeof map, "%u %u 1", uid, uid);
    write_file("/proc/self/uid_map", map);
    snprintf(map, sizeof map, "%u %u 1", gid, gid);
    write_file("/proc/self/gid_map", map);
    if (syscall(SYS_mount, NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) < 0) die("make-private", "/");

    int index = 1;
    for (; index < argc && strcmp(argv[index], "--"); index += 2) {
        if (index + 1 >= argc) { errno = EINVAL; die("missing path after", argv[index]); }
        if (!strcmp(argv[index], "--pin")) pin(argv[index + 1], 0);
        else if (!strcmp(argv[index], "--ro")) pin(argv[index + 1], 1);
        else { errno = EINVAL; die("unknown option", argv[index]); }
    }
    if (index + 1 >= argc) { errno = EINVAL; die("missing command", NULL); }
    execvp(argv[index + 1], argv + index + 1);
    die("exec", argv[index + 1]);
}
