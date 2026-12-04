// PROTOTYPE for issue #65: emits a seccomp BPF program for bwrap --seccomp FD.
// Usage: seccomp-gen shell|delete > filter.bpf
//   shell:  the issue's syscall denials (io_uring, keyrings, perf, nested userns, AF_VSOCK).
//   delete: shell + no file creation, data writes, truncation, renames, links or metadata changes.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <seccomp.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define DENY(ctx, name) check(seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EPERM), SCMP_SYS(name), 0), #name)

static void check(int rc, const char *what) {
    if (rc < 0) { fprintf(stderr, "seccomp-gen: %s: %s\n", what, strerror(-rc)); _exit(1); }
}

static void deny_open_flags(scmp_filter_ctx ctx, int sys, unsigned arg) {
    check(seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EPERM), sys, 1, SCMP_CMP(arg, SCMP_CMP_MASKED_EQ, O_ACCMODE, O_WRONLY)), "open wronly");
    check(seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EPERM), sys, 1, SCMP_CMP(arg, SCMP_CMP_MASKED_EQ, O_ACCMODE, O_RDWR)), "open rdwr");
    check(seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EPERM), sys, 1, SCMP_CMP(arg, SCMP_CMP_MASKED_EQ, O_CREAT, O_CREAT)), "open creat");
    check(seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EPERM), sys, 1, SCMP_CMP(arg, SCMP_CMP_MASKED_EQ, O_TRUNC, O_TRUNC)), "open trunc");
}

int main(int argc, char **argv) {
    if (argc != 2 || (strcmp(argv[1], "shell") && strcmp(argv[1], "delete"))) {
        fprintf(stderr, "usage: seccomp-gen shell|delete\n");
        return 2;
    }
    scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_ALLOW);
    if (!ctx) return 1;

    DENY(ctx, io_uring_setup); DENY(ctx, io_uring_enter); DENY(ctx, io_uring_register);
    DENY(ctx, keyctl); DENY(ctx, add_key); DENY(ctx, request_key);
    DENY(ctx, perf_event_open);
    check(seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EPERM), SCMP_SYS(socket), 1, SCMP_A0(SCMP_CMP_EQ, AF_VSOCK)), "vsock");
    check(seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EPERM), SCMP_SYS(unshare), 1, SCMP_A0(SCMP_CMP_MASKED_EQ, CLONE_NEWUSER, CLONE_NEWUSER)), "unshare");
    check(seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EPERM), SCMP_SYS(clone), 1, SCMP_A0(SCMP_CMP_MASKED_EQ, CLONE_NEWUSER, CLONE_NEWUSER)), "clone");
    // clone3 passes flags in a struct seccomp cannot read; ENOSYS makes libc fall back to clone.
    check(seccomp_rule_add(ctx, SCMP_ACT_ERRNO(ENOSYS), SCMP_SYS(clone3), 0), "clone3");

    if (!strcmp(argv[1], "delete")) {
        deny_open_flags(ctx, SCMP_SYS(open), 1);
        deny_open_flags(ctx, SCMP_SYS(openat), 2);
        check(seccomp_rule_add(ctx, SCMP_ACT_ERRNO(ENOSYS), SCMP_SYS(openat2), 0), "openat2");
        DENY(ctx, creat); DENY(ctx, open_by_handle_at);
        DENY(ctx, mkdir); DENY(ctx, mkdirat); DENY(ctx, mknod); DENY(ctx, mknodat);
        DENY(ctx, symlink); DENY(ctx, symlinkat); DENY(ctx, link); DENY(ctx, linkat);
        DENY(ctx, rename); DENY(ctx, renameat); DENY(ctx, renameat2);
        DENY(ctx, truncate); DENY(ctx, ftruncate); DENY(ctx, fallocate);
        DENY(ctx, chmod); DENY(ctx, fchmod); DENY(ctx, fchmodat); DENY(ctx, fchmodat2);
        DENY(ctx, chown); DENY(ctx, fchown); DENY(ctx, lchown); DENY(ctx, fchownat);
        DENY(ctx, utime); DENY(ctx, utimes); DENY(ctx, utimensat); DENY(ctx, futimesat);
        DENY(ctx, setxattr); DENY(ctx, lsetxattr); DENY(ctx, fsetxattr);
        DENY(ctx, removexattr); DENY(ctx, lremovexattr); DENY(ctx, fremovexattr);
    }
    check(seccomp_export_bpf(ctx, STDOUT_FILENO), "export");
    seccomp_release(ctx);
    return 0;
}
