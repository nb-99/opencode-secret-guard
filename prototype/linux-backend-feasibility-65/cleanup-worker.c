// PROTOTYPE for issue #65, feasibility test 1: deletes exactly an approved
// inventory beneath a root, deepest entries first, and nothing else.
// Usage: cleanup-worker ROOT ENTRY...   (ENTRY: canonical absolute paths below ROOT)
// Every path is walked from ROOT with O_NOFOLLOW, so a swapped ancestor symlink
// fails instead of being followed. An entry that is already gone counts as
// deleted, like rm -f. A directory that gained an unapproved child fails with
// ENOTEMPTY, which preserves the child. Exit status 1 reports a partial cleanup.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static const char *root;

static int depth(const char *path) {
    int count = 0;
    for (; *path; path++) count += *path == '/';
    return count;
}

static int deeper_first(const void *a, const void *b) {
    return depth(*(char *const *)b) - depth(*(char *const *)a);
}

/* Opens the parent directory of `relative` beneath `root_fd` without following links. */
static int open_parent(int root_fd, char *relative, char **name) {
    int directory = dup(root_fd);
    char *part = relative, *slash;
    while (directory >= 0 && (slash = strchr(part, '/'))) {
        *slash = '\0';
        int next = openat(directory, part, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        int saved = errno;
        close(directory);
        errno = saved;
        directory = next;
        part = slash + 1;
    }
    *name = part;
    return directory;
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: cleanup-worker ROOT ENTRY...\n"); return 2; }
    root = argv[1];
    size_t root_length = strlen(root);
    int root_fd = open(root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (root_fd < 0) { perror(root); return 1; }

    char **entries = argv + 2;
    int count = argc - 2;
    for (int i = 0; i < count; i++) {
        const char *entry = entries[i];
        if (strncmp(entry, root, root_length) || entry[root_length] != '/' || !entry[root_length + 1] ||
            strstr(entry, "/../") || strstr(entry, "/./") || strstr(entry, "//")) {
            fprintf(stderr, "cleanup-worker: refusing %s: not a descendant of %s\n", entry, root);
            return 2;
        }
    }
    qsort(entries, count, sizeof *entries, deeper_first);

    int failed = 0;
    for (int i = 0; i < count; i++) {
        char *relative = strdup(entries[i] + root_length + 1), *name;
        int parent = open_parent(root_fd, relative, &name);
        struct stat info;
        int rc = parent < 0 ? -1 : fstatat(parent, name, &info, AT_SYMLINK_NOFOLLOW);
        if (rc == 0) rc = unlinkat(parent, name, S_ISDIR(info.st_mode) ? AT_REMOVEDIR : 0);
        if (rc != 0 && errno != ENOENT) {
            fprintf(stderr, "cleanup-worker: %s: %s\n", entries[i], strerror(errno));
            failed = 1;
        }
        if (parent >= 0) close(parent);
        free(relative);
    }
    return failed;
}
