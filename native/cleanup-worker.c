/* The cleanup_temp deletion worker. It deletes exactly the approved inventory
 * beneath a cleanup root, deepest entries first, and nothing else. A backend's
 * deletion sandbox confines it; the checks here keep it from deleting more
 * than the user approved, even inside that sandbox.
 *
 * Standard input carries the inventory, one line per entry. The first line
 * names the root, every later line one entry below it:
 *
 *   root <device> <inode> <path>
 *   <f|d|l|o> <device> <inode> <path>
 *
 * The type is a regular file, a directory, a symlink, or anything else. Each
 * entry is opened from the root, one component at a time, without following a
 * symlink. An entry whose device, inode or type no longer matches the record
 * was replaced after approval and stays. A directory that gained an entry
 * after approval cannot be removed and stays too. An entry that is already
 * gone counts as deleted.
 *
 * Exit status: 0 when every entry is gone, 1 when some entries stay (a partial
 * cleanup, each reported on standard error), 2 when nothing was attempted.
 */
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#else
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Keep in sync with src/cleanup.ts: one root line and at most 4,096 entries. */
#define MAX_ENTRIES 4096
#define MAX_PATH_BYTES 4096

struct entry {
    char type;
    unsigned long long device;
    unsigned long long inode;
    char *path;
    int depth;
};

static int refuse(const char *message, const char *detail) {
    fprintf(stderr, "cleanup-worker: %s%s%s\n", message, detail ? ": " : "", detail ? detail : "");
    return 2;
}

static char type_of(mode_t mode) {
    if (S_ISREG(mode)) return 'f';
    if (S_ISDIR(mode)) return 'd';
    if (S_ISLNK(mode)) return 'l';
    return 'o';
}

/* Parses "<type> <device> <inode> <path>" in place. */
static int parse_line(char *line, const char *type_word, struct entry *entry) {
    char *device = strchr(line, ' ');
    if (!device) return -1;
    *device++ = '\0';
    if (type_word ? strcmp(line, type_word) != 0 : (strlen(line) != 1 || !strchr("fdlo", line[0]))) return -1;
    entry->type = type_word ? 'd' : line[0];
    char *end;
    errno = 0;
    entry->device = strtoull(device, &end, 10);
    if (errno || end == device || *end != ' ') return -1;
    char *inode = end + 1;
    entry->inode = strtoull(inode, &end, 10);
    if (errno || end == inode || *end != ' ') return -1;
    entry->path = end + 1;
    return 0;
}

/* A canonical absolute path: no empty, "." or ".." component and no trailing slash. */
static int canonical(const char *path) {
    if (path[0] != '/' || path[1] == '\0') return 0;
    for (const char *part = path + 1;;) {
        const char *slash = strchr(part, '/');
        size_t length = slash ? (size_t)(slash - part) : strlen(part);
        if (length == 0 || (length == 1 && part[0] == '.') || (length == 2 && part[0] == '.' && part[1] == '.'))
            return 0;
        if (!slash) return 1;
        part = slash + 1;
    }
}

static int depth(const char *path) {
    int count = 0;
    for (; *path; path++) count += *path == '/';
    return count;
}

/* Whether the deletion sandbox covers the entry with a mount, as it does each one the policy protects. */
static int protected_entry(int parent, const char *name) {
#if defined(__linux__) && defined(STATX_ATTR_MOUNT_ROOT)
    struct statx info;
    return statx(parent, name, AT_SYMLINK_NOFOLLOW, 0, &info) == 0 &&
           (info.stx_attributes_mask & STATX_ATTR_MOUNT_ROOT) && (info.stx_attributes & STATX_ATTR_MOUNT_ROOT);
#else
    (void)parent;
    (void)name;
    return 0;
#endif
}

static int deeper_first(const void *left, const void *right) {
    const struct entry *a = left, *b = right;
    if (a->depth != b->depth) return b->depth - a->depth;
    return strcmp(b->path, a->path);
}

/* Opens the parent directory of `relative` beneath `root`, never following a symlink. */
static int open_parent(int root, char *relative, char **name) {
    int directory = dup(root);
    char *part = relative;
    for (char *slash; directory >= 0 && (slash = strchr(part, '/')); part = slash + 1) {
        *slash = '\0';
        int next = openat(directory, part, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        int saved = errno;
        close(directory);
        errno = saved;
        directory = next;
        *slash = '/';
    }
    *name = part;
    return directory;
}

int main(int argc, char **argv) {
    (void)argv;
    if (argc != 1) return refuse("usage: cleanup-worker < inventory", NULL);

    static struct entry entries[MAX_ENTRIES];
    struct entry root = {0};
    size_t count = 0;
    char *line = NULL;
    size_t capacity = 0;
    ssize_t length;
    int first = 1;
    while ((length = getline(&line, &capacity, stdin)) >= 0) {
        if (length == 0 || line[length - 1] != '\n') return refuse("unterminated inventory line", NULL);
        line[length - 1] = '\0';
        if ((size_t)length > MAX_PATH_BYTES + 64) return refuse("inventory line is too long", NULL);
        struct entry entry;
        char *copy = strdup(line);
        if (!copy) return refuse("out of memory", NULL);
        if (parse_line(copy, first ? "root" : NULL, &entry) != 0 || !canonical(entry.path))
            return refuse("malformed inventory line", line);
        if (first) {
            root = entry;
            first = 0;
            continue;
        }
        size_t root_length = strlen(root.path);
        if (strncmp(entry.path, root.path, root_length) != 0 || entry.path[root_length] != '/')
            return refuse("entry is not below the cleanup root", entry.path);
        if (count == MAX_ENTRIES) return refuse("too many inventory entries", NULL);
        entry.depth = depth(entry.path);
        entries[count++] = entry;
    }
    if (ferror(stdin)) return refuse("cannot read the inventory", strerror(errno));
    if (first) return refuse("the inventory names no cleanup root", NULL);
    free(line);

    int root_fd = open(root.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (root_fd < 0) return refuse(root.path, strerror(errno));
    struct stat info;
    if (fstat(root_fd, &info) != 0) return refuse(root.path, strerror(errno));
    if ((unsigned long long)info.st_dev != root.device || (unsigned long long)info.st_ino != root.inode)
        return refuse("the cleanup root was replaced after approval", root.path);

    qsort(entries, count, sizeof *entries, deeper_first);
    size_t root_length = strlen(root.path);
    int kept = 0;
    for (size_t index = 0; index < count; index++) {
        struct entry *entry = &entries[index];
        char *name;
        int parent = open_parent(root_fd, entry->path + root_length + 1, &name);
        const char *reason = NULL;
        if (parent < 0) {
            if (errno != ENOENT) reason = strerror(errno);
        } else if (fstatat(parent, name, &info, AT_SYMLINK_NOFOLLOW) != 0) {
            if (errno != ENOENT) reason = strerror(errno);
        } else if ((unsigned long long)info.st_dev != entry->device ||
                   (unsigned long long)info.st_ino != entry->inode || type_of(info.st_mode) != entry->type) {
            reason = protected_entry(parent, name) ? "protected by the policy" : "replaced after approval";
        } else if (unlinkat(parent, name, entry->type == 'd' ? AT_REMOVEDIR : 0) != 0 && errno != ENOENT) {
            reason = errno == EBUSY && protected_entry(parent, name) ? "protected by the policy" : strerror(errno);
        }
        if (parent >= 0) close(parent);
        if (reason) {
            fprintf(stderr, "cleanup-worker: kept %s: %s\n", entry->path, reason);
            kept++;
        }
    }
    close(root_fd);
    if (kept) fprintf(stderr, "cleanup-worker: partial cleanup, %d of %zu entries kept\n", kept, count);
    return kept ? 1 : 0;
}
