/* SPDX-License-Identifier: GPL-3.0-only */
/* One in-memory namespace for a launch and its explicitly supplied helper.
 * Only names in this table extend the existing --posix profile. */
static const char *m23_names[]={
    "_openat", "_mkdir", "_mkdirat", "_rmdir", "_rename", "_renameat",
    "_unlink", "_unlinkat", "_access", "_chdir", "_fchdir", "_getcwd",
    "_umask", "_ftruncate", "_truncate", "_pwrite", "_fsync",
    "_stat", "_stat$INODE64", "_lstat", "_lstat$INODE64",
    "_fstat", "_fstat$INODE64", "_fstatat", "_fstatat$INODE64",
    "_opendir", "_opendir$INODE64", "_closedir", "_readdir", "_readdir$INODE64",
    "_rewinddir", "_dirfd", "_getpid", "_getppid", "_getuid", "_geteuid",
    "_getgid", "_getegid", "_posix_spawn", "_waitpid", "_wait"
};
enum {
    M23Nodes=64, M23Pages=512, M23Path=1024, M23Streams=4,
    M23DirBytes=M23Streams*PgSize, M23Cwd=-2, M23Children=8,
    M23Create=0x200, M23Trunc=0x400, M23Excl=0x800,
    M23Directory=0x100000, M23Cloexec=0x1000000
};
#define M23Size (UINT64_C(1)<<40)
typedef struct Mac23Page Mac23Page;
typedef struct Mac23Node Mac23Node;
typedef struct Mac23World Mac23World;
typedef struct Mac23Task Mac23Task;
typedef struct Mac23Stream Mac23Stream;
struct Mac23Page {
    Mac23Page *next;
    uint64_t index;
    unsigned char data[PgSize];
};
struct Mac23Node {
    Mac23Node *parent;
    Mac23Page *blocks;
    uint64_t size;
    unsigned ino, dir, grant, mode, refs, pages;
    char name[256];
};
struct Mac23World {
    Mac23Node nodes[M23Nodes];
    unsigned sequence, pages, peak, creates, renames, deleted;
    unsigned started, waited, childpeak, status[M23Children];
};
struct Mac23Task {
    struct Mac22 *parent;
    unsigned pid, ok, code, peak;
};
struct Mac23Stream {
    unsigned index, fd;
    struct Mac22Fd *description;
};
static int m20_launch(int,char **,Mac23Task *);
