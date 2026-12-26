/* SPDX-License-Identifier: GPL-3.0-only */
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

static __thread volatile int initialized = 73;
static __thread volatile unsigned char cleared[64];
/* Require the file-backed loader even after stripping. */
static const unsigned char padding[4194304] = {1};
static volatile unsigned int last = sizeof(padding)-1;
static unsigned char bytes[131072];

int main(int argc, char **argv)
{
    volatile unsigned char stack[131072];
    int fd;
    ssize_t count;
    size_t done = 0;
    if (initialized != 73 || cleared[63] || padding[last]) return 1;
    cleared[63] = 11;
    initialized += cleared[63];
    stack[0] = (unsigned char)initialized;
    stack[sizeof(stack)-1] = 9;
    if (stack[0] != 84 || stack[sizeof(stack)-1] != 9) return 2;
    if (argc > 1) {
        fd = open(argv[1], O_RDONLY);
        if (fd < 0) return 3;
        if (lseek(fd, 90000, SEEK_SET) != 90000 ||
            read(fd, bytes, 1) != 1 || bytes[0] != 'Y' ||
            lseek(fd, 0, SEEK_SET) != 0) return 4;
        while (done < sizeof(bytes)) {
            count = read(fd, bytes+done, sizeof(bytes)-done);
            if (count < 0) return 5;
            if (!count) break;
            done += (size_t)count;
        }
        if (done != 90001 || bytes[0] != 'X' || bytes[90000] != 'Y') return 6;
        if (close(fd)) return 7;
    }
    puts("large TLS stack OK");
    return 0;
}
