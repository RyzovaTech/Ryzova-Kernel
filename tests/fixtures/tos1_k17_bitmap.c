/* SPDX-License-Identifier: GPL-3.0-only */
/* Freestanding AMD64 guest. Read exactly two padded rows, including zeros. */
#include <fcntl.h>
#include <sys/syscall.h>

static long
invoke(long op, long a, long b, long c)
{
    long result;
    __asm__ volatile("syscall":"=a"(result):"a"(op),"D"(a),"S"(b),"d"(c):
                     "rcx","r11","memory");
    return result;
}

static int
readframe(const char *name, unsigned char *dst)
{
    long fd = invoke(SYS_open, (long)name, O_RDONLY, 0);
    if(fd < 0)
        return 0;
    long n = invoke(SYS_read, fd, (long)dst, 25);
    return !invoke(SYS_close, fd, 0, 0) && n == 24;
}

long
app_main(long argc, char **argv)
{
    unsigned char a[25], b[25];
    if(argc != 2 || !readframe("/results/final", a) || !readframe("/results/backup", b))
        return 1;
    for(int i=0; i<24; i++)
        if(a[i] != b[i])
            return 2;
    if(argv[1][0] == 's'){
        long fd = invoke(SYS_open, (long)"/db/frame", O_CREAT|O_EXCL|O_WRONLY, 0600);
        if(fd < 0 || invoke(SYS_write, fd, (long)a, 24) != 24 || invoke(SYS_close, fd, 0, 0))
            return 3;
    }else if(argv[1][0] != 'v')
        return 4;
    if(!readframe("/db/frame", b))
        return 5;
    for(int i=0; i<24; i++)
        if(a[i] != b[i])
            return 6;
    return 0;
}
