/* SPDX-License-Identifier: GPL-3.0-only */
/* Freestanding Linux proof clients. Reject short and trailing input. */
#include <fcntl.h>
#include <sys/syscall.h>

static long
call(long op, long a, long b, long c)
{
    long result;
    __asm__ volatile("syscall":"=a"(result):"a"(op),"D"(a),"S"(b),"d"(c):
                     "rcx","r11","memory");
    return result;
}

static int
exact(const char *name, unsigned char *p, int n, long offset)
{
    long fd=call(SYS_open,(long)name,O_RDONLY,0);
    int ok=fd>=0;
    if(!ok)return 0;
    if(offset && call(SYS_lseek,fd,offset,0)!=offset)ok=0;
    while(ok && n){
        long got=call(SYS_read,fd,(long)p,n>4096?4096:n);
        if(got<=0 || got>n){ok=0;break;}
        p+=got;
        n-=got;
    }
    if(ok && call(SYS_read,fd,(long)p,1)!=0)ok=0;
    return !call(SYS_close,fd,0,0) && ok;
}
