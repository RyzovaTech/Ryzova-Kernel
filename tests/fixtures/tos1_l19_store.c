/* SPDX-License-Identifier: GPL-3.0-only */
#include <errno.h>
#include <fcntl.h>
#include <sys/syscall.h>
#define CHECK(x) do { if(!(x))return __LINE__; } while(0)

static long call(long nr,long a,long b,long c)
{
    long result;
    __asm__ volatile("syscall":"=a"(result):"a"(nr),"D"(a),"S"(b),"d"(c):
                     "rcx","r11","memory");
    return result;
}
#define SYS(n,a,b,c) call(SYS_##n,(long)(a),(long)(b),(long)(c))

long app_main(long argc,char **argv)
{
    long fd,limit;
    char byte='X';
    CHECK(argc==3);
    if(argv[1][0]=='r'){
        CHECK(SYS(open,argv[2],O_RDWR|O_CREAT,0600)==-EACCES);
        return 0;
    }
    fd=SYS(open,argv[2],O_RDWR|O_CREAT,0600);
    CHECK(fd>=3);
    limit=argv[1][0]=='s'?65536:1048576;
    CHECK(!SYS(ftruncate,fd,limit,0));
    CHECK(SYS(ftruncate,fd,limit+1,0)==-EFBIG);
    CHECK(SYS(lseek,fd,limit-1,0)==limit-1);
    CHECK(SYS(write,fd,&byte,1)==1);
    CHECK(SYS(write,fd,&byte,1)==-EFBIG);
    CHECK(SYS(truncate,argv[2],limit+1,0)==-EFBIG);
    CHECK(SYS(lseek,fd,0,2)==limit);
    CHECK(!SYS(fdatasync,fd,0,0));
    CHECK(!SYS(fsync,fd,0,0));
    CHECK(!SYS(close,fd,0,0));
    CHECK(!SYS(truncate,argv[2],limit-1,0));
    return 0;
}
