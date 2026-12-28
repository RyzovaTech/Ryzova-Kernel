/* SPDX-License-Identifier: GPL-3.0-only */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/syscall.h>

static long call(long n,long a,long b,long c,long d,long e,long f)
{
    register long r10 __asm__("r10")=d;
    register long r8 __asm__("r8")=e;
    register long r9 __asm__("r9")=f;
    long res;
    __asm__ volatile("syscall":"=a"(res):"a"(n),"D"(a),"S"(b),"d"(c),
                     "r"(r10),"r"(r8),"r"(r9):"rcx","r11","memory");
    return res;
}
#define CHECK(x) do { if(!(x))return __LINE__; } while(0)
#define C(n,a,b,c) call(SYS_##n,(long)(a),(long)(b),(long)(c),0,0,0)
#define FILEPATH "/data/test"
#define LIMIT 16777216L
static char block[4097];

long app_main(long argc,char **argv)
{
    long fd,dir,alias;
    CHECK(argc==2);
    dir=C(open,"/data",O_RDONLY|O_DIRECTORY,0);
    CHECK(dir>=3);
    if(*argv[1]=='r'){
        fd=C(open,FILEPATH,O_RDONLY,0);
        CHECK(fd>=3 && C(open,FILEPATH,O_RDWR,0)==-EACCES);
        CHECK(C(read,fd,block,4097)==4097 && block[4095]=='A' && block[4096]=='B');
        return 0;
    }
    fd=C(open,FILEPATH,O_CREAT|O_RDWR,0600);
    CHECK(fd>=3);
    CHECK(C(lseek,fd,4095,0)==4095);
    CHECK(C(write,fd,"AB",2)==2);
    CHECK(C(fdatasync,fd,0,0)==0);
    CHECK(C(fsync,dir,0,0)==0);
    CHECK(C(lseek,fd,4095,0)==4095 && C(write,fd,"XY",2)==2);
    if(*argv[1]=='c')return 17;
    CHECK(C(ftruncate,fd,LIMIT,0)==0 && C(ftruncate,fd,LIMIT+1,0)==-EFBIG);
    CHECK(C(lseek,fd,LIMIT-1,0)==LIMIT-1 && C(write,fd,"Z",1)==1);
    CHECK(C(write,fd,"Z",1)==-EFBIG);
    CHECK(C(ftruncate,fd,4095,0)==0 && C(ftruncate,fd,LIMIT,0)==0);
    CHECK(C(lseek,fd,0,0)==0 && C(read,fd,block,4097)==4097);
    CHECK(!block[4095] && !block[4096]);
    CHECK(C(lseek,fd,LIMIT-1,0)==LIMIT-1 && C(read,fd,block,1)==1 && !block[0]);
    CHECK(!C(unlink,FILEPATH,0,0));
    alias=C(open,FILEPATH,O_CREAT|O_EXCL|O_RDWR,0600);
    CHECK(alias>=3 && C(write,alias,"ok",2)==2);
    CHECK(C(lseek,fd,0,2)==LIMIT && C(lseek,alias,0,2)==2);
    CHECK(C(fsync,alias,0,0)==0);
    return 0;
}
