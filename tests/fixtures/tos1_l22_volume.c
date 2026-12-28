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
#define PATH "/data/large"
#define MIB 1048576L
#define LIMIT (160*MIB)
static char data[32768];

long app_main(long argc,char **argv)
{
    long fd,db,i;
    CHECK(argc==2);
    if(*argv[1]=='s'){
        db=C(open,"/data/trade.db",O_RDONLY,0);
        CHECK(db>=3);
        i=C(lseek,db,0,2);
        CHECK(i==64*MIB || i==128*MIB);
        CHECK(C(lseek,db,i-32768,0)==i-32768);
        CHECK(C(read,db,data,sizeof data)==sizeof data);
        CHECK(data[0]==13); /* SQLite table leaf */
        CHECK(!C(close,db,0,0));
        CHECK(C(open,"/data/volume.img",O_RDONLY,0)==-ENOENT);
    }
    fd=C(open,PATH,O_CREAT|O_RDWR|O_EXCL,0600);
    CHECK(fd>=3);
    CHECK(C(lseek,fd,128*MIB-1,0)==128*MIB-1);
    CHECK(C(write,fd,"ab",2)==2 && !C(fdatasync,fd,0,0));
    CHECK(C(lseek,fd,LIMIT-1,0)==LIMIT-1);
    CHECK(C(write,fd,"c",1)==1 && C(write,fd,"d",1)==-EFBIG);
    CHECK(C(ftruncate,fd,LIMIT+1,0)==-EFBIG);
    CHECK(C(fsync,fd,0,0)==0);
    if(*argv[1]=='c')return 17;
    CHECK(C(ftruncate,fd,128*MIB,0)==0 && !C(ftruncate,fd,LIMIT,0));
    CHECK(C(lseek,fd,128*MIB-1,0)==128*MIB-1);
    CHECK(C(read,fd,data,2)==2 && data[0]=='a' && !data[1]);
    CHECK(C(lseek,fd,LIMIT-1,0)==LIMIT-1);
    CHECK(C(read,fd,data,1)==1 && !data[0]);
    CHECK(!C(close,fd,0,0) && !C(unlink,PATH,0,0));
    return 0;
}
