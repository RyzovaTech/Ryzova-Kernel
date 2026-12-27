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
#define MAP(fd,len,prot,flags) call(SYS_mmap,0,len,prot,flags,fd,0)
#define INDEX "/db/test-shm"
#define FILEPATH "/db/test"
#define MIB 1048576L

static unsigned char block[65536];

static long budget(void)
{
    long fd,alias,other,k;
    fd=C(open,FILEPATH,O_RDWR|O_CREAT,0600);
    CHECK(fd>=3);
    CHECK(!C(ftruncate,fd,2*MIB,0));
    CHECK(C(ftruncate,fd,2*MIB+1,0)==-EFBIG);
    CHECK(C(truncate,FILEPATH,2*MIB+1,0)==-EFBIG);
    CHECK(C(lseek,fd,2*MIB-1,0)==2*MIB-1);
    CHECK(C(write,fd,block,1)==1);
    CHECK(C(write,fd,block,1)==-EFBIG);
    CHECK(MAP(fd,4096,3,MAP_SHARED)==-ENODEV);
    alias=C(open,FILEPATH,O_RDONLY,0);
    CHECK(alias>=3);
    for(k=0;k<255;k++)
        CHECK(call(SYS_pread64,(k&1)?alias:fd,(long)block,65536,0,0,0)==65536);
    CHECK(call(SYS_pread64,alias,(long)block,65535,0,0,0)==65535);
    CHECK(call(SYS_pread64,fd,(long)block,1,0,0,0)==-ENOSPC);
    other=C(open,"/app/small",O_RDONLY,0);
    CHECK(other>=3 && C(read,other,block,1)==1 && block[0]=='T');
    CHECK(C(open,"/app/large",O_RDONLY,0)==-EFBIG);
    return 0;
}

static long shared_index(void)
{
    long fd,rd,pid,status=0;
    volatile unsigned char *page,*other;
    struct flock lock={.l_type=F_WRLCK,.l_start=120,.l_len=1};
    fd=C(open,INDEX,O_RDWR|O_CREAT|O_EXCL,0600);
    CHECK(fd>=3);
    CHECK(C(open,INDEX,O_RDWR|O_CREAT|O_EXCL,0600)==-EEXIST);
    CHECK(C(ftruncate,fd,65537,0)==-EFBIG && !C(ftruncate,fd,32768,0));
    CHECK(MAP(fd,69632,3,MAP_SHARED)==-EINVAL);
    CHECK(MAP(fd,4096,5,MAP_SHARED)==-EPERM);
    CHECK(MAP(fd,4096,3,MAP_PRIVATE)==-EPERM);
    CHECK(C(rename,INDEX,FILEPATH,0)<0);
    CHECK(C(rename,FILEPATH,INDEX,0)==-EXDEV);
    CHECK(C(fsync,fd,0,0)==-EOPNOTSUPP);
    rd=C(open,INDEX,O_RDONLY,0);
    CHECK(rd>=3 && MAP(rd,4096,3,MAP_SHARED)==-EACCES);
    page=(volatile unsigned char *)MAP(fd,32768,3,MAP_SHARED);
    CHECK((long)page>0);
    page[32767]=71;
    CHECK(!C(fcntl,fd,F_SETLK,&lock));
    pid=C(fork,0,0,0);
    CHECK(pid>=0);
    if(!pid){
        long mine=C(open,INDEX,O_RDWR,0);
        CHECK(mine>=3 && C(fcntl,mine,F_SETLK,&lock)==-EAGAIN);
        other=(volatile unsigned char *)MAP(mine,32768,3,MAP_SHARED);
        CHECK((long)other>0 && other[32767]==71);
        other[0]=42;
        return 0;
    }
    CHECK(C(wait4,pid,&status,0)==pid && !status);
    CHECK(page[0]==42 && C(read,rd,block,1)==1 && block[0]==42);
    CHECK(!C(unlink,INDEX,0,0));
    CHECK(C(open,INDEX,O_RDONLY,0)==-ENOENT);
    CHECK(C(open,INDEX,O_RDWR|O_CREAT,0600)==-EBUSY);
    CHECK(!C(close,fd,0,0) && !C(close,rd,0,0));
    CHECK(C(open,INDEX,O_RDWR|O_CREAT,0600)==-EBUSY);
    CHECK(!C(munmap,page,32768,0));
    fd=C(open,INDEX,O_RDWR|O_CREAT,0600);
    CHECK(fd>=3 && !C(read,fd,block,1));
    CHECK(C(write,fd,"Q",1)==1 && !C(ftruncate,fd,0,0) && !C(ftruncate,fd,1,0));
    CHECK(!C(lseek,fd,0,0) && C(read,fd,block,1)==1 && !block[0]);
    /* Revoke write permission after open. A new mapping must recheck it. */
    CHECK(!C(prctl,0x46534e53,3,0));
    CHECK(MAP(fd,4096,3,MAP_SHARED)==-EACCES);
    CHECK(C(write,fd,block,1)==-EACCES);
    return 0;
}

long app_main(long argc,char **argv)
{
    CHECK(argc==2);
    if(argv[1][0]=='b')return budget();
    if(argv[1][0]=='r'){
        long fd=C(open,FILEPATH,O_RDONLY,0);
        CHECK(fd>=3 && C(open,FILEPATH,O_RDWR,0)==-EACCES);
        CHECK(C(lseek,fd,0,2)==2*MIB);
        return 0;
    }
    return shared_index();
}
