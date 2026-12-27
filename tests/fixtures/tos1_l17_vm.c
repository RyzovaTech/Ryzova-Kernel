/* SPDX-License-Identifier: GPL-3.0-only */
/* Small Linux ELF for demand paging. No libc, runtime hooks or downloads. */
#define _GNU_SOURCE
#include <errno.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <fcntl.h>

#define CHECK(expr) do { if(!(expr))return __LINE__; } while(0)
#define MIB (1024*1024L)
static long invoke(long nr,long a,long b,long c,long d,long e)
{
    register long r10 __asm__("r10")=d;
    register long r8 __asm__("r8")=e;
    register long r9 __asm__("r9")=0;
    long result;
    __asm__ volatile("syscall":"=a"(result):"a"(nr),"D"(a),"S"(b),"d"(c),
                     "r"(r10),"r"(r8),"r"(r9):"rcx","r11","memory");
    return result;
}
#define CALL(n,a,b,c) invoke(SYS_##n,(long)(a),(long)(b),(long)(c),0,0)
#define MAP(p,n,f) invoke(SYS_mmap,(long)(p),n,3,MAP_PRIVATE|MAP_ANONYMOUS|(f),-1)

long app_main(long argc,char **argv)
{
    const long size=896*MIB;
    struct rlimit limit;
    volatile unsigned char *data;
    long pid,i;
    int status=1;
    CHECK(argc==2);
    CHECK(!CALL(getrlimit,RLIMIT_AS,&limit,0));
    data=(volatile unsigned char *)MAP(0,size,0);
    if(argv[1][0]=='l'){
        CHECK(limit.rlim_cur==64*MIB && (long)data==-ENOMEM);
        return 0;
    }
    CHECK(limit.rlim_cur==1024*MIB && (long)data>0);
    for(i=0;i<32*MIB;i+=4096)data[i]=(unsigned char)(1+(i/4096)%251);
    data[size-1]=91;
    pid=CALL(fork,0,0,0);
    CHECK(pid>=0);
    if(!pid){
        for(i=0;i<32*MIB;i+=4096)CHECK(data[i]==1+(i/4096)%251);
        CHECK(data[size-1]==91 && !data[64*MIB]);
        data[0]=42;data[1]=43;data[size-1]=44;
        CHECK(data[0]==42 && data[1]==43 && data[size-1]==44);
        CHECK(CALL(write,1,data+4096,1)==1);
        CHECK(!CALL(madvise,data,32*MIB,MADV_DONTNEED));
        CHECK(!data[0] && !data[4096]);
        return 0;
    }
    CHECK(CALL(wait4,pid,&status,0)==pid && !status);
    CHECK(data[0]==1 && !data[1] && data[4096]==2 && data[size-1]==91);
    CHECK(!CALL(munmap,data,size,0));
    return 0;
}
