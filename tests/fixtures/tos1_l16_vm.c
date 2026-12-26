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
    struct rlimit limit;
    const long size=448*MIB;
    volatile unsigned char *data,*shared;
    static const char *const args[]={"/bin/child",0};
    long pid,grand;
    int status=-1;
    CHECK(argc==2);
    CHECK(!CALL(getrlimit,RLIMIT_AS,&limit,0));
    data=(volatile unsigned char *)MAP(0,size,0);
    if(argv[1][0]=='l'){
        CHECK(limit.rlim_max==64*MIB && (long)data==-ENOMEM);
        return 0;
    }
    CHECK(limit.rlim_max==512*MIB && (long)data>0);
    shared=(volatile unsigned char *)invoke(SYS_mmap,0,4096,3,MAP_SHARED|MAP_ANONYMOUS,-1);
    CHECK((long)shared>0);
    *shared=19;
    data[0]=17;data[size-1]=93;
    pid=CALL(fork,0,0,0);
    CHECK(pid>=0);
    if(pid==0){
        CHECK(*shared==19 && data[0]==17 && data[size-1]==93 && !data[7*MIB]);
        data[0]=4;data[7*MIB]=5;data[size-1]=6;*shared=41;
        grand=CALL(fork,0,0,0);
        CHECK(grand>=0);
        if(grand==0){
            CHECK(data[0]==4 && data[7*MIB]==5 && data[size-1]==6);
            CHECK(CALL(fork,0,0,0)==-ENOMEM);
            CHECK(CALL(execve,args[0],args,0)==-ENOMEM);
            return 0;
        }
        CHECK(CALL(wait4,grand,&status,0)==grand && !status);
        CHECK(CALL(execve,"/bin/missing",args,0)==-ENOENT);
        CHECK(CALL(execve,"/bin/bad",args,0)==-ENOEXEC);
        CHECK(*shared==41 && data[0]==4 && data[7*MIB]==5 && data[size-1]==6);
        CALL(execve,args[0],args,0);
        return __LINE__;
    }
    CHECK(CALL(wait4,pid,&status,0)==pid && status==42*256);
    CHECK(*shared==41 && data[0]==17 && !data[7*MIB] && data[size-1]==93);
    return 0;
}
