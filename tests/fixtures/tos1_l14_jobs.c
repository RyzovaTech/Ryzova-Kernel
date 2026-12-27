/* SPDX-License-Identifier: GPL-3.0-only */
/* Small Linux ELF for the app profile. No libc, runtime hooks or downloads. */
#define _GNU_SOURCE
#include <errno.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <fcntl.h>

#define CHECK(expr) do { if(!(expr))return __LINE__; } while(0)
#define MIB (1024*1024L)
#define CHUNK (20*MIB)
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

static int directory(void)
{
    unsigned char bytes[512];
    long fd,n,i,count=0;
    fd=CALL(openat,AT_FDCWD,"/lib",O_DIRECTORY);
    CHECK(fd>=0);
    while((n=CALL(getdents64,fd,bytes,sizeof bytes))>0){
        for(i=0;i<n;){
            long length;
            CHECK(n-i>=20);
            length=bytes[i+16]+256*bytes[i+17];
            CHECK(length>=20 && length<=n-i);
            i+=length;
            count++;
        }
    }
    CHECK(CALL(close,fd,0,0)==0);
    if(n==-EOVERFLOW)return 75;
    CHECK(!n && count==130);
    return 0;
}

static int memory(void)
{
    struct rlimit limit;
    long i,p,q;
    unsigned char *data;
    CHECK(CALL(getrlimit,RLIMIT_AS,&limit,0)==0);
    CHECK(limit.rlim_cur==limit.rlim_max && limit.rlim_cur>=24*MIB);
    limit.rlim_cur=22*MIB;
    CHECK(CALL(setrlimit,RLIMIT_AS,&limit,0)==0);
    for(i=0;i<2;i++){
        p=MAP(0,CHUNK,0);
        CHECK(p>0);
        data=(unsigned char *)p;
        CHECK(!data[0] && !data[CHUNK-1]);
        data[0]=42;
        data[CHUNK-1]=23;
        CHECK(MAP(0,2*MIB,0)==-ENOMEM);
        CHECK(MAP(p,4096,MAP_FIXED)==p && !data[0]);
        CHECK(CALL(mprotect,p,4096,PROT_READ)==0);
        CHECK(CALL(mprotect,p,4096,PROT_READ|PROT_WRITE)==0);
        CHECK(CALL(munmap,p,CHUNK,0)==0);
        CHECK(CALL(munmap,p,CHUNK,0)==0);
    }
    p=MAP(0,MIB,0);
    CHECK(p>0);
    *(unsigned char *)p=7;
    q=invoke(SYS_mremap,p,MIB,CHUNK,MREMAP_MAYMOVE,0);
    CHECK(q>0 && *(unsigned char *)q==7);
    CHECK(MAP(0,2*MIB,0)==-ENOMEM);
    CHECK(CALL(munmap,q,CHUNK,0)==0);
    return 0;
}

long app_main(long argc,char **argv)
{
    char *args[]={"/bin/child",0};
    CHECK(argc==2);
    if(argv[1][0]=='d')return directory();
    if(argv[1][0]=='m')return memory();
    if(argv[1][0]=='e'){
        long status=CALL(execve,args[0],args,0);
        return status==-ENOENT?2:3;
    }
    return 1;
}
