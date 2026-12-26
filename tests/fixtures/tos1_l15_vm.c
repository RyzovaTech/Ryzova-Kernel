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
    volatile unsigned char *data,*neighbor;
    const long size=224*MIB;
    long p,q,i;
    CHECK(argc==2);
    CHECK(!CALL(getrlimit,RLIMIT_AS,&limit,0));
    CHECK(limit.rlim_cur==limit.rlim_max);
    CHECK(CALL(fork,0,0,0)==-EOPNOTSUPP);
    CHECK(CALL(execve,0,0,0)==-EOPNOTSUPP);
    /* Leave live pages immediately above the sparse mapping. */
    neighbor=(volatile unsigned char *)MAP(0,4*4096,0);
    CHECK((long)neighbor>0);
    for(i=0;i<4;i++)neighbor[i*4096]=(unsigned char)(71+i);
    p=MAP(0,8*MIB,0);
    CHECK(p>0);
    data=(volatile unsigned char *)p;
    CHECK(data+8*MIB==neighbor);
    data[0]=12;
    data[8*MIB-1]=56;
    q=invoke(SYS_mremap,p,8*MIB,size,MREMAP_MAYMOVE,0);
    for(i=0;i<4;i++)CHECK(neighbor[i*4096]==71+i);
    if(argv[1][0]=='l'){
        CHECK(limit.rlim_cur==64*MIB);
        CHECK(q==-ENOMEM && data[0]==12 && data[8*MIB-1]==56);
        CHECK(!CALL(munmap,p,8*MIB,0));
        return 0;
    }
    CHECK(limit.rlim_cur==256*MIB);
    CHECK(q>0 && q!=p);
    data=(volatile unsigned char *)q;
    CHECK(data[0]==12 && data[8*MIB-1]==56 && !data[size-1]);
    CHECK(!CALL(mprotect,q+4096,4096,PROT_NONE));
    CHECK(CALL(write,1,q+4095,2)==-EFAULT);
    CHECK(!CALL(mprotect,q+4096,4096,PROT_READ|PROT_WRITE));
    CHECK(CALL(mprotect,q,4096,PROT_EXEC|PROT_WRITE)==-EPERM);
    data[4095]=33;
    data[4096]=44;
    CHECK(MAP(q,4096,MAP_FIXED)==q);
    CHECK(!data[4095] && data[4096]==44);
    for(i=0;i<size;i+=MIB){
        CHECK(!data[i]);
        data[i]=(unsigned char)(1+i/MIB);
    }
    CHECK(!CALL(madvise,q,size,MADV_DONTNEED));
    for(i=0;i<size;i+=MIB)CHECK(!data[i]);
    CHECK(!CALL(munmap,q,size,0));
    CHECK(CALL(write,1,q,1)==-EFAULT);
    for(i=0;i<4;i++)CHECK(neighbor[i*4096]==71+i);
    CHECK(!CALL(munmap,neighbor,4*4096,0));
    return 0;
}
