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
#if defined(L28)
#define LIMIT (18432*MIB)
#elif defined(L27)
#define LIMIT (9216*MIB)
#elif defined(L26)
#define LIMIT (4608*MIB)
#elif defined(L25)
#define LIMIT (2304*MIB)
#elif defined(L24)
#define LIMIT (1152*MIB)
#else
#define LIMIT (576*MIB)
#endif
#define PAGE 32768L
#if defined(L25) || defined(L26) || defined(L27) || defined(L28)
/* Read two pages at a time within the existing syscall budget. */
#define BLOCK (2*PAGE)
#else
#define BLOCK PAGE
#endif
static unsigned char data[BLOCK];

static long scan(void)
{
    long fd=C(open,"/data/trade.db",O_RDONLY,0);
    long len,i,j;
    unsigned int value=0;
#if defined(L26) || defined(L27) || defined(L28)
    char output[]="pages 000000 sample 00000000\n";
#else
    char output[]="pages 00000 sample 00000000\n";
#endif
    CHECK(fd>=3);
    len=C(lseek,fd,0,2);
#if defined(L28)
    CHECK(len==16384*MIB);
#elif defined(L27)
    CHECK(len==8192*MIB);
#elif defined(L26)
    CHECK(len==4096*MIB);
#elif defined(L25)
    CHECK(len==2048*MIB);
#elif defined(L24)
    CHECK(len==1024*MIB);
#else
    CHECK(len==256*MIB || len==512*MIB);
#endif
    CHECK(C(lseek,fd,0,0)==0);
    for(i=0;i<len;i+=BLOCK){
        CHECK(C(read,fd,data,BLOCK)==BLOCK);
        for(j=0;j<BLOCK;j+=PAGE){
#if defined(L25) || defined(L26) || defined(L27) || defined(L28)
            /* SQLite skips the page containing its pending lock byte. */
            if(i+j==0x40000000L){
                long k;
                for(k=0;k<PAGE;k++)CHECK(!data[j+k]);
            }else
#endif
            CHECK((i+j) ? (data[j]==13 || data[j]==5 || data[j]==10 || data[j]==2) : data[j]=='S');
            value=value*33U+data[j]*256U+data[j+PAGE-1];
        }
    }
    CHECK(!C(read,fd,data,1));
    for(i=0;i<32;i++){
        CHECK(C(lseek,fd,len-8*PAGE,0)==len-8*PAGE);
        CHECK(C(read,fd,data,PAGE)==PAGE);
    }
    len/=PAGE;
    for(i=sizeof output-19;i>=6;i--){output[i]='0'+len%10;len/=10;}
    for(i=sizeof output-3;i>=(long)sizeof output-10;i--){output[i]="0123456789abcdef"[value%16];value/=16;}
    CHECK(C(write,1,output,sizeof output-1)==sizeof output-1);
    CHECK(!C(close,fd,0,0));
    return 0;
}

long app_main(long argc,char **argv)
{
    long fd,i;
    CHECK(argc==2);
    if(*argv[1]=='s')return scan();
    /* The first allocation uses slot 3. Its last pages are beyond 4 GiB. */
    fd=C(open,PATH,O_CREAT|O_RDWR|O_EXCL,0600);
    CHECK(fd>=3);
    for(i=0;i<7;i++){
        CHECK(C(lseek,fd,LIMIT-(7-i)*PAGE,0)==LIMIT-(7-i)*PAGE);
        CHECK(C(write,fd,"ABCDEFG"+i,1)==1);
    }
    CHECK(C(lseek,fd,LIMIT-1,0)==LIMIT-1 && C(write,fd,"X",1)==1);
    CHECK(C(write,fd,"x",1)==-EFBIG && C(ftruncate,fd,LIMIT+1,0)==-EFBIG);
    CHECK(C(fsync,fd,0,0)==0);
    CHECK(C(lseek,fd,LIMIT-1,0)==LIMIT-1 && C(write,fd,"Y",1)==1);
    CHECK(C(lseek,fd,LIMIT-2,0)==LIMIT-2 && C(read,fd,data,2)==2);
    CHECK(!data[0] && data[1]=='Y');
    if(*argv[1]=='c')return 17;
    CHECK(!C(ftruncate,fd,LIMIT-3*PAGE+1,0) && !C(ftruncate,fd,LIMIT,0));
    for(i=0;i<7;i++){
        CHECK(C(lseek,fd,LIMIT-(7-i)*PAGE,0)==LIMIT-(7-i)*PAGE);
        CHECK(C(read,fd,data,1)==1 && data[0]==(i<5?'A'+i:0));
    }
    CHECK(C(lseek,fd,LIMIT-1,0)==LIMIT-1 && C(read,fd,data,1)==1 && !data[0]);
    CHECK(!C(close,fd,0,0) && !C(unlink,PATH,0,0));
    CHECK(C(fsync,C(open,"/data",O_RDONLY,0),0,0)==0);
    fd=C(open,PATH,O_CREAT|O_RDWR|O_EXCL,0600);
    CHECK(fd>=3 && C(lseek,fd,LIMIT-1,0)==LIMIT-1 && C(write,fd,"Z",1)==1);
    CHECK(C(lseek,fd,LIMIT-PAGE,0)==LIMIT-PAGE && C(read,fd,data,1)==1 && !data[0]);
    CHECK(!C(close,fd,0,0) && !C(unlink,PATH,0,0));
    return 0;
}
