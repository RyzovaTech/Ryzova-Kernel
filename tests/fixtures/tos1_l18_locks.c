/* SPDX-License-Identifier: GPL-3.0-only */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <sys/syscall.h>
#include <unistd.h>

#define CHECK(test) do { if(!(test))return __LINE__; } while(0)
static long call(long nr,long a,long b,long c)
{
    long result;
    register long d __asm__("r10")=0;
    register long e __asm__("r8")=0;
    __asm__ volatile("syscall":"=a"(result):"a"(nr),"D"(a),"S"(b),"d"(c),"r"(d),"r"(e):
                     "rcx","r11","memory");
    return result;
}
#define SYS(n,a,b,c) call(SYS_##n,(long)(a),(long)(b),(long)(c))
static long set(int fd,int type,long start,long len,int whence)
{
    struct flock l={.l_type=type,.l_whence=whence,.l_start=start,.l_len=len};
    return SYS(fcntl,fd,F_SETLK,&l);
}
static int check_child(int fd,long start,long len,int type,long lo,long size)
{
    long owner=SYS(getpid,0,0,0),pid=SYS(fork,0,0,0);
    int status=1;
    CHECK(pid>=0);
    if(!pid){
        struct flock q={.l_type=F_WRLCK,.l_start=start,.l_len=len};
        CHECK(SYS(fcntl,fd,F_GETLK,&q)==0 && q.l_type==type);
        if(type!=F_UNLCK){
            CHECK(q.l_pid==owner && q.l_whence==SEEK_SET && q.l_start==lo && q.l_len==size);
            CHECK(set(fd,F_WRLCK,start,len,0)==-EAGAIN);
        }else CHECK(!set(fd,F_WRLCK,start,len,0));
        if(type==F_RDLCK)CHECK(!set(fd,F_RDLCK,start,len,0));
        if(type==F_WRLCK)CHECK(set(fd,F_RDLCK,start,len,0)==-EAGAIN);
        SYS(exit,0,0,0);
    }
    CHECK(SYS(wait4,pid,&status,0)==pid && !status);
    return 0;
}

long app_main(long argc,char **argv)
{
    int fd,other,i;
    long mode;
    struct flock q={.l_type=F_WRLCK,.l_len=1};
    CHECK(argc>=3);
    mode=argv[1][0];
    fd=SYS(open,argv[2],O_RDWR,0);
    CHECK(fd>=3);
    if(mode=='d')return set(fd,F_WRLCK,0,1,0)==-EINVAL?0:1;
    if(mode=='r'){
        CHECK(!set(fd,F_RDLCK,0,32,0));
        CHECK(!set(fd,F_WRLCK,8,16,0));
        CHECK(!SYS(fcntl,fd,F_GETLK,&q) && q.l_type==F_UNLCK);
        CHECK(!check_child(fd,0,4,F_RDLCK,0,8));
        CHECK(!check_child(fd,8,8,F_WRLCK,8,16));
        CHECK(!set(fd,F_UNLCK,20,-8,0));
        CHECK(!check_child(fd,12,8,F_UNLCK,0,0));
        CHECK(!check_child(fd,20,4,F_WRLCK,20,4));
        CHECK(!set(fd,F_RDLCK,8,16,0));
        CHECK(!check_child(fd,16,1,F_RDLCK,0,32));
        CHECK(!set(fd,F_UNLCK,0,0,0));
        CHECK(SYS(lseek,fd,8,SEEK_SET)==8);
        CHECK(!set(fd,F_WRLCK,-3,3,SEEK_CUR));
        CHECK(!check_child(fd,5,1,F_WRLCK,5,3));
        CHECK(!set(fd,F_WRLCK,2,0,SEEK_END));
        CHECK(!check_child(fd,1L<<30,512,F_WRLCK,18,0));
    }else if(mode=='a'){
        CHECK(argc==4);
        other=SYS(open,argv[3],O_RDWR,0);
        CHECK(other>=3);
        CHECK(!set(fd,F_WRLCK,0,0,0));
        CHECK(!check_child(other,0,1,F_WRLCK,0,0));
        CHECK(!SYS(close,other,0,0));
        CHECK(!check_child(fd,0,1,F_UNLCK,0,0));
        CHECK(!set(fd,F_WRLCK,0,0,0)); /* child exit released its locks */
        other=SYS(dup,fd,0,0);
        CHECK(other>=3 && SYS(dup2,fd,other,0)==other);
        CHECK(!check_child(fd,0,1,F_UNLCK,0,0));
    }else if(mode=='e'){
        other=SYS(open,argv[2],O_RDONLY,0);
        CHECK(other>=3);
        CHECK(set(other,F_WRLCK,0,1,0)==-EBADF);
        CHECK(SYS(fcntl,fd,F_SETLK,1)==-EFAULT);
        CHECK(SYS(fcntl,fd,F_GETLK,1)==-EFAULT);
        CHECK(set(fd,F_RDLCK,-1,0,0)==-EINVAL);
        CHECK(set(fd,F_RDLCK,1,-2,0)==-EINVAL);
        CHECK(set(fd,F_RDLCK,INT64_MAX,2,0)==-EOVERFLOW);
        CHECK(set(fd,F_RDLCK,1,0,3)==-EINVAL);
        CHECK(!check_child(fd,0,0,F_UNLCK,0,0));
    }else if(mode=='x' || mode=='y'){
        char *args[]={argv[3],mode=='x'?"c":"k",argv[2],0};
        CHECK(argc==4);
        CHECK(!set(fd,F_WRLCK,0,10,0));
        if(mode=='x')CHECK(!SYS(fcntl,fd,F_SETFD,FD_CLOEXEC));
        SYS(execve,argv[3],args,0);
        return __LINE__;
    }else if(mode=='c' || mode=='k'){
        CHECK(!check_child(fd,0,1,mode=='c'?F_UNLCK:F_WRLCK,0,10));
    }else if(mode=='f'){
        for(i=0;i<64;i++)CHECK(!set(fd,F_WRLCK,4*i,3,0));
        CHECK(set(fd,F_WRLCK,260,1,0)==-ENOLCK);
        CHECK(set(fd,F_UNLCK,1,1,0)==-ENOLCK);
        CHECK(!check_child(fd,1,1,F_WRLCK,0,3));
        CHECK(!set(fd,F_WRLCK,0,0,0));
        CHECK(!check_child(fd,200,1,F_WRLCK,0,0));
    }else if(mode=='s'){
        CHECK(!set(fd,F_WRLCK,0,0,0));
        CHECK(SYS(fsync,fd,0,0)==-EOPNOTSUPP);
        CHECK(SYS(fdatasync,fd,0,0)==-EOPNOTSUPP);
    }else if(mode=='v'){
        CHECK(!set(fd,F_RDLCK,0,1,0));
        CHECK(!SYS(prctl,0x46534e53,1,0));
        CHECK(set(fd,F_WRLCK,1,1,0)==-EACCES);
    }else return 2;
    CHECK(SYS(write,1,"locks OK\n",9)==9);
    return 0;
}
