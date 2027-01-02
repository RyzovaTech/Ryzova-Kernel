/* SPDX-License-Identifier: GPL-3.0-only */
/* Faults apply only to the Linux-host test executable. */
#define _GNU_SOURCE
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
extern int __real_fsync(int);
extern ssize_t __real_pwrite(int,const void *,size_t,off_t);

int __wrap_fsync(int fd)
{
    static int count;
    const char *fail=getenv("L21_FAULT");
    count++;
    if(fail && count==1 && !strcmp(fail,"before")){
        errno=EIO;
        return -1;
    }
    if(fail && count==2 && !strcmp(fail,"lost")){
        /* Commit persisted, response lost. The launcher must fail. */
        if(__real_fsync(fd))return -1;
        errno=EIO;
        return -1;
    }
    return __real_fsync(fd);
}
ssize_t __wrap_pwrite(int fd,const void *p,size_t n,off_t pos)
{
    const char *fail=getenv("L21_FAULT");
    if(fail && n==65536 && pos>=655360 && pos<1310720 &&
       !strncmp(fail,"v8-",3) && fail[3]=='0'+(pos-655360)/65536)
        return __real_pwrite(fd,p,512,pos);
    /* Tear each possible V7 publication chunk independently. */
    if(fail && n==65536 && pos>=327680 && pos<655360 &&
       !strncmp(fail,"v7-",3) && fail[3]=='0'+(pos-327680)/65536)
        return __real_pwrite(fd,p,512,pos);
    /* Tear each possible V6 publication chunk independently. */
    if(fail && n==65536 && pos>=262144 && pos<524288 &&
       !strncmp(fail,"v6-",3) && fail[3]=='0'+(pos-262144)/65536)
        return __real_pwrite(fd,p,512,pos);
    /* V5 publishes its inactive bank in two 64 KiB transfers. */
    if(fail && n==65536 && ((pos==131072 && !strcmp(fail,"v5head")) ||
                            (pos==196608 && !strcmp(fail,"v5tail"))))
        return __real_pwrite(fd,p,512,pos);
    if(fail && (n==32768 || n==65536) && pos<2*(off_t)n && !strcmp(fail,"tear"))
        return __real_pwrite(fd,p,512,pos);
    if(fail && (n==4096 || n==32768) && pos>=65536 && !strcmp(fail,"data"))
        return __real_pwrite(fd,p,512,pos);
    return __real_pwrite(fd,p,n,pos);
}
