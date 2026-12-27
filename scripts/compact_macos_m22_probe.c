/* SPDX-License-Identifier: GPL-3.0-only */
/* Run this unchanged on the Mac, then replay the same thin Mach-O under
 * a 1 MiB pager. The standard input and the file are distinct grants. */
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/uio.h>
#include <unistd.h>

int
main(int argc,char **argv)
{
    char *a,*guard,*b;
    struct iovec v[3];
    int fd,alias,other;
    if(argc!=3 || argv[3] || strcmp(argv[1],"sample.bin") || strlen(argv[2])!=4)
        return 11;
    a=calloc(3,4096);
    guard=malloc(4096);
    if(!a || !guard || a[8193])return 12;
    memset(guard,42,4096);
    fd=open(argv[1],O_RDONLY);
    if(fd<0)return 13;
    alias=dup(fd);
    other=open(argv[1],O_RDONLY);
    if(alias<0 || other<0 || lseek(fd,4093,SEEK_SET)!=4093)return 14;
    v[0].iov_base=a+4094;
    v[0].iov_len=3;
    v[1].iov_base=a+4097;
    v[1].iov_len=5;
    if(readv(alias,v,2)!=8 || lseek(fd,0,SEEK_CUR)!=4101 ||
       pread(fd,a,4,0)!=4 || lseek(alias,0,SEEK_CUR)!=4101 ||
       read(other,a+4,4)!=4 || memcmp(a,a+4,4) || memcmp(a,argv[2],4))return 15;
    if(close(alias) || close(other) || close(fd))return 16;
    if(read(fd,a,1)!=-1 || errno!=EBADF)return 17;
    if(read(0,a+8191,8)!=8)return 18;

    /* The guard makes the original allocation unable to grow in place.
     * The moved data includes the two cross-frame reads. */
    b=realloc(a,3*1024*1024);
    if(!b || guard[4095]!=42)return 19;
    memmove(b+1,b,9000);
    memcpy(b+3*1024*1024-8,b+8192,8);
    if(memcmp(b+4095,"Ryzova22",8))return 20;
    v[0].iov_base=b+1;
    v[0].iov_len=4;
    v[1].iov_base=b+4095;
    v[1].iov_len=8;
    v[2].iov_base=b+3*1024*1024-8;
    v[2].iov_len=8;
    if(writev(1,v,3)!=20)return 21;
    free(b);
    free(guard);
    return 0;
}
