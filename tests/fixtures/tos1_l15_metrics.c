/* SPDX-License-Identifier: GPL-3.0-only */
/* Linux shared library exercising growth, sparse or dense touches, and reuse. */
#define _GNU_SOURCE
#include <sys/mman.h>
#include <stddef.h>

long l15_measure(int dense)
{
    const size_t mib=1024*1024, n=224*mib;
    size_t i,step=dense?4096:mib;
    long total=0;
    unsigned char *initial,*data;
    initial=mmap(NULL,8*mib,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    if(initial==MAP_FAILED)return -1;
    initial[0]=19;
    initial[8*mib-1]=23;
    data=mremap(initial,8*mib,n,MREMAP_MAYMOVE);
    if(data==MAP_FAILED){
        munmap(initial,8*mib);
        return -2;
    }
    if(data[0]!=19 || data[8*mib-1]!=23 || data[n-1])goto fail;
    for(i=0;i<n;i+=step){
        if(i && data[i])goto fail;
        data[i]=(unsigned char)(1+i/step%127);
    }
    for(i=0;i<n;i+=step)total+=data[i];
    if(madvise(data,n,MADV_DONTNEED))goto fail;
    if(data[0] || data[8*mib-1] || data[n-step])goto fail;
    if(munmap(data,n))return -3;
    return total;
fail:
    munmap(data,n);
    return -4;
}
