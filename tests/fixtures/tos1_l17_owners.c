/* SPDX-License-Identifier: GPL-3.0-only */
/* Exercise peer lifetimes deterministically, independently of scheduling. */
#include <assert.h>
#include <stdlib.h>
#include "process.h"

#define N (16*RYZ_PAGE)
static RyzLinuxMemory parent,child,grand,extra;
static unsigned char a[N],b[N],c[N],d[N];

static void drop(RyzLinuxMemory *m)
{
    ryz_memory_drop(m);
    free(m->vm);
    m->vm=NULL;
    memset(m->bytes,0xff,N);
}

static unsigned read_at(RyzLinuxMemory *m,unsigned i)
{
    assert(ryz_memory_read(m,m->base+i*RYZ_PAGE,1));
    return m->bytes[i*RYZ_PAGE];
}

int main(void)
{
    unsigned i;
    RyzLinuxRegs r={0};
    uint64_t start=0x400000;
    parent.vm=calloc(1,sizeof *parent.vm);
    assert(parent.vm);
    parent.vm->cow_bytes=parent.bytes=a;
    parent.base=parent.heap=parent.brk=start;
    parent.size=N;
    parent.stack=start+N;
    parent.dynamic=1;
    r.rax=9;r.rsi=6*RYZ_PAGE;r.rdx=3;r.r10=34;r.r8=UINT64_MAX;
    start=ryz_memory_call(&parent,&r);
    assert(start==parent.base+9*RYZ_PAGE);
    for(i=9;i<15;i++){
        assert(ryz_memory_write(&parent,parent.base+i*RYZ_PAGE,1));
        a[i*RYZ_PAGE]=(unsigned char)i;
    }
    assert(ryz_memory_fork(&child,&parent,b));
    assert(ryz_memory_fork(&grand,&child,c));
    assert(!ryz_memory_fork(&extra,&grand,d));
    assert(child.vm->shared==6 && grand.vm->shared==6);
    /* A failed cross-page access must leave both loans intact. */
    grand.vm->pages[10]&=~RYZ_WRITE;
    assert(!ryz_memory_write(&grand,start+RYZ_PAGE-1,2));
    assert(!grand.vm->write_copies);
    grand.vm->pages[10]|=RYZ_WRITE;
    assert(ryz_memory_write(&grand,start+RYZ_PAGE-1,2));
    c[10*RYZ_PAGE]=42;
    assert(grand.vm->write_copies==2);
    /* An owner write must transfer the old bytes to exactly one peer. */
    assert(ryz_memory_write(&parent,start+2*RYZ_PAGE,1));
    a[11*RYZ_PAGE]=101;
    assert(parent.vm->write_copies==1);
    assert(ryz_memory_write(&child,start+2*RYZ_PAGE,1));
    b[11*RYZ_PAGE]=102;
    assert(read_at(&grand,11)==11);
    /* Discard only the borrower's view. */
    r.rax=28;r.rdi=start+3*RYZ_PAGE;r.rsi=RYZ_PAGE;r.rdx=4;
    assert(!ryz_memory_call(&grand,&r) && read_at(&grand,12)==0);
    assert(read_at(&parent,12)==12);
    /* Replacing the owner's page must retain both old snapshots. */
    r.rax=9;r.rdi=start+4*RYZ_PAGE;r.rsi=RYZ_PAGE;r.rdx=3;r.r10=50;
    assert(ryz_memory_call(&parent,&r)==(int64_t)r.rdi);
    assert(read_at(&parent,13)==0 && parent.vm->handoffs==1);
    drop(&parent);
    assert(read_at(&child,10)==10 && read_at(&grand,10)==42);
    assert(read_at(&child,11)==102 && read_at(&child,12)==12);
    assert(read_at(&grand,13)==13);
    /* Reuse the dead owner's slot, then move a borrowed mapping. */
    assert(ryz_memory_fork(&extra,&grand,d));
    r.rax=25;r.rdi=start;r.rsi=6*RYZ_PAGE;r.rdx=7*RYZ_PAGE;r.r10=1;
    assert(ryz_memory_call(&extra,&r)==(int64_t)(parent.base+2*RYZ_PAGE));
    drop(&child);
    drop(&grand);
    assert(read_at(&extra,2)==9 && read_at(&extra,3)==42);
    assert(read_at(&extra,4)==11 && read_at(&extra,5)==0);
    assert(read_at(&extra,6)==13 && read_at(&extra,7)==14 && read_at(&extra,8)==0);
    drop(&extra);
    return 0;
}
