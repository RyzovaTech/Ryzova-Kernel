/* SPDX-License-Identifier: GPL-3.0-only */
/* The contiguous address reservation keeps checked syscall buffers usable.
 * Permission checks precede faults. Publish a page only after a full read. */
/* State RYZ_READY means local bytes. Larger values identify a peer
 * whose page at the same offset is immutable until ownership transfers.
 * The cooperative scheduler serializes all access to the peer table. */
#define COW_TAG(slot) (RYZ_READY+1U+(slot))
static int
cow_preserve(RyzAppSpace *vm,size_t page)
{
    RyzAppSpace *next=NULL,*p;
    unsigned int i;
    for(i=0;i<RYZ_COW_SLOTS;i++){
        p=vm->peer[i];
        if(!p || p->state[page]!=COW_TAG(vm->slot))continue;
        if(!next){
            next=p;
            memcpy(next->cow_bytes+page*RYZ_PAGE,vm->cow_bytes+page*RYZ_PAGE,RYZ_PAGE);
            next->state[page]=RYZ_READY;
        }else p->state[page]=(unsigned char)COW_TAG(next->slot);
    }
    return next!=NULL;
}

/* Checked syscall buffers must remain contiguous in the caller's arena.
 * Only materialize a borrowed page when a local pointer is required.
 * CPU single-page reads can use the original bytes directly. */
static void
cow_local(RyzAppSpace *vm,size_t page,int write)
{
    unsigned int tag=vm->state[page];
    if(tag>RYZ_READY){
        RyzAppSpace *owner=vm->peer[tag-COW_TAG(0)];
        memcpy(vm->cow_bytes+page*RYZ_PAGE,owner->cow_bytes+page*RYZ_PAGE,RYZ_PAGE);
        vm->state[page]=RYZ_READY;
        if(write)vm->write_copies++;
        else vm->read_copies++;
    }else if(write && tag==RYZ_READY && cow_preserve(vm,page))
        vm->write_copies++;
}

static int
app_fault(RyzLinuxMemory *m,size_t page)
{
    RyzAppSpace *vm=m->vm;
    unsigned int tag=vm->state[page],image;
    unsigned char *dst=m->bytes+page*RYZ_PAGE;
    uint64_t lo,hi,at,off;
    size_t n;
    const RyzElf64Segment *s;
    const RyzLinuxExec *g;

    if(tag&RYZ_READY)return 1;
    memset(dst,0,RYZ_PAGE);
    if(tag>=RYZ_GRANT){
        if(tag-RYZ_GRANT>=m->world->exec_count)return 0;
        g=&m->world->execs[tag-RYZ_GRANT];
        off=(uint64_t)vm->offset[page]*RYZ_PAGE;
        if(off>=g->size)return 0;
        n=g->size-(size_t)off;
        if(n>RYZ_PAGE)n=RYZ_PAGE;
        memcpy(dst,g->image+(size_t)off,n);
        vm->grant_faults++;
    }else if(tag){
        image=(tag-1)/RYZ_ELF64_MAX_LOAD;
        s=&vm->plans[image].loads[(tag-1)%RYZ_ELF64_MAX_LOAD];
        at=m->base+page*RYZ_PAGE;
        lo=at>s->address?at:s->address;
        hi=s->address+s->file_bytes;
        if(hi>at+RYZ_PAGE)hi=at+RYZ_PAGE;
        if(hi>lo){
            n=(size_t)(hi-lo);
            off=s->file_offset+(lo-s->address);
            dst+=(size_t)(lo-at);
            if(!image && vm->source){
                if(!vm->source->read(vm->source->context,off,dst,n))return 0;
                vm->read_bytes+=n;
            }else memcpy(dst,vm->images[image]+(size_t)off,n);
        }
        vm->elf_faults++;
    }
    vm->state[page]=RYZ_READY;
    vm->faults++;
    if(++vm->live>vm->peak)vm->peak=vm->live;
    return 1;
}

/* Release only runs of initialized pages. In particular a sparse mremap
 * must never send the holes between two touched pages to the host discard
 * operation. The source and destination are disjoint when moving. */
static void
app_retire(RyzLinuxMemory *m,size_t start,size_t count,size_t dest,int moving)
{
    RyzAppSpace *vm=m->vm;
    size_t i=0,first,n;
    /* Preserve other processes before dropping or relocating our bytes.
     * A borrower dropping its mapping owes no physical discard. */
    if(vm->cow_bytes)for(i=start;i<start+count;i++){
        if(vm->state[i]==RYZ_READY){
            if(cow_preserve(vm,i))vm->handoffs++;
        }else if(vm->state[i]>RYZ_READY){
            if(moving)cow_local(vm,i,0);
            else{
                vm->state[i]=0;
                vm->live--;
                vm->discarded++;
            }
        }
    }
    i=0;
    while(i<count){
        if(!(vm->state[start+i]&RYZ_READY)){
            vm->state[start+i++]=0;
            continue;
        }
        first=i;
        do i++;while(i<count && (vm->state[start+i]&RYZ_READY));
        n=i-first;
        if(moving){
            memcpy(m->bytes+(dest+first)*RYZ_PAGE,m->bytes+(start+first)*RYZ_PAGE,n*RYZ_PAGE);
            memset(vm->state+dest+first,RYZ_READY,n);
        }else{
            vm->live-=n;
            vm->discarded+=n;
        }
        memset(vm->state+start+first,0,n);
        if(vm->release)vm->release(m->bytes+(start+first)*RYZ_PAGE,n*RYZ_PAGE);
    }
}

/* Forget provenance on MAP_FIXED, shrink, unmap and DONTNEED.
 * Fresh anonymous reads return zero even when host discard is unavailable. */
static void
app_reset(RyzLinuxMemory *m,uint64_t lo,uint64_t hi)
{
    size_t src=(size_t)(lo-m->base),bytes=(size_t)(hi-lo);
    if(m->vm)app_retire(m,src/RYZ_PAGE,bytes/RYZ_PAGE,0,0);
    else memset(m->bytes+src,0,bytes);
}

/* mremap relocates only private or memfd pages. Moved pages retain their charge. */
static void
app_move(RyzLinuxMemory *m,uint64_t lo,uint64_t to,uint64_t old)
{
    size_t src=(size_t)(lo-m->base),dst=(size_t)(to-m->base);
    if(m->vm)app_retire(m,src/RYZ_PAGE,(size_t)old/RYZ_PAGE,dst/RYZ_PAGE,1);
    else{
        memcpy(m->bytes+dst,m->bytes+src,(size_t)old);
        memset(m->bytes+src,0,(size_t)old);
    }
}
