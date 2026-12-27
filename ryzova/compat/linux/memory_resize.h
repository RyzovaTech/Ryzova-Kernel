/* SPDX-License-Identifier: GPL-3.0-only */
/* Track boundaries separately from protection bits. Two adjacent anonymous
 * mappings can have identical permissions and still be distinct objects. */
#define VM_PRIVATE 1U
#define VM_MEMFD 2U
#define VM_FIRST 4U

static void
vm_region(RyzLinuxMemory *m,uint64_t lo,uint64_t hi,unsigned kind)
{
    size_t start=(size_t)((lo-m->base)/RYZ_PAGE);
    size_t end=(size_t)((hi-m->base)/RYZ_PAGE);
    memset(VM_REGION(m)+start,kind,end-start);
    if(kind)VM_REGION(m)[start]|=VM_FIRST;
    if(end<m->size/RYZ_PAGE && VM_REGION(m)[end])VM_REGION(m)[end]|=VM_FIRST;
}

static int64_t
vm_discard(RyzLinuxMemory *m,const RyzLinuxRegs *r)
{
    uint64_t lo=r->rdi,n=r->rsi,hi,i;
    unsigned kind;
    if(r->rdx!=4 || (lo&(RYZ_PAGE-1)) || n>UINT64_MAX-(RYZ_PAGE-1))return -22;
    if(!n)return 0;
    n=alignpage(n);
    if(lo>UINT64_MAX-n)return -22;
    if(lo<m->base || n>m->size || lo-m->base>m->size-n)return -12;
    hi=lo+n;
    /* Validate the entire request before discarding a single byte. */
    for(i=(lo-m->base)/RYZ_PAGE;i<(hi-m->base)/RYZ_PAGE;i++){
        if(!(VM_PAGES(m)[i]&RYZ_MAP))return -12;
        kind=VM_REGION(m)[i]&~VM_FIRST;
        if(kind!=VM_PRIVATE && kind!=VM_MEMFD)return -22;
    }
    ryz_memory_commit(m,1);
    for(i=0;i<m->file_count;i++){
        RyzFilePage *f=&m->filepages[i];
        if(f->page>=lo && f->page<hi)f->detached=0;
    }
    /* The arena remains allocated. File-backed reads refresh from the
     * inode, including private pages that just lost their COW overlay. */
    app_reset(m,lo,hi);
    return 0;
}

/* Find a disjoint range so the original can remain live until admission
 * succeeds. The guard below the stack and the brk area are never candidates. */
static uint64_t
vm_gap(RyzLinuxMemory *m,uint64_t n)
{
    uint64_t floor=alignpage(m->brk),at=m->stack-RYZ_PAGE,run=0;
    while(at>floor){
        at-=RYZ_PAGE;
        if(VM_PAGES(m)[(at-m->base)/RYZ_PAGE])run=0;
        else if((run+=RYZ_PAGE)==n)return at;
    }
    return 0;
}

static int64_t
vm_resize(RyzLinuxMemory *m,const RyzLinuxRegs *r)
{
    uint64_t lo=r->rdi,old=r->rsi,n=r->rdx,top=m->stack-RYZ_PAGE;
    uint64_t end,to,i,first,limit;
    unsigned kind,flags;
    RyzFilePage *head=NULL,*f;
    if((lo&(RYZ_PAGE-1)) || !old || !n || (r->r10&~UINT64_C(1)))return -22;
    if(old>m->size || n>m->size)return -12;
    old=alignpage(old);
    n=alignpage(n);
    if(lo<alignpage(m->brk) || lo>=top || old>top-lo)return -14;
    end=lo+old;
    first=(lo-m->base)/RYZ_PAGE;
    limit=(end-m->base)/RYZ_PAGE;
    kind=VM_REGION(m)[first]&~VM_FIRST;
    if(!(VM_REGION(m)[first]&VM_FIRST) || (kind!=VM_PRIVATE && kind!=VM_MEMFD))return -14;
    flags=VM_PAGES(m)[first];
    for(i=first+1;i<limit;i++)
        if(VM_REGION(m)[i]!=kind || VM_PAGES(m)[i]!=flags)return -14;
    if(VM_REGION(m)[limit] && !(VM_REGION(m)[limit]&VM_FIRST))return -14;
    if(old==n)return (int64_t)lo;
    if(n<old){
        file_unbind(m,lo+n,end);
        mark(m,lo+n,end,0);
        vm_region(m,lo+n,end,0);
        app_reset(m,lo+n,end);
        return (int64_t)lo;
    }

    /* Account the final mapping once, even if relocation is required. */
    if(!address_fits(m,lo,end,n))return -12;
    to=lo;
    if(n>top-lo || !freepages(m,end,lo+n)){
        if(!(r->r10&1))return -12;
        to=vm_gap(m,n);
        if(!to)return -12;
    }
    if(kind==VM_MEMFD){
        if((n-old)/RYZ_PAGE>RYZ_FILEMAP_PAGES-m->file_count)return -12;
        for(i=0;i<m->file_count;i++)
            if(m->filepages[i].page==lo){head=&m->filepages[i];break;}
        if(!head || head->offset>UINT64_MAX-n)return -14;
    }

    /* No allocations or fallible operations below this point. Retain the
     * inode and offset for shared futex keys and any private dirty pages. */
    ryz_memory_commit(m,1);
    if(to!=lo){
        app_move(m,lo,to,old);
        mark(m,lo,end,0);
        vm_region(m,lo,end,0);
        if(head)for(i=0;i<m->file_count;i++){
            f=&m->filepages[i];
            if(f->page>=lo && f->page<end)f->page=to+(f->page-lo);
        }
    }
    app_reset(m,to+old,to+n);
    mark(m,to,to+n,flags);
    vm_region(m,to,to+n,kind);
    if(head)for(i=old;i<n;i+=RYZ_PAGE){
        f=&m->filepages[m->file_count++];
        memset(f,0,sizeof *f);
        f->page=to+i;
        f->offset=head->offset+i;
        f->vnode=head->vnode;
        f->private_map=head->private_map;
        f->maywrite=head->maywrite;
        file_hold(m->world,f,1);
    }
    return (int64_t)to;
}
