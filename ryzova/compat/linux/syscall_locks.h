/* SPDX-License-Identifier: GPL-3.0-only */
/* Nonblocking AMD64 record locks for cooperative processes in ONE job.
 * No host fcntl calls. The launcher must have exclusive use of the tree.
 * Intervals are half-open, with the endpoint 2^63 denoting through EOF. */
#define RECORD_END (UINT64_C(1)<<63)
static int
record_file(const RyzRecord *a,const RyzFsOpen *o)
{
    return a->device==o->device && a->inode==o->inode;
}

/* POSIX locks belong to the process, not to the open description.
 * Closing even a different descriptor for this inode drops all its locks. */
static void
record_close(RyzLinuxProcess *p,const RyzLinuxFD *f)
{
    RyzLinuxWorld *w=p->world;
    RyzFsOpen *o;
    unsigned i=0;
    if(!w || !w->record_count || !f->open || f->node!=RYZ_NS_RESOURCE)return;
    o=&w->resource_open[f->description-1];
    while(i<w->record_count){
        RyzRecord *a=&w->records[i];
        if(a->pid==p->tgid && record_file(a,o))*a=w->records[--w->record_count];
        else i++;
    }
}

/* Build a replacement off to the side. At most one old interval can
 * split into two. A failed split or insertion must preserve every lock. */
static int
record_replace(RyzLinuxWorld *w,RyzRecord range)
{
    unsigned i,n=0;
    RyzRecord *next=w->record_stage;
    for(i=0;i<w->record_count;i++){
        RyzRecord a=w->records[i];
        if(a.device!=range.device || a.inode!=range.inode || a.pid!=range.pid ||
           a.end<range.start || a.start>range.end){
            next[n++]=a;
        }else if(a.type==range.type){
            if(a.start<range.start)range.start=a.start;
            if(a.end>range.end)range.end=a.end;
        }else{
            if(a.start<range.start){next[n]=a;next[n++].end=range.start;}
            if(a.end>range.end){next[n]=a;next[n++].start=range.end;}
        }
    }
    if(range.type!=2)next[n++]=range;
    if(n>RYZ_RECORD_MAX || (n>RYZ_DEFAULT_RECORDS &&
       (!w->resources || w->resources->store_mib!=RYZ_STORE_MIB_V8)))return -37; /* ENOLCK */
    memcpy(w->records,next,n*sizeof(*next));
    w->record_count=n;
    return 0;
}

static int64_t
record_call(RyzLinuxProcess *p,const RyzLinuxRegs *r)
{
    RyzLinuxWorld *w=p->world;
    RyzLinuxFD *f=&p->fds[r->rdi];
    RyzFsOpen *o=&w->resource_open[f->description-1];
    RyzRecord req,*first=NULL,*a;
    RyzFsCall c;
    unsigned char *b;
    unsigned i,whence;
    uint64_t start,length,base=0;
    int64_t error;

    if(o->directory)return -22;
    error=resource_rights(p,o->mount,1);
    if(error)return error;
    if(!buffer(p,r->rdx,32,0,&b))return -14;
    req.type=b[0]|((unsigned)b[1]<<8);
    whence=b[2]|((unsigned)b[3]<<8);
    start=word64(b+8);
    length=word64(b+16);
    if(req.type>2 || (req.type==2 && r->rsi==5) || whence>2)return -22;
    if(r->rsi==6){
        if((req.type==0 && f->mode==1) || (req.type==1 && !f->mode))return -9;
        if(req.type==1){
            error=resource_rights(p,o->mount,2);
            if(error)return error;
        }
    }
    if(whence==1)base=f->offset;
    if(whence==2){
        memset(&c,0,sizeof c);
        c.handle=o->handle;c.path=resource_relative(w,o->mount,o->path);
        c.operation=RYZ_FS_STAT;
        error=resource_call(p,o->mount,1,&c);
        if(error<0)return error;
        base=c.stat.size;
    }
    if(start>=RECORD_END && -start>base)return -22;
    start+=base;
    if(start>=RECORD_END)return -75;
    req.start=start;
    if(length>=RECORD_END){
        if(-length>start)return -22;
        req.start=start+length;
        req.end=start;
    }else{
        if(length>RECORD_END-start)return -75;
        req.end=length?start+length:RECORD_END;
    }
    req.pid=p->tgid;req.inode=o->inode;req.device=o->device;
    if(req.type!=2)for(i=0;i<w->record_count;i++){
        a=&w->records[i];
        if(a->pid!=req.pid && (a->type || req.type) && record_file(a,o) &&
           a->start<req.end && req.start<a->end && (!first || a->start<first->start))first=a;
    }
    if(r->rsi==6)return first?-11:record_replace(w,req);
    if(!buffer(p,r->rdx,32,1,&b))return -14;
    if(!first){encode(b,2,2);return 0;}
    encode(b,first->type,2);
    encode(b+2,0,2);
    encode(b+8,first->start,8);
    encode(b+16,first->end==RECORD_END?0:first->end-first->start,8);
    encode(b+24,first->pid,4);
    return 0;
}
