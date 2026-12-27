/* SPDX-License-Identifier: GPL-3.0-only */
/* A slot points to a launch-local open description. Duplication shares
 * the offset. Opening the exact same grant again gets a new offset. */
static int
m22_grant(Mac22 *p)
{
#ifdef CW_PLAN9
    Dir *d;
    p->file=open(p->options.path,OREAD);
    if(p->file<0)return 0;
    d=dirfstat(p->file);
    if(!d)return 0;
    if((d->mode&DMDIR) || d->length<0){free(d);return 0;}
    p->length=d->length;
    free(d);
#else
    struct stat st;
    p->file=open(p->options.path,O_RDONLY|O_NONBLOCK);
    if(p->file<0 || fstat(p->file,&st) || !S_ISREG(st.st_mode) || st.st_size<0)return 0;
    p->length=st.st_size;
#endif
    return 1;
}

static void
m22_attach(Mac22 *p,unsigned fd,unsigned kind,unsigned pipe)
{
    unsigned i;
    Mac22Fd *d;
    /* At least one description is free whenever a slot is free. */
    for(i=0;i<M22Fds;i++){
        d=&p->description[i];
        if(d->refs)continue;
        memset(d,0,sizeof *d);
        d->refs=1;
        d->nonblock=0;
        d->offset=0;
        d->kind=kind;
        d->pipe=pipe;
        p->fd[fd]=d;
        if(kind==M22Reader)p->pipes[pipe].readers++;
        if(kind==M22Writer)p->pipes[pipe].writers++;
        return;
    }
}

#include "m23_nodes.h"

static void
m22_close(Mac22 *p,unsigned fd)
{
    Mac22Fd *d=p->fd[fd];
    unsigned i;
    for(i=0;i<M23Streams;i++)
        if(p->streams[i].fd==fd)p->streams[i].description=NULL;
    p->cloexec&=~(1U<<fd);
    p->fd[fd]=NULL;
    if(--d->refs)return;
    if(d->node)m23_release(p->world,d->node);
    if(d->kind==M22Reader)p->pipes[d->pipe].readers--;
    if(d->kind==M22Writer)p->pipes[d->pipe].writers--;
}

static unsigned
m22_slot(Mac22 *p,unsigned start)
{
    while(start<M22Fds && p->fd[start])start++;
    return start;
}

static int
m22_pipe(M20Graph *g,uint64_t dest,Mac21Word *r)
{
    Mac22 *p=g->posix;
    unsigned i,rd=m22_slot(p,0),wr=m22_slot(p,rd+1);
    for(i=0;i<M22Pipes;i++)if(!p->pipes[i].readers && !p->pipes[i].writers)break;
    if(wr>=M22Fds || i==M22Pipes)return m22_errno(g,r,UINT64_MAX,24);
    if(!m22_span(g,dest,8,PgW))return m22_errno(g,r,UINT64_MAX,14);
    if(!m22_store(g,dest,rd+((uint64_t)wr<<32),8))return 0;
    p->pipes[i].used=p->pipes[i].head=0;
    m22_attach(p,rd,M22Reader,i);
    m22_attach(p,wr,M22Writer,i);
    return 1;
}

static int
m22_open(M20Graph *g,uint64_t path,unsigned flags,Mac21Word *r)
{
    Mac22 *p=g->posix;
    unsigned i,fd;
    unsigned char c;
    if(p->file<0)return m22_errno(g,r,UINT64_MAX,2);
    for(i=0;i<=255;i++){
        if(!m22_span(g,path+i,1,PgR))return m22_errno(g,r,UINT64_MAX,14);
        if(!m22_copy(g,path+i,&c,1,PgR))return 0;
        if(c!=(unsigned char)p->options.alias[i])return m22_errno(g,r,UINT64_MAX,2);
        if(!c)break;
    }
    if(flags&~0x01000000U)return m22_errno(g,r,UINT64_MAX,13);
    fd=m22_slot(p,0);
    if(fd==M22Fds)return m22_errno(g,r,UINT64_MAX,24);
    m22_attach(p,fd,M22File,0);
    if(flags)p->cloexec|=1U<<fd;
    p->opens++;
    *r=fd;
    return 1;
}

static int
m22_seek(M20Graph *g,Mac22Fd *d,uint64_t delta,unsigned whence,Mac21Word *r)
{
    uint64_t origin;
    if(d->kind!=M22File && d->kind!=M23Local)return m22_errno(g,r,UINT64_MAX,29);
    if(d->node && d->node->dir)return m22_errno(g,r,UINT64_MAX,21);
    if(whence>2)return m22_errno(g,r,UINT64_MAX,22);
    origin=whence==0?0:whence==1?d->offset:d->node?d->node->size:g->posix->length;
    /* Both origin and a valid result must fit a signed Darwin off_t. */
    if((origin+delta)>>63)return m22_errno(g,r,UINT64_MAX,22);
    *r=d->offset=origin+delta;
    return 1;
}

typedef struct Mac22Vec Mac22Vec;
struct Mac22Vec { uint64_t at, size; };

/* Validate the entire vector before consuming input or publishing output.
 * The vector itself can alias a destination and must be snapshotted. */
static int
m22_io(M20Graph *g,Mac22Fd *d,Mac22Vec *v,unsigned count,int writing,
       int positioned,uint64_t offset,Mac21Word *r)
{
    Mac22 *p=g->posix;
    Mac22Pipe *q=&p->pipes[d->pipe];
    unsigned i,total=0,n,k,pos,done=0,available;
    unsigned char *buf=p->buf;
    long got;
    int ring=d->kind==M22Reader || d->kind==M22Writer;
    if(d->kind==M23Local){
        if(d->node->dir)return m22_errno(g,r,UINT64_MAX,21);
        if((writing && !d->access) || (!writing && d->access==1))
            return m22_errno(g,r,UINT64_MAX,9);
    }else if(writing!=(d->kind==M22Output || d->kind==M22Error || d->kind==M22Writer))
        return m22_errno(g,r,UINT64_MAX,9);
    if(positioned && d->kind!=M22File && d->kind!=M23Local)return m22_errno(g,r,UINT64_MAX,29);
    if(positioned && offset>>63)return m22_errno(g,r,UINT64_MAX,22);
    if(!positioned)offset=d->offset;
    for(i=0;i<count;i++){
        if(v[i].size>M22IOLimit-total)return m22_errno(g,r,UINT64_MAX,22);
        if(!m22_span(g,v[i].at,v[i].size,writing?PgR:PgW))return m22_errno(g,r,UINT64_MAX,14);
        total+=(unsigned)v[i].size;
    }
    if(!total)return 1;
    if(d->kind==M23Local){
        if(!writing){
            if(offset>=d->node->size)return 1;
            if(total>d->node->size-offset)total=(unsigned)(d->node->size-offset);
        }else{
            if(!positioned && d->append)offset=d->node->size;
            if(offset>M23Size-total)return m22_errno(g,r,UINT64_MAX,27);
        }
    }
    if(d->kind==M22Input && !p->options.input)return 1;
    if(d->kind==M22File){
        if(offset>=p->length)return 1;
        if(total>p->length-offset)total=(unsigned)(p->length-offset);
    }
    if(ring){
        if(writing && !q->readers)return m22_errno(g,r,UINT64_MAX,32);
        if(!writing && !q->used && !q->writers)return 1;
        available=writing?M22PipeSize-q->used:q->used;
        if(!available || (writing && total<=512 && total>available))
            return m22_errno(g,r,UINT64_MAX,35);
        if(total>available)total=available;
    }
    if(total>M22IOLimit-p->input-p->output-p->moved){
        g->error="posix-io-budget";
        return 0;
    }
    if(d->kind==M23Local && writing && !m23_reserve(p->world,d->node,offset,total))
        return m22_errno(g,r,UINT64_MAX,28);
    for(i=0;i<count && done<total;i++){
        while(v[i].size && done<total){
            n=total-done;
            if(n>PgSize)n=PgSize;
            if(n>v[i].size)n=(unsigned)v[i].size;
            if(writing && !m22_copy(g,v[i].at,buf,n,PgR))return 0;
            if(d->kind==M23Local){
                m23_transfer(d->node,offset+done,buf,n,writing);
                got=n;
                if(writing)p->output+=n;
                else p->input+=n;
            }else if(ring){
                pos=writing?(q->head+q->used)%M22PipeSize:q->head;
                k=M22PipeSize-pos;
                if(k>n)k=n;
                if(writing){
                    memmove(q->data+pos,buf,k);
                    memmove(q->data,buf+k,n-k);
                    q->used+=n;
                }else{
                    memmove(buf,q->data+pos,k);
                    memmove(buf+k,q->data,n-k);
                    q->used-=n;
                    q->head=(q->head+n)%M22PipeSize;
                }
                got=n;
                p->moved+=n;
            }else{
                if(writing)got=write(d->kind==M22Output?1:2,buf,n);
                else if(d->kind==M22File)got=pread(p->file,buf,n,offset+done);
                else got=read(0,buf,n);
                if(got<0){
                    if(done){*r=done;return 1;}
                    return m22_errno(g,r,UINT64_MAX,5);
                }
                if(!got){*r=done;return 1;}
                if(writing)p->output+=got;
                else p->input+=got;
            }
            if(!writing && !m22_copy(g,v[i].at,buf,(unsigned)got,PgW))return 0;
            if((d->kind==M22File || d->kind==M23Local) && !positioned)d->offset=offset+done+got;
            done+=got;
            if(got<(long)n || d->kind==M22Input){*r=done;return 1;}
            v[i].size-=n;
            v[i].at+=n;
        }
    }
    *r=done;
    return 1;
}

#include "m22_events.h"
#include "m23_vfs.h"

static int
m22_fd(M20Graph *g,const char *name,Mac21Word *a,Mac21Word *r)
{
    Mac22 *p=g->posix;
    Mac22Vec vec[M22Vectors];
    Mac22Fd *d;
    unsigned fd=(unsigned)a[0],other,n=1,i;
    uint64_t size,found;
    unsigned char *b=p->other;
    int writing,positioned;
    if(!strcmp(name,"_poll"))return m22_poll(g,a,r);
    if(!strncmp(name,"_select",7))return m22_select(g,a,r);
    if(!strcmp(name,"_open")){
        if(p->world)return m23_open(g,M23Cwd,a[0],(unsigned)a[1],(unsigned)a[2],r);
        return m22_open(g,a[0],(unsigned)a[1],r);
    }
    if(!strcmp(name,"_pipe"))return m22_pipe(g,a[0],r);
    if(!strcmp(name,"_puts")){
        d=p->fd[1];
        if(!d)return m22_errno(g,r,UINT64_MAX,9);
        if(!m22_scan(g,a[0],M22StringLimit,0,0,1,&size,&found))return 0;
        vec[0].at=a[0];vec[0].size=size;
        vec[1].at=p->base+32;vec[1].size=1;
        if(!m22_store(g,vec[1].at,10,1) || !m22_io(g,d,vec,2,1,0,0,r))return 0;
        if(*r==size+1)*r=0;
        else if(*r!=UINT64_MAX)return m22_errno(g,r,UINT64_MAX,5);
        return 1;
    }
    if(fd>=M22Fds || !(d=p->fd[fd]))return m22_errno(g,r,UINT64_MAX,9);
    if(!strcmp(name,"_fcntl"))return m22_control(g,fd,(unsigned)a[1],(unsigned)a[2],r);
    if(!strcmp(name,"_close")){m22_close(p,fd);return 1;}
    if(!strcmp(name,"_dup") || !strcmp(name,"_dup2")){
        other=!strcmp(name,"_dup")?m22_slot(p,0):(unsigned)a[1];
        if(other>=M22Fds)return m22_errno(g,r,UINT64_MAX,!strcmp(name,"_dup")?24:9);
        if(other!=fd){
            if(p->fd[other])m22_close(p,other);
            p->fd[other]=d;
            d->refs++;
        }
        *r=other;
        return 1;
    }
    if(!strcmp(name,"_isatty"))return m22_errno(g,r,0,25);
    if(!strcmp(name,"_lseek"))return m22_seek(g,d,a[1],(unsigned)a[2],r);
    writing=!strcmp(name,"_write") || !strcmp(name,"_writev");
    positioned=!strcmp(name,"_pread") || !strcmp(name,"_pwrite");
    if(!strcmp(name,"_pwrite"))writing=1;
    if(!strcmp(name,"_writev") || !strcmp(name,"_readv")){
        n=(unsigned)a[2];
        if(!n || n>M22Vectors)return m22_errno(g,r,UINT64_MAX,22);
        if(!m22_span(g,a[1],16*n,PgR))return m22_errno(g,r,UINT64_MAX,14);
        if(!m22_copy(g,a[1],b,16*n,PgR))return 0;
        for(i=0;i<n;i++){
            vec[i].at=dm64(b+16*i);
            vec[i].size=dm64(b+16*i+8);
        }
    }else{
        vec[0].at=a[1];
        vec[0].size=a[2];
    }
    return m22_io(g,d,vec,n,writing,positioned,a[3],r);
}
