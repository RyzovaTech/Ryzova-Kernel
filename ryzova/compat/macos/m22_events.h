/* SPDX-License-Identifier: GPL-3.0-only */
/* Descriptor flags belong to slots. Status flags belong to shared open
 * descriptions. On Darwin ARM64 a variadic int starts at the caller SP. */
static int
m22_control(M20Graph *g,unsigned fd,unsigned cmd,unsigned value,Mac21Word *r)
{
    Mac22 *p=g->posix;
    Mac22Fd *d=p->fd[fd];
    unsigned char bytes[4];
    unsigned target;
    if(cmd==1){*r=(p->cloexec>>fd)&1;return 1;}
    if(cmd==3){
        if(d->node){*r=d->nonblock|d->access|d->append;return 1;}
        *r=d->nonblock | (d->kind==M22Writer || d->kind==M22Output || d->kind==M22Error);
        return 1;
    }
    if(cmd!=0 && cmd!=2 && cmd!=4)return m22_errno(g,r,UINT64_MAX,22);
    if(g->page==16384){
        if(!m22_copy(g,g->io.sp,bytes,4,PgR))return 0;
        value=dm32(bytes);
    }
    if(cmd==2){
        if(value>1)return m22_errno(g,r,UINT64_MAX,22);
        p->cloexec=(p->cloexec&~(1U<<fd))|(value<<fd);
    }else if(cmd==4){
        if(value&~(d->kind==M23Local?15U:7U))return m22_errno(g,r,UINT64_MAX,22);
        if((value&4) && d->kind<=M22Error)return m22_errno(g,r,UINT64_MAX,45);
        d->nonblock=value&4;
        d->append=value&8;
    }else{
        if(value>=M22Fds)return m22_errno(g,r,UINT64_MAX,22);
        target=m22_slot(p,value);
        if(target==M22Fds)return m22_errno(g,r,UINT64_MAX,24);
        p->fd[target]=d;
        d->refs++;
        *r=target;
    }
    return 1;
}

/* Only immediate snapshots. A live stdin has no portable readiness probe
 * on the native guest, so never report fabricated data for that endpoint. */
static unsigned
m22_ready(Mac22 *p,Mac22Fd *d)
{
    Mac22Pipe *q=&p->pipes[d->pipe];
    if(d->kind==M22Reader)return (q->used?1:0) | (!q->writers?16:0);
    if(d->kind==M22Writer)return !q->readers?8:q->used<M22PipeSize?4:0;
    if(d->kind==M22Input)return p->options.input?0:1;
    if(d->kind==M23Local)return (d->access!=1?1:0)|(d->access?4:0);
    return d->kind==M22File?1:4;
}

static int
m22_poll(M20Graph *g,Mac21Word *a,Mac21Word *r)
{
    Mac22 *p=g->posix;
    Mac22Fd *d;
    unsigned i,n=(unsigned)a[1],fd,mask,ready,events;
    unsigned char rows[8*M22Fds],*item;
    if(n>M22Fds)return m22_errno(g,r,UINT64_MAX,22);
    if((unsigned)a[2])return m22_errno(g,r,UINT64_MAX,45);
    if(!m22_span(g,a[0],8*n,PgR|PgW))return m22_errno(g,r,UINT64_MAX,14);
    if(!m22_copy(g,a[0],rows,8*n,PgR))return 0;
    for(i=0;i<n;i++){
        item=rows+8*i;
        fd=dm32(item);
        mask=item[4]+256U*item[5];
        if(fd>>31)events=0;
        else if(fd>=M22Fds || !(d=p->fd[fd]))events=32;
        else{
            if(d->kind==M22Input && p->options.input)return m22_errno(g,r,UINT64_MAX,45);
            ready=m22_ready(p,d);
            if(ready&1)ready|=64;
            events=ready&(mask|8|16);
        }
        if(events)(*r)++;
        item[6]=(unsigned char)events;
        item[7]=0;
    }
    return m22_copy(g,a[0],rows,8*n,PgW);
}

static int
m22_select(M20Graph *g,Mac21Word *a,Mac21Word *r)
{
    Mac22 *p=g->posix;
    Mac22Fd *d;
    unsigned n=(unsigned)a[0],i,j,mask,ready,sets[3];
    unsigned char buf[12];
    if(n>M22Fds)return m22_errno(g,r,UINT64_MAX,22);
    if(!a[4])return m22_errno(g,r,UINT64_MAX,45);
    if(!m22_span(g,a[4],12,PgR))return m22_errno(g,r,UINT64_MAX,14);
    if(!m22_copy(g,a[4],buf,12,PgR))return 0;
    if(dm64(buf) || dm32(buf+8))return m22_errno(g,r,UINT64_MAX,45);
    if(!n)return 1;
    for(j=0;j<3;j++){
        if(!a[j+1])continue;
        if(!m22_span(g,a[j+1],4,PgR|PgW))return m22_errno(g,r,UINT64_MAX,14);
        if(!m22_copy(g,a[j+1],buf,4,PgR))return 0;
        mask=dm32(buf);
        sets[j]=0;
        for(i=0;i<n;i++){
            if(!(mask&(1U<<i)))continue;
            d=p->fd[i];
            if(!d)return m22_errno(g,r,UINT64_MAX,9);
            if(d->kind==M22Input && p->options.input)return m22_errno(g,r,UINT64_MAX,45);
            ready=m22_ready(p,d);
            if(ready&(j==0?17:j==1?12:0)){
                sets[j]|=1U<<i;
                (*r)++;
            }
        }
    }
    for(j=0;j<3;j++)
        if(a[j+1] && !m22_store(g,a[j+1],sets[j],4))return 0;
    return 1;
}
