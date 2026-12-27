/* SPDX-License-Identifier: GPL-3.0-only */
/* 64-bit Clang Blocks. Read the guest descriptor before claiming a slot.
 * Helper-bearing captures require object/byref ownership we do not provide. */
static int
m25_code(M20Graph *g,uint64_t pc)
{
    unsigned bytes=g->page==16384?4:1;
    return !(pc%bytes) && g->io.exported(g,pc) && m22_span(g,pc,bytes,PgX);
}

static int
m25_slot(Mac25 *d,uint64_t at)
{
    if(at<d->base || at-d->base>=M25Copies*M25Bytes || (at-d->base)%M25Bytes)return -1;
    return (int)((at-d->base)/M25Bytes);
}

static int
m25_block(M20Graph *g,M25Call *call,uint64_t at)
{
    Mac22 *p=g->posix;
    Mac25 *d=p->dispatch;
    unsigned char *buf=p->buf,desc[16];
    uint64_t isa,size,pc,descriptor;
    unsigned flags;
    int i;
    if(!at || at%8 || !m22_copy(g,at,buf,32,PgR))return 0;
    isa=dm64(buf);
    flags=dm32(buf+8);
    pc=dm64(buf+16);
    descriptor=dm64(buf+24);
    if(!m25_code(g,pc) || (flags&((1U<<25)|(1U<<26))) ||
       !descriptor || !m22_copy(g,descriptor,desc,16,PgR))return 0;
    size=dm64(desc+8);
    if(size<32 || size>M25Bytes || !m22_span(g,at,size,PgR))return 0;
    i=m25_slot(d,at);
    if(isa==M25Global+16){
        if(i>=0 || !(flags&(1U<<28)))return 0;
    }else if(isa==M25Global+32){
        if(i<0 || !d->refs[i])return 0;
        d->refs[i]++;
    }else{
        if(isa!=M25Global || i>=0 || (flags&(1U<<28)))return 0;
        for(i=0;i<M25Copies && d->refs[i];i++);
        if(i==M25Copies || !m22_copy(g,at,buf,(unsigned)size,PgR))return 0;
        at=d->base+i*M25Bytes;
        if(!m22_copy(g,at,buf,(unsigned)size,PgW) || !m22_store(g,at,M25Global+32,8) ||
           !m22_store(g,at+8,flags|(1U<<24),4))return 0;
        d->refs[i]=1;
        d->copies++;
        d->held++;
    }
    call->block=1;
    call->pc=pc;
    call->arg=at;
    return 1;
}

static int
m25_release(Mac25 *d,uint64_t at)
{
    int i=m25_slot(d,at);
    if(i<0)return 1; /* Global and stack literals have no heap ownership. */
    if(!d->refs[i])return 0;
    if(!--d->refs[i])d->held--;
    return 1;
}

static void
m25_clear(Mac25 *d,M25Call *call)
{
    if(call->block)m25_release(d,call->arg);
    memset(call,0,sizeof *call);
}

static int
m25_call(M20Graph *g,M25Call *call,int function,uint64_t arg,uint64_t pc)
{
    if(!function)return m25_block(g,call,arg);
    if(!m25_code(g,pc))return 0;
    call->arg=arg;
    call->pc=pc;
    call->block=0;
    return 1;
}
