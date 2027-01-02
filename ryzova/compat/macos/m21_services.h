/* SPDX-License-Identifier: GPL-3.0-only */
/* Translate between the shared ARM/Objective-C interpreter and K3.
 * A failed materialization always stops this launch, even for a runtime
 * service which could otherwise mistake a missing object for nil. */
static int
m21_transfer(void *ctx,Mac21Word at,unsigned char *data,unsigned size,unsigned rights)
{
    M20Graph *g=ctx;
    if(rights!=Mac8Read && rights!=Mac8Write && rights!=Mac8Execute)return 0;
    if(pg_transfer(g->space,at,data,size,
                   rights==Mac8Read?PgR:rights==Mac8Write?PgW:PgX))return 1;
    if(!g->error)g->error="memory";
    return 0;
}

static int
m21_imp(void *ctx,Mac21Word at)
{
    M20Graph *g=ctx;
    M20File *f=g->file;
    unsigned i,j;
    if(g->page==16384 && at%4)return 0;
    if(at>=f->base+f->text && at-f->base-f->text<f->bytes)return 1;
    for(i=1;i<g->files;i++){
        f=&g->file[i];
        for(j=0;j<f->symbols;j++)
            if(at==f->base+f->symbol[j].offset)return 1;
    }
    return 0;
}

/* Both ABIs validate the caller before issuing a service. Tail dispatch
 * preserves the original return address, the receiver and user arguments. */
static int
m21_service(void *ctx,Mac21Word pc,Mac21Word *args,Mac21Word *result)
{
    M20Graph *g=ctx;
    unsigned char *p=g->scratch;
    unsigned n=0,index;
    uint64_t at=args[0];
    int action;
    if(pc==MAC25_RETURN){
        Mac25 *d=g->posix?g->posix->dispatch:NULL;
        if(d && d->depth && d->frames[d->depth-1].kind==M25AppKit)
            return m30_resume(g,args,result);
        return m25_resume(g,args,result);
    }
    if(g->posix && g->posix->desktop && pc>=M32Base)
        return b32_invoke(g,pc,args,result);
    if(g->posix && g->posix->desktop && pc>=M31Base)
        return m31_invoke(g,pc,args,result);
    if(g->posix && g->posix->ui && pc>=M30Base)
        return m30_invoke(g,pc,args,result);
    if(g->posix && g->posix->animation && pc>=M29Base)
        return m29_invoke(g,pc,args,result);
    if(g->posix && g->posix->text && pc>=M28Base)
        return m28_invoke(g,pc,args,result);
    if(g->posix && g->posix->graphics && pc>=M36Base)
        return m36_invoke(g,pc,args,result);
    if(g->posix && g->posix->graphics && pc>=M27Base)
        return m27_invoke(g,pc,args,result);
    if(g->posix && g->posix->foundation && pc>=M26Base)
        return m26_invoke(g,pc,NULL,args,result);
    if(g->posix && pc>=M22_BASE)
        return m22_call(g,pc,args,result);
    if(pc==M20_PUTS && g->puts){
        do{
            if(n>=M20Output-g->written || !pg_transfer(g->space,at++,p+n,1,PgR))return 0;
        }while(p[n++]);
        p[n-1]='\n';
        if(write(1,p,n)!=(long)n)return 0;
        g->written+=n;
        *result=0;
        return Mac21Return;
    }
    if(pc<=MAC21_SERVICE || pc>MAC21_SERVICE+16*M21_NAMES || pc%16)return 0;
    index=(unsigned)((pc-MAC21_SERVICE)/16-1);
    if(!(g->symbols&(1U<<index)))return 0;
    if(g->posix && g->posix->foundation){
        action=m26_invoke(g,pc,m21_names[index],args,result);
        if(action>=0)return action;
    }
    action=mac21_call(&g->io,m21_names[index],args,result);
    if(!action && !g->error)g->error="objc-service";
    return g->error?0:action;
}

static int
m21_intel_service(M20Graph *g,CwMachine *m,PgSpace *s)
{
    Mac21Word args[6],result;
    uint64_t ret,sp=m->r[4],token=MAC25_RETURN;
    unsigned i;
    int action;
    /* An optimized main can tail-jump to a system stub, leaving only
     * the launcher's return token. Never accept that token in a nested call. */
    int tail,back=m->ip==MAC25_RETURN;
    if(back){
        if(!g->io.callback_sp || sp!=g->io.callback_sp+8)return CW_ABI;
        sp-=8;
    }
    tail=g->posix && sp==m->initial_sp;
    if(sp<m->stack_base || sp>m->initial_sp || (!tail && sp==m->initial_sp) ||
       !pg_transfer(s,sp,(unsigned char *)&ret,8,PgR) ||
       (back?ret!=MAC25_RETURN:
        !(ret==MAC25_RETURN && sp==g->io.callback_sp) &&
        (tail?ret!=UINT64_MAX:!pg_range(s,ret,1,PgX))))return CW_ABI;
    g->io.sp=sp;
    g->io.link=ret;
    args[0]=m->r[7];
    args[1]=m->r[6];
    args[2]=m->r[2];
    args[3]=m->r[1];
    args[4]=m->r[8];
    args[5]=m->r[9];
    if(g->posix && g->posix->graphics && (m->ip>=M27Base || g->posix->animation))
        for(i=0;i<6;i++)g->io.vector_args[i]=dm64(m->xmm[i]);
    g->io.fp0=dm64(m->xmm[0]);
    g->io.fpresult=g->io.pairresult=0;
    action=m21_service(g,m->ip,args,&result);
    if(g->io.fpresult)memmove(m->xmm[0],&g->io.fp0,8);
    if(g->io.fpresult==2)memmove(m->xmm[1],g->io.vector_args+1,8);
    if(action==Mac25Invoke){
        if(!pg_transfer(s,sp,(unsigned char *)&token,8,PgW))return CW_MEMORY;
        m->r[4]=sp;
        m->r[7]=args[0];
        m->r[6]=args[1];
        m->r[2]=args[2];
        m->ip=result;
        return CW_OK;
    }
    ret=g->io.link;
    if(action==Mac22Exit || (tail && action==Mac21Return && ret==UINT64_MAX)){
        m->exit_code=result&255;
        m->exited=1;
        return CW_OK;
    }
    if(action==Mac21Tail){
        m->r[7]=args[0];
        m->ip=result;
        return CW_OK;
    }
    if(action!=Mac21Return)return CW_API;
    m->r[0]=result;
    if(g->io.pairresult)m->r[2]=g->io.second;
    m->r[4]=sp+8;
    m->ip=ret;
    return CW_OK;
}

static int
m21_prepare(M20Graph *g,PgSpace *s)
{
    Mac21IO *io=&g->io;
    PgSegment *heap=&s->ranges[s->heap];
    g->space=s;
    io->context=g;
    io->base=g->file[0].base;
    io->end=g->file[0].end;
    io->text=g->file[0].text;
    io->bytes=g->file[0].bytes;
    io->entry=g->image.entry;
    io->top=RYZ_STACK_TOP;
    io->transfer=m21_transfer;
    io->exported=m21_imp;
    io->service=m21_service;
    if(g->posix && !m22_start(g,heap))return 0;
    if(!g->objc)return 1;
    /* Reserve zero-fill, never a fixed host arena. All selector and
     * instance storage shares the same charge and swap quota as code. */
    if(s->ceiling-s->brk<Mac21Storage)return 0;
    io->heap=s->brk;
    heap->memory_bytes+=Mac21Storage;
    s->brk+=Mac21Storage;
    heap->map_end=s->brk;
    return mac21_register(io);
}
