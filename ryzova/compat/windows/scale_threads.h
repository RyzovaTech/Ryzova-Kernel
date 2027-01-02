/* SPDX-License-Identifier: GPL-3.0-only */
/* Bounded guest threads. Default execution is depth first. The -mt
 * profile shares one instruction budget across scheduled x64 contexts. */
#define CliSignalBase UINT64_C(0x600000400)
#define CliThreadBase UINT64_C(0x600000200)
#define CliStackBase UINT64_C(0x7fff00000000)
#define CliStackSize (512U*1024)
#define CliStackStride (2U*CliStackSize)

struct CliWorker {
    unsigned char stack[CliStackSize];
    uint64_t start,param;
    unsigned parent,id,live,done,code,phase;
};

static void
cli_mirror_teb(Scale *s,unsigned char *stack)
{
    memcpy(stack,&s->win.teb,sizeof s->win.teb);
    if(s->cli){
        /* W16 stores two DWORDs. AMD64 ClientId contains two pointers. */
        putle(stack+64,s->win.teb.process_id,8);
        putle(stack+72,s->win.teb.thread_id,8);
    }
}

/* A worker can receive a pointer into its caller's stack. Stacks have
 * guard gaps and a retired address is never reused in the same process.
 * Page zero is the TEB. Page one holds the main PEB or worker TLS. */
static int
cli_stack(Scale *s,uint64_t at,unsigned char *buf,size_t n,unsigned right)
{
    uint64_t index=(at-CliStackBase)/CliStackStride;
    unsigned off=(unsigned)(at-CliStackBase)%CliStackStride;
    unsigned limit=index?CliStackSize:CW_STACK;
    unsigned char *stack=s->stack;
    if(right==CW_X || off>=limit || n>limit-off)return 0;
    if(index){
        CliWorker *w;
        if(!s->cli || index>s->cli->started)return 0;
        w=s->cli->workers[index-1];
        if(w->done || (off<SPage && right==CW_W))return 0;
        stack=w->stack;
    }else if(off<2*SPage && right==CW_W)return 0;
    if(!buf)return 1;
    if(right==CW_W)memcpy(stack+off,buf,n);
    else{
        if(off<SPage && (!s->cli || s->cli->current==index))cli_mirror_teb(s,stack);
        if(!index && off<2*SPage)memcpy(stack+SPage,&s->win.peb,s->cli?32:sizeof s->win.peb);
        memcpy(buf,stack+off,n);
    }
    return 1;
}

static int
cli_create_thread(Scale *s,uint64_t *a,uint64_t *result)
{
    Cli *c=s->cli;
    CliWorker *w;
    uint64_t x[2];
    if(!cli_args(s,x,2))return CW_ABI;
    /* Accept reserve hints without promising a native stack commitment. */
    if(a[0] || ((uint32_t)x[0]&~(c->mt?0x10004U:0x10000U)) ||
       a[1]>((x[0]&0x10000)?32U*1024*1024:CliStackSize-2*SPage))
        return cli_file_error(s,result,0,87);
    if(!transfer(s,a[2],NULL,1,CW_X) || (x[1] && !transfer(s,x[1],NULL,4,CW_W)))
        return CW_MEMORY;
    if(c->started==CliWorkers)return cli_file_error(s,result,0,8);
    w=calloc(1,sizeof *w);
    if(!w)return CW_MEMORY;
    w->start=a[2];w->param=a[3];w->live=1;w->parent=c->current;
    w->id=0x10000+c->pid*CliWorkers+c->started;
    c->workers[c->started]=w;
    *result=CliThreadBase+c->started++;
    if(x[1] && !storecount(s,x[1],w->id))return CW_MEMORY;
    if(x[0]&4)c->tasks[c->started].suspended=1;
    else c->pending=c->started;
    return CW_OK;
}

static int
cli_thread_call(Scale *s,char *f,uint64_t *a,uint64_t *result)
{
    Cli *c=s->cli;
    uint64_t i=a[0]-CliThreadBase;
    CliWorker *w;
    int wait;
    if(!strcmp(f,"CreateThread"))return cli_create_thread(s,a,result);
    if(c->current && !strcmp(f,"FreeLibraryAndExitThread")){
        /* The main image is pinned for the lifetime of the process. */
        if(a[0]!=s->pe.image_base)return CW_API;
        a[0]=a[1];f="ExitThread";
    }
    if(c->current && !strcmp(f,"ExitThread")){
        if(c->workers[c->current-1]->phase!=s->machine.plan.tls_count+1)return CW_API;
        s->machine.exited=1;s->machine.exit_code=(uint32_t)a[0];
        return CW_OK;
    }
    if(i>=CliWorkers)return CW_UNIMPLEMENTED;
    wait=!strcmp(f,"WaitForSingleObject") || !strcmp(f,"WaitForSingleObjectEx");
    if(c->mt && !strcmp(f,"ResumeThread")){
        if(i>=c->started || !c->workers[i]->live)return cli_file_error(s,result,UINT32_MAX,6);
        *result=c->tasks[i+1].suspended;
        if(*result){
            c->tasks[i+1].suspended=0;
            c->pending=(unsigned)i+1;
        }
        return CW_OK;
    }
    if(!wait && strcmp(f,"GetExitCodeThread") && strcmp(f,"GetThreadId") &&
       strcmp(f,"CloseHandle"))return CW_UNIMPLEMENTED;
    if(i>=c->started || !c->workers[i]->live)
        return cli_file_error(s,result,wait?UINT32_MAX:0,6);
    w=c->workers[i];
    *result=1;
    if(wait){
        if(!w->done && (uint32_t)a[1]){
            if(!c->mt || (uint32_t)a[1]!=UINT32_MAX || (!strcmp(f,"WaitForSingleObjectEx") && a[2]))return CW_API;
            *result=0;
            return cli_block(c,a[0]);
        }
        *result=w->done?0:258;
        if(w->done)c->joins++;
    }else if(!strcmp(f,"CloseHandle"))w->live=0;
    else if(!strcmp(f,"GetThreadId"))*result=w->id;
    else if(!storecount(s,a[1],w->done?w->code:259))return CW_MEMORY;
    return CW_OK;
}

/* Indices are process-wide. Freeing an index also retires values in
 * suspended callers so slot reuse cannot bring back stale data. */
static int
cli_slot_free(Scale *s,unsigned slot,int fiber)
{
    Cli *c=s->cli;
    unsigned i;
    if(!ryz_w16_tls_free(fiber?&c->fibers:&s->win,slot))return 0;
    for(i=0;i<=c->started;i++){
        if(fiber)c->tasks[i].fiber.tls_slots[slot]=0;
        else c->tasks[i].teb.tls_slots[slot]=0;
    }
    return 1;
}

static void
cli_thread_report(Cli *c)
{
    unsigned i,done=0,live=0;
    if(!c->started)return;
    for(i=0;i<c->started;i++){
        done+=c->workers[i]->done;
        live+=c->workers[i]->live;
    }
#ifdef CW_PLAN9
    fprint(2,"CW_THREADS started=%ud returned=%ud joins=%ud live=%ud\n",
#else
    fprintf(stderr,"CW_THREADS started=%u returned=%u joins=%u live=%u\n",
#endif
        c->started,done,c->joins,live);
    if(c->mt){
        unsigned cost=0,used=0,least=UINT32_MAX,open=0;
        for(i=0;i<c->signals;i++)open+=c->objects[i].kind!=0;
        for(i=1;i<=c->started;i++){
            cost+=c->tasks[i].steps;
            if(c->tasks[i].steps<least)least=c->tasks[i].steps;
            used+=c->tasks[i].steps!=0;
        }
#ifdef CW_PLAN9
        fprint(2,"CW_MT workers=%ud steps=%ud switches=%ud waits=%ud wakes=%ud events=%ud semaphores=%ud min_steps=%ud open=%ud\n",
#else
        fprintf(stderr,"CW_MT workers=%u steps=%u switches=%u waits=%u wakes=%u events=%u semaphores=%u min_steps=%u open=%u\n",
#endif
            used,cost,c->switches,c->blocks_waited,c->wakes,c->events,c->semaphores,least,open);
    }
}

/* A blocked call has already returned to the next guest instruction.
 * Reserve its result before waking so another waiter cannot steal it. */
static int
cli_block(Cli *c,uint64_t handle)
{
    c->tasks[c->current].wait=handle;
    c->blocks_waited++;
    return CW_OK;
}

static unsigned
cli_wake(Cli *c,uint64_t handle,int all)
{
    unsigned i,first=0;
    for(i=0;i<=c->started;i++){
        if(c->tasks[i].wait!=handle)continue;
        c->tasks[i].wait=0;
        c->wakes++;
        if(!first)first=i+1;
        if(!all)break;
    }
    return first;
}

enum { CliAuto=1, CliManual, CliSemaphore };

static int
cli_signal_call(Scale *s,char *f,uint64_t *a,uint64_t *result)
{
    Cli *c=s->cli;
    uint64_t index=a[0]-CliSignalBase;
    CliSignal *o;
    unsigned i,n;
    int sem=!strcmp(f,"CreateSemaphoreW") || !strcmp(f,"CreateSemaphoreA");
    if(sem || !strcmp(f,"CreateEventW") || !strcmp(f,"CreateEventA")){
        if(a[0] || a[3] || (sem && (!(unsigned)a[2] || (unsigned)a[2]>0x7fffffff ||
           (unsigned)a[1]>(unsigned)a[2])))return cli_file_error(s,result,0,87);
        if(c->signals==CliSignals)return cli_file_error(s,result,0,8);
        *result=CliSignalBase+c->signals;
        o=&c->objects[c->signals++];
        if(sem){
            o->kind=CliSemaphore;o->count=(unsigned)a[1];o->limit=(unsigned)a[2];
            c->semaphores++;
        }else{
            o->kind=(unsigned)a[1]?CliManual:CliAuto;
            o->count=(unsigned)a[2]!=0;
            c->events++;
        }
        return CW_OK;
    }
    if(index>=CliSignals)return CW_UNIMPLEMENTED;
    o=&c->objects[index];
    if(!strcmp(f,"WaitForSingleObject") || !strcmp(f,"WaitForSingleObjectEx")){
        if(!o->kind)return cli_file_error(s,result,UINT32_MAX,6);
        if(!strcmp(f,"WaitForSingleObjectEx") && a[2])return CW_API;
        *result=0;
        if(o->count){
            if(o->kind!=CliManual)o->count--;
            return CW_OK;
        }
        if(!(unsigned)a[1]){*result=258;return CW_OK;}
        if((unsigned)a[1]!=UINT32_MAX)return CW_API;
        return cli_block(c,a[0]);
    }
    if(strcmp(f,"CloseHandle") && strcmp(f,"SetEvent") && strcmp(f,"ResetEvent") &&
       strcmp(f,"ReleaseSemaphore"))return CW_UNIMPLEMENTED;
    if(!o->kind)return cli_file_error(s,result,0,6);
    *result=1;
    if(!strcmp(f,"CloseHandle")){
        for(i=0;i<=c->started;i++)if(c->tasks[i].wait==a[0])return CW_API;
        o->kind=0;
    }else if(!strcmp(f,"ReleaseSemaphore")){
        if(o->kind!=CliSemaphore)return cli_file_error(s,result,0,6);
        n=(unsigned)a[1];
        if(!n || n>0x7fffffff)return cli_file_error(s,result,0,87);
        if(n>o->limit-o->count)return cli_file_error(s,result,0,298);
        if(a[2] && !storecount(s,a[2],o->count))return CW_MEMORY;
        o->count+=n;
        while(o->count && cli_wake(c,a[0],0))o->count--;
    }else{
        if(o->kind==CliSemaphore)return cli_file_error(s,result,0,6);
        if(f[0]=='R')o->count=0;
        else{
            unsigned woke=cli_wake(c,a[0],o->kind==CliManual);
            o->count=o->kind==CliManual || !woke;
        }
    }
    return CW_OK;
}

/* Preserve per-thread stack, TEB, FLS, SIMD and TLS notification state.
 * The instruction count and the address space belong to the process. */
static int
cli_schedule(Scale *s)
{
    Cli *c=s->cli;
    CwMachine *m=&s->machine;
    unsigned n=m->plan.tls_count,steps=m->instructions;
    unsigned i,old=c->current,next=c->pending;
    CliWorker *w;
    CliTask *task=&c->tasks[old];
    c->pending=0;c->ticks=0;
    if(m->exited){
        if(!old)return CW_OK;
        w=c->workers[old-1];
        if(w->phase==n+1)w->code=m->exit_code;
        if(w->phase!=2*n+1)goto phase;
        w->done=1;
        for(i=0;i<=c->started;i++)if(c->tasks[i].wait==CliThreadBase+old-1)c->joins++;
        cli_wake(c,CliThreadBase+old-1,1);
        if(!c->mt)next=w->parent;
    }
    if(c->mt && !next){
        for(i=1;i<=c->started+1;i++){
            next=(old+i)%(c->started+1);
            if(next && c->workers[next-1]->done)continue;
            if(!c->tasks[next].suspended && !c->tasks[next].wait)break;
        }
        if(i>c->started+1)return CW_API; /* no runnable context */
        if(next==old)return CW_OK;
    }
    task->saved=*m;task->teb=s->win.teb;task->fiber=c->fibers.teb;
    cli_mirror_teb(s,m->stack);
    c->current=next;c->switches++;
    w=next?c->workers[next-1]:NULL;
    if(!w || w->phase){
        task=&c->tasks[next];
        *m=task->saved;m->instructions=steps;
        s->win.teb=task->teb;c->fibers.teb=task->fiber;
        return CW_OK;
    }
    memset(m,0,sizeof *m);
    m->plan=task->saved.plan;m->instructions=steps;
    m->stack=w->stack;
    m->stack_base=CliStackBase+next*CliStackStride;
    m->initial_sp=m->stack_base+CliStackSize-40;
    m->tls_next=n+1;
    memset(&s->win.teb,0,sizeof s->win.teb);
    memset(&c->fibers.teb,0,sizeof c->fibers.teb);
    s->win.teb.self_ptr=m->stack_base;
    s->win.teb.stack_base=m->stack_base+CliStackSize;
    s->win.teb.stack_limit=m->stack_base+2*SPage;
    s->win.teb.peb_ptr=CliStackBase+SPage;
    s->win.teb.process_id=task->teb.process_id;
    s->win.teb.thread_id=w->id;
    if(c->index){
        s->win.teb.reserved2[2]=m->stack_base+1024;
        putle(w->stack+1024,m->stack_base+SPage,8);
        memcpy(w->stack+SPage,c->tls_template,SPage);
    }
phase:
    m->exited=0;m->exit_code=0;
    m->flags=2;m->x87_control=0x37f;m->x87_tag=0xffff;m->mxcsr=0x1f80;
    m->r[4]=m->initial_sp;
    putle(w->stack+CliStackSize-40,UINT64_MAX,8);
    if(w->phase==n){
        m->ip=w->start;m->r[1]=w->param;
    }else{
        int attach=w->phase<n;
        m->ip=m->plan.base+m->plan.tls_callbacks[attach?w->phase:w->phase-n-1];
        m->r[1]=m->plan.base;m->r[2]=attach?2:3;m->r[8]=0;
    }
    w->phase++;
    return CW_OK;
}
