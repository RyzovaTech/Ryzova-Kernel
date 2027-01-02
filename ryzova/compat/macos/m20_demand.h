/* SPDX-License-Identifier: GPL-3.0-only */
/* Opt-in frontend over the shared pager, batch CPU and return protocol. */
#include "m20_link.h"

static int
m20_fill(void *ctx,uint64_t tag,unsigned char *buf,size_t bytes)
{
    M20Graph *g=ctx;
    unsigned module=(unsigned)(tag/M20_STRIDE),i,j;
    M20Patch *p;
    M20File *f;
    uint64_t off=tag%M20_STRIDE,target;
    if(module>=g->files || bytes>PgSize)return 0;
    f=&g->file[module];
    if(!m20_read(f,off,buf,bytes)){
        g->error="page-read";
        return 0;
    }
    g->fetched+=bytes;
    g->fills++;
    /* Patches never straddle a page. A packed dirty frame bypasses
     * this reader, so restoring one cannot overwrite guest writes. */
    for(i=m20_lower(g,tag);i<g->patches;i++){
        p=&g->patch[i];
        if(p->tag>=tag+bytes)break;
        if(p->tag+8>tag+bytes)return 0;
        if(p->lazy && !p->target){
            p->target=m20_symbol(g,p->provider,g->deferred[p->lazy-1]);
            if(!p->target){g->error="lazy-symbol";return 0;}
            g->resolved++;
        }
        target=p->target;
        /* Data imports need the guest arena chosen after link planning. */
        if(g->posix && g->posix->options.ipc && (target==M24Global || target==M24Global+16))
            target=g->posix->base+40+(target-M24Global)/4;
        if(g->posix && g->posix->options.foundation &&
           (target==M26False || target==M26True))
            target=g->posix->base+48+(target-M26False)/2;
        if(g->posix && g->posix->options.text && target>=M28Global &&
           target-M28Global<8*M28Keys)
            target=g->posix->base+M28KeyOffset+(target-M28Global);
        if(g->posix && g->posix->options.animation && target>=M29Global &&
           target-M29Global<8*M29Keys)
            target=g->posix->base+M29Offset+(target-M29Global);
        if(g->posix && g->posix->options.appkit && target==M30Global)
            target=g->posix->base+M30Offset;
        if(g->posix && g->posix->options.desktop && target==M32Type)
            target=g->posix->base+M30Offset+8;
        if(g->posix && g->posix->options.desktop && target==M35Type)
            target=g->posix->base+M30Offset+16;
        for(j=0;j<8;j++)buf[p->tag-tag+j]=(unsigned char)(target>>(8*j));
        g->applied++;
    }
    return 1;
}

#include "m21_services.h"

static int
m20_execute(M20Graph *g,PgSpace *s,unsigned *steps,unsigned *code)
{
    CwMachine *m=malloc(sizeof *m);
    CwPageIO io;
    uint64_t token=UINT64_MAX;
    int status=CW_MEMORY;
    unsigned count;
    if(!m)return status;
    memset(m,0,sizeof *m);
    io.context=s;
    io.transfer=dm_transfer;
    io.code_window=pg_code;
    m->ip=g->image.entry;
    m->r[7]=g->io.argc;
    m->r[6]=g->io.argv;
    m->r[2]=g->io.envp;
    m->r[1]=g->io.envp?g->io.envp+8:0;
    m->stack_base=RYZ_STACK_TOP-CW_STACK;
    m->initial_sp=m->r[4]=RYZ_STACK_TOP-8;
    m->flags=2;
    m->x87_control=0x037f;
    m->x87_tag=0xffff;
    m->mxcsr=0x1f80;
    if(pg_transfer(s,m->initial_sp,(unsigned char *)&token,8,PgW)){
        while(*steps<CW_TRACE_MAX_STEPS){
            if(m->ip>=MAC21_SERVICE){
                count=1;
                status=m21_intel_service(g,m,s);
            }else{
                count=CW_TRACE_MAX_STEPS-*steps;
                status=cw_cpu_batch(m,&io,&count);
            }
            *steps+=count;
            if(status || m->exited)break;
        }
        if(!status && !m->exited)status=CW_BUDGET;
        *code=m->exit_code;
    }
    free(m);
    return status;
}

static void
m20_report(M20Graph *g,PgPool *pool,int status,unsigned steps,unsigned code)
{
    if(g->objc || g->page==16384){
#ifdef CW_PLAN9
        fprint(2,"M21_RUN cpu=%s page=%ud objc=%ud classes=%ud calls=%ud messages=%ud\n",
#else
        fprintf(stderr,"M21_RUN cpu=%s page=%u objc=%u classes=%u calls=%u messages=%u\n",
#endif
                g->page==16384?"arm64":"x86_64",g->page,g->objc,g->io.registered,
                g->io.calls,g->io.messages);
    }
#ifdef CW_PLAN9
    fprint(2,"M20_LINK libs=%ud edges=%ud frameworks=%ud binds=%ud rebases=%ud lazy=%ud resolved=%ud applied=%ud reason=%s\n",
#else
    fprintf(stderr,"M20_LINK libs=%u edges=%u frameworks=%u binds=%u rebases=%u lazy=%u resolved=%u applied=%u reason=%s\n",
#endif
            g->files-1,g->edges,g->frameworks,g->binds,g->rebases,g->lazy,g->resolved,
            g->applied,g->error?g->error:"ok");
#ifdef CW_PLAN9
    fprint(2,"M20_IO files=%llud mapped=%llud metadata=%ud fetched=%llud fills=%ud\n",
#else
    fprintf(stderr,"M20_IO files=%llu mapped=%llu metadata=%u fetched=%llu fills=%u\n",
#endif
            (unsigned long long)g->filebytes,(unsigned long long)g->mapped,g->metadata,
            (unsigned long long)g->fetched,g->fills);
#ifdef CW_PLAN9
    fprint(2,"M20_PAGES status=%d peak=%ud charged=%ud faults=%ud evicted=%ud packed=%ud restored=%ud remaining=%ud steps=%ud code=%ud\n",
#else
    fprintf(stderr,"M20_PAGES status=%d peak=%u charged=%u faults=%u evicted=%u packed=%u restored=%u remaining=%u steps=%u code=%u\n",
#endif
            status,pool->peak,pool->peak_charged,pool->faults,pool->evictions,
            pool->packs,pool->restores,pool->live+pool->packed,steps,code);
}

static int
m20_launch(int argc,char **argv,Mac23Task *task)
{
    char *paths[M20Files];
    unsigned files=1,steps=0,code=0,i;
    M20Graph *g;
    Mac22Opts opts;
    PgPool pool;
    PgStore store;
    PgSpace space;
    int limit,status=CW_HEADER,inspect,swapmib=0,objc=0;
    /* Preserve K3/K11 standalone images, including the explicit swap form. */
    if(argc==2 || (argc==4 && !strcmp(argv[1],"--swap")))return cw_present?64:dm_run(1,argc,argv);
    if(argc<3 || !(limit=ryzmem_mib(argv[0])))return 64;
    if(!strcmp(argv[1],"--swap")){
        if(argc<5 || !(swapmib=ryzmem_mib(argv[2])))return 64;
        argc-=2;
        argv+=2;
    }
    inspect=!strcmp(argv[1],"--inspect");
    if(inspect || !strcmp(argv[1],"--link")){argc--;argv++;}
    memset(&opts,0,sizeof opts);
    if(argc>=3 && !strcmp(argv[1],"--posix")){
        if(!m22_parse(&opts,&argc,&argv,inspect))return 64;
    }
    if(cw_present && (!opts.desktop || opts.input || opts.program || opts.path || task))return 64;
    if(opts.foundation)objc=1;
    if(argc>=3 && !strcmp(argv[1],"--objc")){objc=1;argc--;argv++;}
    while(argc>2){
        if(argc<4 || files==M20Files || strcmp(argv[1],"--dylib") || !*argv[2])return 64;
        paths[files++]=argv[2];
        argc-=2;
        argv+=2;
    }
    paths[0]=argv[1];
    g=malloc(sizeof *g);
    if(!g)return 65;
    memset(g,0,sizeof *g);
    if(opts.enabled){
        g->posix=malloc(sizeof *g->posix);
        if(!g->posix){free(g);return 65;}
        memset(g->posix,0,sizeof *g->posix);
        g->posix->options=opts;
        g->posix->task=task;
        g->posix->file=-1;
    }
    g->files=files;
    g->objc=objc;
    g->io.framework=opts.foundation;
    g->io.animation=opts.animation;
    for(i=0;i<files;i++)g->file[i].fd=-1;
    memset(&pool,0,sizeof pool);
    pool.limit=limit*(RyzMemMiB/PgSize);
    pool.demand=1;
    if(m20_plan(g,paths,inspect)){
        if(task && g->page!=task->parent->cpu)g->error="child-cpu";
        else if(inspect)status=CW_OK;
        else if(swapmib && !pg_swap_open(&store,&pool,swapmib))g->error="swap-open";
        else if(pg_start(&space,&pool,g->image.loads,g->image.count,g,m20_fill,
                         (objc?Mac21Storage:0)+(g->posix?M22Storage:0)+(opts.vfs?M23DirBytes:0)+
                         (opts.ipc?M24Storage:0)+(opts.dispatch?M25Storage:0)+
                         (opts.foundation?M26Storage:0)+(opts.graphics?M27Storage:0))){
            if(!m21_prepare(g,&space)){
                if(!g->error)g->error="objc-metadata";
            }else if(g->page==16384)
                status=mac21_arm(&g->io,CW_TRACE_MAX_STEPS,&steps,&code);
            else status=m20_execute(g,&space,&steps,&code);
            free(g->io.objc);
            pg_drop(&space);
            if(status && !g->error)g->error="execution";
        }else g->error="pager";
    }
    if(!pg_swap_close(&pool)){
        status=CW_MEMORY;
        g->error="swap-close";
    }
    for(i=0;i<files;i++)if(g->file[i].fd>=0)close(g->file[i].fd);
    if(g->posix)m22_finish(g->posix);
    if(task){
        task->ok=!status && !pool.live && !pool.packed;
        task->code=code;
        task->peak=pool.peak;
    }else m20_report(g,&pool,status,steps,code);
    free(g);
    if(status || pool.live || pool.packed)return 65;
    return code>255?1:(int)code;
}

#include "m32_server.h"
#ifdef M33_SHELL
#include "m33_shell.h"
#endif
static int
m20_run(int argc,char **argv)
{
#ifdef M33_SHELL
    if(argc>=2 && !strcmp(argv[1],"--shell"))return s33_run(argc,argv);
#endif
    if(argc>=2 && !strcmp(argv[1],"--workspace"))return b32_run(argc,argv);
    return m20_launch(argc,argv,NULL);
}
