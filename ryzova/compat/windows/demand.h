/* SPDX-License-Identifier: GPL-3.0-only */
/* Shared by the PE and Mach-O launchers. The CPU only sees checked copies
 * of operands, never a frame pointer that another fault could invalidate. */
#ifndef CW_DEMAND_H
#define CW_DEMAND_H
#include "runtime.h"
#ifdef CW_PLAN9
#include <ryzmem.h>
#include <ryzpager.h>
#include <ryzswap.h>
#include <ryzdemand.h>
#define K9_PLAN9
#include <ryzlink.h>
#else
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include "../../../sys/include/ryzmem.h"
#include "../../../sys/include/ryzpager.h"
#include "../../../sys/include/ryzswap.h"
#include "../../../sys/include/ryzdemand.h"
#include "../../../sys/include/ryzlink.h"
#endif

#ifdef MAC_PLAN9
#define K13_MACH
#include "../macos/universal.h"
#include "../macos/bundle.h"
#endif

/* Keep all offsets relative to the selected image, including refaults. */
typedef struct DmSource DmSource;
struct DmSource {
    int fd;
    RyzMemWord base,length;
};

static int
dm_read(void *context,uint64_t off,unsigned char *buf,size_t bytes)
{
    DmSource *s=context;
    long n;

    if(off>s->length || bytes>s->length-off)return 0;
    while(bytes){
        n=pread(s->fd,buf,bytes,s->base+off);
        if(n<=0)return 0;
        buf+=n;
        off+=n;
        bytes-=n;
    }
    return 1;
}

/* Find the original section by file offset. Clean fills contain a whole
 * guest page or the final backed part of one. Dirty restores bypass us. */
static int
dm_rebase(K9Link *g,K9Module *m,RyzMemWord off,unsigned char *buf,size_t bytes)
{
    unsigned i,j,k;
    RyzMemWord rva,at,va;
    PgSegment *s;
    K14Fix *f;

    for(i=0;i<m->image.count;i++){
        s=&m->image.loads[i];
        if(off<s->file_offset || off-s->file_offset>=s->file_bytes)continue;
        if(bytes>s->file_bytes-(off-s->file_offset))return 0;
        rva=(s->address-m->base)+(off-s->file_offset);
        if(rva%PgSize)return 0;
        for(j=k14lower(m,rva);j<m->nfix;j++){
            f=&m->fix[j];
            at=f->site-rva;
            if(at>=bytes)break;
            if(bytes-at<8 || dm64(buf+at)!=m->base+f->target)return 0;
            va=m->load+f->target;
            for(k=0;k<8;k++)buf[at+k]=(unsigned char)(va>>(8*k));
            g->patches++;
        }
        return 1;
    }
    return 0;
}

/* Read a page into the guest frame. Reapply only this page's bindings
 * on clean refaults. Dirty restores go through the ordinary K8 pager. */
static int
dm_linkread(void *context,uint64_t tag,unsigned char *buf,size_t bytes)
{
    K9Link *g=context;
    K9Module *m;
    RyzMemWord off=tag&0xffffffffULL,at,end,v;
    K13Table *t;
    unsigned i,k;

    if((tag>>32)>=g->count || bytes>PgSize)return 0;
    m=&g->files[tag>>32];
    if(!k9readfile(m,off,buf,(unsigned)bytes))return 0;
    if(m->load!=m->base && !dm_rebase(g,m,off,buf,bytes))return 0;
    for(k=0;k<m->tables;k++){
        t=&m->table[k];
        at=t->file;
        end=at+8*t->slots;
        if(!t->slots || off>=end || off+bytes<=at)continue;
        if(at<off)at=off;
        if(end>off+bytes)end=off+bytes;
        if(at%8 || end%8)return 0;
        if(k)g->delayfills++;
        else g->fills++;
        for(;at<end;at+=8){
            v=g->targets[t->first+(at-t->file)/8];
            for(i=0;i<8;i++)buf[at-off+i]=(unsigned char)(v>>(8*i));
        }
    }
    return 1;
}

static int
dm_transfer(void *context,uint64_t at,unsigned char *data,size_t n,unsigned rights)
{
    if(rights!=CW_R && rights!=CW_W && rights!=CW_X)return 0;
    return pg_transfer(context,at,data,n,rights==CW_R?PgR:rights==CW_W?PgW:PgX);
}

static int
dm_run(int mac,int argc,char **argv)
{
    K9Link *g=0;
    char *paths[K9Libraries],*path;
    unsigned n=0;
    int ready;
    PgPool pool;
    PgStore store;
    int swapmib=0;
    PgSpace space;
    DemandImage image;
    DmSource source;
#ifdef K13_MACH
    FatOffset base,slice;
#endif
    CwMachine *m;
    CwPageIO io;
    unsigned char header[PgSize];
    uint64_t length,token=UINT64_MAX;
    int fd,limit,status=CW_HEADER;
    unsigned steps=0,code=0;
#ifdef CW_PLAN9
    Dir *d;
#else
    struct stat st;
#ifdef K13_MACH
    const char *error;
#endif
#endif
    if(argc<2)return 64;
    limit=ryzmem_mib(argv[0]);
    argc--;
    argv++;
    if(!strcmp(argv[0],"--swap")){
        if(argc<3 || !(swapmib=ryzmem_mib(argv[1])))return 64;
        argc-=2;
        argv+=2;
    }
    while(argc>1){
        if(mac || argc<3 || n==K9Libraries || strcmp(argv[0],"--dll") || !*argv[1])return 64;
        paths[n++]=argv[1];
        argv+=2;
        argc-=2;
    }
    path=argv[0];
    if(!limit)return 64;
#ifdef CW_PLAN9
    fd=open(path,OREAD);
    if(fd<0)return 66;
    d=dirfstat(fd);
#ifdef MAC_PLAN9
    if(mac && d && (d->mode&DMDIR)){
        mac_bundle_select(path,fd,d);
        free(d);
        d=dirfstat(fd);
    }
#endif
    if(!d || (d->mode&DMDIR) || d->length<32){free(d);close(fd);return 66;}
    length=d->length;
    free(d);
#else
#ifdef K13_MACH
    if(mac)fd=mac_bundle_open(path,&error);
    else
#endif
        fd=open(path,O_RDONLY);
    if(fd<0)return 66;
    if(fstat(fd,&st) || !S_ISREG(st.st_mode) || st.st_size<32){close(fd);return 66;}
    length=st.st_size;
#endif
    source.fd=fd;
    source.base=0;
#ifdef K13_MACH
    if(mac){
        if(fat_select(fd,length,length,&base,&slice)<0){close(fd);return 65;}
        source.base=base;
        length=slice;
    }
#endif
    source.length=length;
    memset(&pool,0,sizeof pool);
    pool.limit=limit*(RyzMemMiB/PgSize);
    pool.demand=1;
    if(swapmib && !pg_swap_open(&store,&pool,swapmib)){close(fd);return 66;}
    if(n){
        g=k9plan(fd,length,n,paths);
        ready=g && pg_start(&space,&pool,g->loads,g->segments,g,dm_linkread,0);
        if(ready)image.entry=g->files[0].image.entry;
    }else{
        ready=dm_read(&source,0,header,length<PgSize?(size_t)length:PgSize) &&
              dm_plan(&image,mac,header,length) &&
              pg_start(&space,&pool,image.loads,image.count,&source,dm_read,0);
    }
    if(ready){
        status=CW_MEMORY;
        m=malloc(sizeof *m);
        if(m){
            memset(m,0,sizeof *m);
            io.context=&space;
            io.transfer=dm_transfer;
            io.code_window=pg_code;
            m->ip=image.entry;
            m->stack_base=RYZ_STACK_TOP-CW_STACK;
            m->initial_sp=m->r[4]=RYZ_STACK_TOP-(mac?8:40);
            m->flags=2;
            m->x87_control=0x037f;
            m->x87_tag=0xffff;
            m->mxcsr=0x1f80;
            /* Synthetic caller with checked, balanced return. No API dispatch. */
            if(pg_transfer(&space,m->initial_sp,(unsigned char *)&token,8,PgW)){
                while(steps<CW_TRACE_MAX_STEPS){
                    unsigned count=CW_TRACE_MAX_STEPS-steps;
                    status=cw_cpu_batch(m,&io,&count);
                    steps+=count;
                    if(status || m->exited)break;
                }
                if(!status && !m->exited)status=CW_BUDGET;
                code=m->exit_code;
            }
            free(m);
        }
        pg_drop(&space);
    }
    if(g){
#ifdef CW_PLAN9
        fprint(2,"K9_LINK libs=%ud imports=%ud metadata_reads=%ud metadata_bytes=%ud iat_fills=%ud\n",
#else
        fprintf(stderr,"K9_LINK libs=%u imports=%u metadata_reads=%u metadata_bytes=%u iat_fills=%u\n",
#endif
               n,g->imports,g->reads,g->bytes,g->fills);
        if(g->forwarders){
#ifdef CW_PLAN9
            fprint(2,"K15_FORWARD exports=%ud forwarded=%ud max_hops=%ud\n",
#else
            fprintf(stderr,"K15_FORWARD exports=%u forwarded=%u max_hops=%u\n",
#endif
                   g->forwarders,g->forwarded,g->hops);
        }
        if(g->fixups){
#ifdef CW_PLAN9
            fprint(2,"K14_RELOC rebased=%ud fixups=%ud patches=%ud\n",
#else
            fprintf(stderr,"K14_RELOC rebased=%u fixups=%u patches=%u\n",
#endif
                   g->rebased,g->fixups,g->patches);
        }
        if(g->delayed){
#ifdef CW_PLAN9
            fprint(2,"K13_DELAY ordinary=%ud delayed=%ud patch_fills=%ud\n",
#else
            fprintf(stderr,"K13_DELAY ordinary=%u delayed=%u patch_fills=%u\n",
#endif
                   g->imports-g->delayed,g->delayed,g->delayfills);
        }
    }
    k9drop(g);
    close(fd);
#ifdef CW_PLAN9
    fprint(2,"K3_PAGES status=%d peak_pages=%ud charged_peak=%ud faults=%ud evictions=%ud packed=%ud restored=%ud remaining=%ud steps=%ud code=%ud\n",
#else
    fprintf(stderr,"K3_PAGES status=%d peak_pages=%u charged_peak=%u faults=%u evictions=%u packed=%u restored=%u remaining=%u steps=%u code=%u\n",
#endif
           status,pool.peak,pool.peak_charged,pool.faults,pool.evictions,pool.packs,
           pool.restores,pool.live+pool.packed,steps,code);
    if(!pg_swap_close(&pool) || status || pool.live || pool.packed)return 65;
    return code>255?1:(int)code;
}
#endif
