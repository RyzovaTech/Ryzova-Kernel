/* SPDX-License-Identifier: GPL-3.0-only */
/* Two-level namespace and per-file relocation index. All graph and
 * metadata walks are bounded independently of the mapped image size. */
#include "m20_image.h"
#include "m22_runtime.h"

static int
m20_dependencies(M20Graph *g,int inspect)
{
    unsigned reach[M20Files],i,j,k;
    M20File *f;
    M20Need *d;
    const char *reason=NULL,*kind;
    memset(reach,0,sizeof reach);
    for(i=1;i<g->files;i++)
        for(j=1;j<i;j++)
            if(!strcmp(g->file[i].id,g->file[j].id))reason="duplicate-id";
    for(i=0;i<g->files;i++){
        f=&g->file[i];
        for(j=0;j<f->deps;j++){
            d=&f->need[j];
            g->edges++;
            for(k=0;k<j;k++)
                if(!strcmp(d->key,f->need[k].key))reason="duplicate-edge";
            if(!strcmp(d->key,"/usr/lib/libSystem.B.dylib"))kind="system";
            else if(!i && g->objc && !strcmp(d->key,"/usr/lib/libobjc.A.dylib")){
                kind="objc";
                d->provider=M20Files;
                g->runtime=1;
            }else if(!i && g->posix && g->posix->options.foundation &&
                     (d->provider=m26_framework(d->key))!=0){
                kind=d->provider==M26CF?"CoreFoundation":"Foundation";
                g->frameworks++;
            }else if(!i && g->posix && g->posix->options.graphics && m36_framework(d->key)){
                d->provider=M36IO;
                kind="ImageIO";
                g->frameworks++;
            }else if(!i && g->posix && g->posix->options.graphics && m27_framework(d->key)){
                d->provider=M27CG;
                kind="CoreGraphics";
                g->frameworks++;
            }else if(!i && g->posix && g->posix->options.text && m28_framework(d->key)){
                d->provider=M28CT;
                kind="CoreText";
                g->frameworks++;
            }else if(!i && g->posix && g->posix->options.animation && m29_framework(d->key)){
                d->provider=M29QC;
                g->posix->quartz=1;
                kind="QuartzCore";
                g->frameworks++;
            }else if(!i && g->posix && g->posix->options.appkit && m30_framework(d->key)){
                d->provider=M30Kit;
                g->posix->appkit=1;
                kind="AppKit";
                g->frameworks++;
            }else if(m20_private(d->key)){
                for(k=1;k<g->files;k++)if(!strcmp(g->file[k].id,d->key))break;
                if(k==g->files)kind=reason="missing-library";
                else if(g->file[k].version<d->minimum)kind=reason="version";
                else{
                    d->provider=k;
                    reach[i]|=1U<<k;
                    kind="private";
                }
            }else if(strstr(d->key,".framework/")){
                g->frameworks++;
                kind=reason="unsupported-framework";
            }else kind=reason="unsupported-library";
            if(inspect){
#ifdef CW_PLAN9
                fprint(2,"M20_EDGE image=%ud kind=%s provider=%ud key=%s\n",i,kind,d->provider,d->key);
#else
                fprintf(stderr,"M20_EDGE image=%u kind=%s provider=%u key=%s\n",i,kind,d->provider,d->key);
#endif
            }
        }
    }
    /* Transitive closure includes back edges through any number of
     * supplied libraries. A diamond is valid, a disconnected input isn't. */
    for(k=1;k<g->files;k++)
        for(i=0;i<g->files;i++)if(reach[i]&(1U<<k))reach[i]|=reach[k];
    for(i=1;i<g->files;i++){
        if(reach[i]&(1U<<i))reason="cycle";
        if(!reason && !(reach[0]&(1U<<i)))reason="unused-library";
    }
    if(!reason && g->objc && !g->runtime &&
       !(g->posix && g->posix->options.foundation && !g->io.refs && !g->io.count))
        reason="missing-objc";
    if(reason)g->error=reason;
    return !reason;
}

/* Only declared runtime imports can reach the interpreter. Slot zero
 * is reserved for libSystem puts. The cache data token is never callable. */
static const char *m21_names[]={
    "_objc_msgSend", "_objc_msgSendSuper2", "_sel_registerName", "_sel_getUid",
    "_sel_getName", "_sel_isEqual", "_objc_getClass", "_objc_lookUpClass",
    "_objc_getMetaClass", "_object_getClass", "_objc_allocateClassPair",
    "_objc_registerClassPair", "_class_createInstance", "_object_dispose",
    "_class_getName", "_class_getSuperclass", "_class_isMetaClass",
    "_class_getInstanceSize", "_class_addMethod", "_class_replaceMethod",
    "_class_getInstanceMethod", "_class_getClassMethod", "_class_respondsToSelector",
    "_class_getMethodImplementation", "_method_exchangeImplementations",
    "_method_getImplementation", "_method_getName", "_method_getTypeEncoding",
    "_method_setImplementation"
};
#define M21_NAMES (sizeof m21_names/sizeof m21_names[0])

static uint64_t
m20_symbol(M20Graph *g,unsigned provider,const char *name)
{
    M20File *f;
    unsigned i;
    if(g->posix && g->posix->options.desktop){
        uint64_t address=b32_bind(g->posix,provider,name);
        if(!address)address=m31_bind(g->posix,provider,name);
        if(address)return address;
    }
    if(provider==M36IO)return m36_bind(g->posix,name);
    if((provider==M30Kit || !provider) && g->posix && g->posix->options.appkit){
        uint64_t address=m30_bind(g->posix,provider,name);
        if(address || provider==M30Kit)return address;
    }
    if((provider==M29QC || provider==M20Files || !provider) && g->posix && g->posix->options.animation){
        uint64_t address=m29_bind(g->posix,provider,name);
        if(address || provider==M29QC)return address;
    }
    if(provider>=M26CF && g->posix && g->posix->options.text){
        uint64_t addr=m28_bind(g->posix,provider,name);
        if(addr || provider==M28CT)return addr;
    }
    if(provider==M27CG)return m27_bind(g->posix,name);
    if(provider==M26CF || provider==M26NS)return m26_bind(g->posix,provider,name);
    if(provider==M20Files){
        if(g->posix && g->posix->options.foundation){
            uint64_t address=m26_bind(g->posix,provider,name);
            if(address)return address;
        }
        if(!strcmp(name,"__objc_empty_cache"))return MAC21_SERVICE+4096;
        for(i=0;i<M21_NAMES;i++){
            if(strcmp(name,m21_names[i]))continue;
            g->symbols|=1U<<i;
            return MAC21_SERVICE+16*(i+1);
        }
        return 0;
    }
    if(provider>=M20Files)return 0;
    f=&g->file[provider];
    if(!provider){
        if(g->posix)return m22_bind(g->posix,name);
        if(strcmp(name,"_puts"))return 0;
        g->puts=1;
        return M20_PUTS;
    }
    for(i=0;i<f->symbols;i++)
        if(!strcmp(f->symbol[i].name,name))return f->base+f->symbol[i].offset;
    return 0;
}

static unsigned
m20_lower(M20Graph *g,uint64_t tag)
{
    unsigned lo=0,hi=g->patches,mid;
    while(lo<hi){
        mid=lo+(hi-lo)/2;
        if(g->patch[mid].tag<tag)lo=mid+1;
        else hi=mid;
    }
    return lo;
}

static int
m20_slot(PgSegment *r,uint64_t delta)
{
    return r && !(delta%8) && r->file_bytes>=8 && delta<=r->file_bytes-8;
}

/* A deferred bind retains the symbol until first fill. Regular binds
 * must exist before entry. Both kinds are reapplied on clean refault. */
static int
m20_patch(M20Graph *g,M20File *f,uint64_t tag,unsigned ordinal,
          const char *name,int lazy,uint64_t rebase)
{
    M20Patch *p;
    unsigned i,provider=0,token=0;
    uint64_t target=0;
    if(g->patches==M20Patches)return 0;
    i=m20_lower(g,tag);
    p=g->patch+i;
    if(i<g->patches && p->tag==tag)return 0;
    if(name){
        if(!ordinal || ordinal>f->deps || name[0]!='_' || !name[1])return 0;
        provider=f->need[ordinal-1].provider;
        if(lazy){
            if(g->lazy==M20Lazy)return 0;
            memmove(g->deferred[g->lazy],name,strlen(name)+1);
            token=++g->lazy;
        }else{
            target=m20_symbol(g,provider,name);
            if(!target){g->error="unresolved-symbol";return 0;}
        }
        g->binds++;
    }else{
        /* Input is an unslid VM address. Never let a rebase escape
         * its own module into a neighbouring mapping or a virtual hole. */
        if(f!=g->file){
            if(rebase>=f->end-f->base)return 0;
            rebase+=f->base;
        }
        if(rebase<f->base || rebase>=f->end ||
           !ryzmem_access(&g->map,rebase,1,RyzMemRead))return 0;
        target=rebase;
        g->rebases++;
    }
    if(i<g->patches)memmove(p+1,p,(g->patches-i)*sizeof *p);
    g->patches++;
    p->tag=tag;
    p->target=target;
    p->provider=provider;
    p->lazy=token;
    return 1;
}

static int
m20_classic(M20Graph *g,M20File *f,unsigned stream)
{
    M20Block *b=&f->block[stream];
    unsigned char *p=g->scratch,word[8];
    unsigned n=b->size,i=0,op,v,ordinal=0,count,delta,type=0;
    uint64_t at=0,tag,skip;
    PgSegment *r=NULL;
    char name[Mac14Name];
    int reb=stream==M20Rebase,lazy=stream==M20Deferred;
    name[0]=0;
    if(!m20_meta(g,f,b->off,p,n))return 0;
    while(i<n){
        op=p[i++];
        v=op&15;
        if(!op){
            name[0]=0;
            r=NULL;
            ordinal=type=0;
            continue;
        }
        if(op==(reb?0x11:0x51)){type=1;continue;}
        if(!reb && (op&0xf0)==0x10){ordinal=v;continue;}
        if(!reb && op==0x20){
            if(!trie_uint(p,n,&i,&ordinal))return 0;
            continue;
        }
        if(!reb && op==0x40){
            if(!m20_name(name,p+i,n-i))return 0;
            i+=strlen(name)+1;
            continue;
        }
        if((op&0xf0)==(reb?0x20:0x70)){
            if(v>=f->segments || !(r=f->data[v]) || !trie_uint(p,n,&i,&delta))return 0;
            at=delta;
            continue;
        }
        if(!r)return 0;
        if(op==(reb?0x30:0x80)){
            if(!trie_uint(p,n,&i,&delta))return 0;
            at+=delta;
            continue;
        }
        if(reb && (op&0xf0)==0x40){at+=8*v;continue;}
        count=1;
        skip=0;
        if(reb && (op&0xf0)==0x50)count=v;
        else if(reb && op==0x60){
            if(!trie_uint(p,n,&i,&count))return 0;
        }else if(op==(reb?0x70:0xa0)){
            if(!trie_uint(p,n,&i,&delta))return 0;
            skip=delta;
        }else if(!reb && (op&0xf0)==0xb0)skip=8*v;
        else if(op==(reb?0x80:0xc0)){
            if(!trie_uint(p,n,&i,&count) || !trie_uint(p,n,&i,&delta))return 0;
            skip=delta;
        }else if(reb || op!=0x90)return 0;
        if(!count || count>M20Patches-g->patches || (!type && !lazy))return 0;
        while(count--){
            if(!m20_slot(r,at))return 0;
            tag=r->file_offset+at;
            if(reb){
                if(!m20_meta(g,f,tag%M20_STRIDE,word,8) ||
                   !m20_patch(g,f,tag,0,NULL,0,dm64(word)))return 0;
            }else if(!m20_patch(g,f,tag,ordinal,name,lazy,0))return 0;
            at+=8+skip;
        }
    }
    return !p[n-1];
}

/* DYLD_CHAINED_PTR_64_OFFSET and PTR_64 with plain import records.
 * Read only the pointer words needed to walk validated page chains. */
static int
m20_chains(M20Graph *g,M20File *f)
{
    M20Block *b=&f->block[M20Chains];
    unsigned char *p=g->scratch,*q,word[8],used[M20Patches];
    unsigned n=b->size,starts,imports,names,count,i,j,offset,size,pages,format;
    unsigned prev,pos,next,index,record;
    uint64_t at,tag,value;
    char name[Mac14Name];
    PgSegment *r;
    if(n<32 || !m20_meta(g,f,b->off,p,n) || dm32(p) || dm32(p+20)!=1 || dm32(p+24))return 0;
    starts=dm32(p+4);
    imports=dm32(p+8);
    names=dm32(p+12);
    count=dm32(p+16);
    if(starts<28 || starts>n-4 || imports>n || imports<starts+4+4*f->segments ||
       dm32(p+starts)!=f->segments || count>M20Patches ||
       names<imports+4*count || names>n)return 0;
    memset(used,0,count);
    prev=starts+4+4*f->segments;
    for(i=0;i<f->segments;i++){
        offset=dm32(p+starts+4+i*4);
        if(!offset)continue;
        if(offset>imports-starts || starts+offset<prev || imports-starts-offset<22 ||
           !(r=f->data[i]))return 0;
        q=p+starts+offset;
        size=dm32(q);
        pages=dm16(q+20);
        format=dm16(q+6);
        if(size<22+pages*2 || size>imports-starts-offset || dm16(q+4)!=g->page ||
           (format!=6 && format!=2) || dm64(q+8)!=r->address-f->base || dm32(q+16) ||
           pages>(r->memory_bytes+g->page-1)/g->page)return 0;
        prev=starts+offset+size;
        for(j=0;j<pages;j++){
            pos=dm16(q+22+j*2);
            if(pos==65535)continue;
            for(;;){
                at=(uint64_t)j*g->page+pos;
                if(pos>g->page-8 || !m20_slot(r,at))return 0;
                tag=r->file_offset+at;
                if(!m20_meta(g,f,tag%M20_STRIDE,word,8))return 0;
                value=dm64(word);
                next=(unsigned)(value>>51)&4095;
                value&=~(UINT64_C(4095)<<51);
                if(value>>63){
                    index=(unsigned)value&0xffffff;
                    if((value&~(UINT64_C(1)<<63))!=index || index>=count)return 0;
                    record=dm32(p+imports+4*index);
                    if((record&256) || (record>>9)>=n-names ||
                       !m20_name(name,p+names+(record>>9),n-names-(record>>9)) ||
                       !m20_patch(g,f,tag,record&255,name,0,0))return 0;
                    used[index]=1;
                }else{
                    if(value>>36)return 0;
                    if(format==6 && f==g->file)value+=f->base;
                    if(!m20_patch(g,f,tag,0,NULL,0,value))return 0;
                }
                if(!next)break;
                pos+=next*4;
            }
        }
    }
    for(i=0;i<count;i++)if(!used[i])return 0;
    return 1;
}

static int
m20_plan(M20Graph *g,char **path,int inspect)
{
    unsigned i,j;
    M20File *f;
    ryzmem_space(&g->map,M20_STRIDE);
    for(i=0;i<g->files;i++){
        f=&g->file[i];
        if(!m20_open(f,path[i])){g->error="open";return 0;}
        if(i)f->base=((g->file[i-1].end+g->page-1)/g->page+1)*g->page;
        g->filebytes+=f->length;
        if(!m20_layout(g,i)){g->error="layout";return 0;}
    }
    if(!m20_dependencies(g,inspect))return 0;
    g->error="fixups";
    for(i=0;i<g->files;i++){
        f=&g->file[i];
        if(f->block[M20Chains].size && !m20_chains(g,f))return 0;
        for(j=0;j<M20Exports;j++)
            if(f->block[j].size && !m20_classic(g,f,j))return 0;
    }
    g->error=NULL;
    return 1;
}
