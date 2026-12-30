/* SPDX-License-Identifier: GPL-3.0-only */
/* File-backed AMD64 and ARM64 Mach-O admission. The only opens come from argv.
 * __LINKEDIT stays on disk. Each mapped file range carries a module
 * number in the high bits of its pager cookie, never a host address. */
#include "../windows/demand.h"
#include "m14_trie.h"
#include "m21_io.h"

enum {
    M20Files=9, M20Deps=16, M20Segments=8, M20Chunk=65536,
    M20Patches=2048, M20Lazy=256, M20Output=4096,
    M20Rebase=0, M20Bind, M20Weak, M20Deferred, M20Exports, M20Chains
};
#define M20_STRIDE (UINT64_C(1)<<48)
#define M20_PUTS MAC21_SERVICE

typedef struct M20Block M20Block;
typedef struct M20Need M20Need;
typedef struct M20File M20File;
typedef struct M20Patch M20Patch;
typedef struct M20Graph M20Graph;
struct M20Block { unsigned off, size; };
struct M20Need {
    char key[Mac14Name];
    unsigned minimum, provider;
};
struct M20File {
    int fd;
    uint64_t length, base, link, linksize, end;
    unsigned segments, text, bytes, version, deps, symbols;
    PgSegment *data[M20Segments];
    char id[Mac14Name];
    M20Need need[M20Deps];
    Mac14Symbol symbol[Mac14Exports];
    M20Block block[6];
};
struct M20Patch {
    uint64_t tag, target;
    unsigned provider, lazy;
};
struct M20Graph {
    Mac21IO io;
    struct Mac22 *posix;
    PgSpace *space;
    unsigned page, objc, runtime, symbols;
    DemandImage image;
    RyzMemSpace map;
    M20File file[M20Files];
    unsigned files, metadata, edges, frameworks, binds, rebases, patches;
    unsigned lazy, resolved, fills, applied, puts, written;
    uint64_t filebytes, mapped, fetched;
    M20Patch patch[M20Patches];
    char deferred[M20Lazy][Mac14Name];
    unsigned char scratch[M20Chunk];
    TrieNode nodes[2*Mac14Exports];
    const char *error;
};

#ifdef M33_SHELL
#include "bundle.h"
/* Only a shell worker uses the launcher's existing bundle resolver. */
static int m33_image;
#endif

static int
m20_open(M20File *f,char *path)
{
#ifdef CW_PLAN9
    Dir *d;
    f->fd=open(path,OREAD);
    if(f->fd<0)return 0;
    d=dirfstat(f->fd);
    if(!d)return 0;
#ifdef M33_SHELL
    if(m33_image && (d->mode&DMDIR)){
        mac_bundle_select(path,f->fd,d);
        free(d);
        d=dirfstat(f->fd);
        if(!d)return 0;
    }
#endif
    if(!(d->mode&DMDIR) && d->length>=32)f->length=d->length;
    free(d);
#else
    struct stat st;
#ifdef M33_SHELL
    const char *err;
    f->fd=m33_image?mac_bundle_open(path,&err):open(path,O_RDONLY);
#else
    f->fd=open(path,O_RDONLY);
#endif
    if(f->fd<0 || fstat(f->fd,&st))return 0;
    if(S_ISREG(st.st_mode) && st.st_size>=32)f->length=st.st_size;
#endif
    return f->length && f->length<M20_STRIDE;
}

/* Each graph member has its own descriptor and logical size. The shared
 * standalone loader can use a sliced source, so never pass an int pointer
 * as its opaque reader context. M20 admits thin files starting at zero. */
static int
m20_read(M20File *f,uint64_t off,unsigned char *buf,size_t bytes)
{
    long n;
    if(off>f->length || bytes>f->length-off)return 0;
    while(bytes){
        n=pread(f->fd,buf,bytes,off);
        if(n<=0)return 0;
        buf+=n;
        off+=n;
        bytes-=n;
    }
    return 1;
}

static int
m20_meta(M20Graph *g,M20File *f,uint64_t off,unsigned char *p,unsigned n)
{
    if(n>M20Chunk || n>4*RyzMemMiB-g->metadata || !m20_read(f,off,p,n))return 0;
    g->metadata+=n;
    return 1;
}

static int
m20_fixed(const unsigned char *p,const char *name)
{
    unsigned i=strlen(name);
    if(memcmp(p,name,i))return 0;
    for(;i<16;i++)if(p[i])return 0;
    return 1;
}

/* Bounded, printable identifiers also keep dependency reports one per line. */
static int
m20_name(char *dst,const unsigned char *p,unsigned n)
{
    unsigned i;
    for(i=0;i<n && i<Mac14Name;i++){
        if(!p[i]){
            if(!i)return 0;
            memmove(dst,p,i+1);
            return 1;
        }
        if(p[i]<33 || p[i]>126)return 0;
    }
    return 0;
}

static int
m20_private(const char *key)
{
    unsigned i,n=strlen(key);
    if(n<14 || memcmp(key,"@rpath/",7) || strcmp(key+n-6,".dylib"))return 0;
    for(i=7;i<n;i++){
        int c=key[i];
        if(!((c>='a' && c<='z') || (c>='A' && c<='Z') ||
             (c>='0' && c<='9') || c=='_' || c=='-' || (i>7 && c=='.')))return 0;
    }
    return 1;
}

/* Only the executable may register Objective-C metadata. The runtime
 * canonicalizes writable selector slots after reading all method lists. */
static int
m21_section(Mac21IO *io,const unsigned char *p,const unsigned char *q,
            uint64_t at,uint64_t size,unsigned kind)
{
    if(!io || kind==1 || kind==12 || m20_fixed(q,"__objc_catlist") ||
       m20_fixed(q,"__objc_nlcatlist") || m20_fixed(q,"__objc_nlclslist"))return 0;
    if(io->framework && m20_fixed(q,"__objc_intobj")){
        if(io->integers || at%8 || size%24 || size/24>4096 || kind ||
           !m20_fixed(p+8,"__DATA_CONST"))return 0;
        io->integers=at;
        io->intcount=(unsigned)(size/24);
    }else if(m20_fixed(q,"__objc_classlist")){
        if(io->classes || !size || at%8 || size%8 || size/8>Mac15Classes ||
           (!m20_fixed(p+8,"__DATA_CONST") && !m20_fixed(p+8,"__DATA")))return 0;
        io->classes=at;
        io->count=(unsigned)(size/8);
    }else if(m20_fixed(q,"__objc_selrefs")){
        if(io->selectors || !size || at%8 || size%8 || size/8>Mac15Selectors ||
           !m20_fixed(p+8,"__DATA"))return 0;
        io->selectors=at;
        io->refs=(unsigned)(size/8);
    }else if(!m20_fixed(q,"__objc_data") && !m20_fixed(q,"__objc_const") &&
             !m20_fixed(q,"__objc_classrefs") && !m20_fixed(q,"__objc_superrefs") &&
             !m20_fixed(q,"__objc_ivar") && !m20_fixed(q,"__objc_imageinfo") &&
             !m20_fixed(q,"__objc_methname") && !m20_fixed(q,"__objc_classname") &&
             !m20_fixed(q,"__objc_methtype") && !m20_fixed(q,"__objc_methlist") &&
             !m20_fixed(q,"__objc_stubs"))return 0;
    return 1;
}

static int
m20_sections(M20File *f,const unsigned char *p,unsigned count,int text,unsigned header,Mac21IO *io)
{
    uint64_t va=dm64(p+24),len=dm64(p+32),off=dm64(p+40),raw=dm64(p+48);
    const unsigned char *q;
    unsigned i,kind;
    for(i=0;i<count;i++){
        uint64_t at,size;
        q=p+72+80*i;
        at=dm64(q+32);
        size=dm64(q+40);
        kind=dm32(q+64)&255;
        if(memcmp(q+16,p+8,16) || at<va || size>len || at-va>len-size ||
           dm32(q+56) || dm32(q+60) || kind==9 || kind==10 || kind>=17 ||
           (!memcmp(q,"__objc",6) && !m21_section(io,p,q,at,size,kind)))return 0;
        if(kind==1 || kind==12){
            if(text || dm32(q+48))return 0;
        }else if(size>raw || at-va>raw-size || off+at-va!=dm32(q+48))return 0;
        if(io && io->framework && m20_fixed(q,"__cfstring")){
            if(io->cfstrings || at%8 || size%32 || size/32>4096 || kind ||
               (!m20_fixed(p+8,"__DATA_CONST") && !m20_fixed(p+8,"__DATA")))return 0;
            io->cfstrings=at;
            io->literals=(unsigned)(size/32);
        }
        if(m20_fixed(q,"__text")){
            if(!text || f->bytes || !size || size>UINT32_MAX ||
               at-va<header || at-va>UINT32_MAX)return 0;
            f->text=(unsigned)(at-va);
            f->bytes=(unsigned)size;
        }
    }
    return 1;
}

static int
m20_segment(M20Graph *g,unsigned index,unsigned char *p,unsigned n,unsigned header)
{
    M20File *f=&g->file[index];
    uint64_t va,len,off,raw,tag=index*M20_STRIDE;
    unsigned rights,flags,sections,slot=f->segments++;
    int text,writable,constant;
    if(slot>=M20Segments || n<72)return 0;
    va=dm64(p+24);
    len=dm64(p+32);
    off=dm64(p+40);
    raw=dm64(p+48);
    rights=dm32(p+60);
    sections=dm32(p+64);
    flags=dm32(p+68);
    if(!len || va%g->page || off%g->page || raw>len || off>f->length || raw>f->length-off ||
       va>=M20_STRIDE || len>M20_STRIDE-va || dm32(p+56)!=rights ||
       (n-72)%80 || (n-72)/80!=sections || f->linksize)return 0;
    if(m20_fixed(p+8,"__PAGEZERO"))
        return !index && !slot && !va && !off && !raw && !rights && !sections && !flags &&
               len==UINT64_C(0x100000000);
    text=m20_fixed(p+8,"__TEXT");
    if(text){
        if(slot!=(index?0U:1U) || off || raw<header || rights!=5 ||
           va!=(index?0:UINT64_C(0x100000000)))return 0;
        if(!index)f->base=va;
    }else if(!f->bytes || va<(index?0:f->base) || va+(index?f->base:0)<f->end)return 0;
    if(index)va+=f->base;
    if(m20_fixed(p+8,"__LINKEDIT")){
        if(rights!=1 || sections || flags || !raw || off+raw!=f->length)return 0;
        f->link=off;
        f->linksize=raw;
        return 1;
    }
    constant=m20_fixed(p+8,"__DATA_CONST");
    writable=m20_fixed(p+8,"__DATA");
    if((!text && !constant && !writable) || (!text && rights!=3) ||
       (flags && !(constant && flags==16)) ||
       !m20_sections(f,p,sections,text,header,!index && g->objc?&g->io:0) ||
       !dm_add(&g->image,&g->map,tag+f->length,va,len,tag+off,raw,
               constant?RyzMemRead:rights))return 0;
    if(!text)f->data[slot]=&g->image.loads[g->image.count-1];
    f->end=g->image.loads[g->image.count-1].map_end;
    g->mapped+=len;
    return 1;
}

static int
m20_layout(M20Graph *g,unsigned index)
{
    unsigned char h[32],*p=g->scratch;
    M20File *f=&g->file[index];
    unsigned i,j,n,c,size,left,off,first=g->image.count,classic=0,chains=0,exports=0,dyld=0;
    uint64_t entry=0;
    M20Block *b;
    unsigned cpu,page;
    if(!m20_meta(g,f,0,h,sizeof h) || dm32(h)!=0xfeedfacf)return 0;
    cpu=dm32(h+4);
    if(cpu==0x01000007 && (dm32(h+8)&0xffffff)==3)page=4096;
    else if(cpu==0x0100000c && !dm32(h+8))page=16384;
    else return 0;
    if(index && page!=g->page)return 0;
    g->page=page;
    if(dm32(h+12)!=(index?6U:2U) ||
       (dm32(h+24)&0x85)!=0x85 || dm32(h+28))return 0;
    n=dm32(h+16);
    left=dm32(h+20);
    if(!n || n>512 || !m20_meta(g,f,32,p,left))return 0;
    for(i=0;i<n;i++,p+=size,left-=size){
        if(left<8)return 0;
        c=dm32(p);
        size=dm32(p+4);
        if(size<8 || size%8 || size>left)return 0;
        switch(c){
        case 0x19:
            if(!m20_segment(g,index,p,size,32+dm32(h+20)))return 0;
            break;
        case 0x80000028U:
            if(index || size!=24 || entry || dm64(p+16))return 0;
            entry=dm64(p+8);
            if(!entry)return 0;
            break;
        case 0xe:
            if(index || dyld++ || size<26 || dm32(p+8)!=12 ||
               memcmp(p+12,"/usr/lib/dyld",14))return 0;
            break;
        case 12: case 13:
            if(size<24 || (off=dm32(p+8))<24 || off>=size ||
               dm32(p+20)>dm32(p+16))return 0;
            if(c==13){
                if(!index || f->id[0] || !m20_name(f->id,p+off,size-off) ||
                   !m20_private(f->id))return 0;
                f->version=dm32(p+16);
            }else{
                if(f->deps==M20Deps || !m20_name(f->need[f->deps].key,p+off,size-off))return 0;
                f->need[f->deps++].minimum=dm32(p+20);
            }
            break;
        case 0x80000022U:
            if(size!=48 || classic++ || chains || exports)return 0;
            for(j=0;j<5;j++){
                f->block[j].off=dm32(p+8+j*8);
                f->block[j].size=dm32(p+12+j*8);
            }
            break;
        case 0x80000033U: case 0x80000034U:
            if(size!=16 || classic || (c==0x80000033U?exports++:chains++))return 0;
            b=&f->block[c==0x80000033U?M20Exports:M20Chains];
            b->off=dm32(p+8);
            b->size=dm32(p+12);
            if(!b->size)return 0;
            break;
        /* No host rpath search or signature trust. These carry no authority. */
        case 2: case 11: case 0x1b: case 0x1d: case 0x24: case 0x26:
        case 0x29: case 0x2a: case 0x32: case 0x8000001cU:
            break;
        default:return 0;
        }
    }
    if(left || !f->bytes || !f->linksize || f->block[M20Weak].size ||
       (page==16384 && (f->text%4 || f->bytes%4 || entry%4)))return 0;
    for(i=first;i<g->image.count;i++){
        PgSegment *r=&g->image.loads[i];
        if(r->file_bytes && r->file_offset%M20_STRIDE+r->file_bytes>f->link)return 0;
    }
    for(i=0;i<6;i++){
        b=&f->block[i];
        if(!b->size)continue;
        if(b->size>M20Chunk || b->off<f->link || (uint64_t)b->off+b->size>f->length)return 0;
        for(j=0;j<i;j++){
            M20Block *q=&f->block[j];
            if(q->size && b->off<(uint64_t)q->off+q->size &&
               q->off<(uint64_t)b->off+b->size)return 0;
        }
    }
    if(!index){
        if(!dyld || entry<f->text || entry-f->text>=f->bytes)return 0;
        g->image.entry=f->base+entry;
        return 1;
    }
    b=&f->block[M20Exports];
    p=g->scratch;
    return f->id[0] && b->size && m20_meta(g,f,b->off,p,b->size) &&
           mac14_exports(p,b->size,f->text,f->bytes,page==16384?4:1,f->symbol,&f->symbols,g->nodes);
}
