/* SPDX-License-Identifier: GPL-3.0-only */
/* K9. Bind explicit private PE images. File names from a guest
 * are lookup keys only. All addresses in the binding table are guest VAs. */
#ifndef RYZ_LINK_H
#define RYZ_LINK_H

enum {
    K9Libraries=4, K9Imports=2048, K9Exports=2048, K9Name=96,
    K9Pages=8, K9Reads=4096,
    K14Bytes=256*1024, K14Fixups=65536,
    /* Each edge may need ordinary and delay terminators plus a handle. */
    K13Tables=1+2*K9Libraries,
    K9Slots=K9Imports+3*(K9Libraries+1)*K9Libraries
};
typedef struct K9Module K9Module;
typedef struct K9Link K9Link;
typedef struct K9Index K9Index;

/* Contiguous file-backed guest words to replace on a clean page fill.
 * Table zero is the ordinary IAT, followed by handle and delay IAT pairs. */
typedef struct K13Table K13Table;
struct K13Table {
    RyzMemWord file;
    unsigned rva,first,slots;
};
typedef struct K14Fix K14Fix;
struct K14Fix {
    unsigned site,target; /* both relative to the preferred base */
};
struct K9Module {
    int fd;
    RyzMemWord length,base,end,load;
    unsigned reloc,relbytes,nfix;
    K14Fix *fix;
    unsigned id,edges,delay,delbytes,unwind,unbytes;
    K13Table table[K13Tables];
    unsigned tables;
    unsigned exports,exbytes,imports,imbytes,iat,iatbytes;
    unsigned start,symbols,ordinal;
    char name[K9Name];
    DemandImage image;
};
struct K9Link {
    K9Module files[K9Libraries+1];
    unsigned count,segments,imports,slots,reads,bytes,fills,delayed,delayfills;
    unsigned relbytes,fixups,rebased,patches;
    unsigned forwarders,forwarded,hops;
    PgSegment loads[RyzMemRegions];
    RyzMemWord targets[K9Slots];
};
/* Discard the name index and metadata cache before guest execution. */
struct K9Index {
    K9Link *link;
    unsigned used,next,bound;
    /* One hop per export in ordinal order. A zero provider denotes code. */
    unsigned provider[K9Exports],target[K9Exports];
    unsigned order[K9Exports],seen[K9Exports];
    char names[K9Exports][K9Name];
    unsigned rva[K9Exports];
    RyzMemWord tag[K9Pages];
    unsigned char page[K9Pages][PgSize];
};

static int
k9readfile(K9Module *m,RyzMemWord off,unsigned char *p,unsigned n)
{
    long got;

    if(off>m->length || n>m->length-off)return 0;
    while(n){
        got=pread(m->fd,p,n,off);
        if(got<=0)return 0;
        off+=got;
        p+=got;
        n-=got;
    }
    return 1;
}

/* Cache by file and byte offset, independent of the layout of guest pages. */
static unsigned char*
k9page(K9Index *x,K9Module *m,RyzMemWord off)
{
    K9Link *g=x->link;
    RyzMemWord key,at;
    unsigned i,n;

    if(off>=m->length)return 0;
    at=off-off%PgSize;
    key=((RyzMemWord)(m->id+1)<<32)|at;
    for(i=0;i<K9Pages;i++)if(x->tag[i]==key)return x->page[i];
    if(g->reads>=K9Reads)return 0;
    i=x->next++%K9Pages;
    n=m->length-at<PgSize?(unsigned)(m->length-at):PgSize;
    if(!k9readfile(m,at,x->page[i],n))return 0;
    g->reads++;
    g->bytes+=n;
    x->tag[i]=key;
    return x->page[i];
}

/* Only backed section bytes. Never interpret a header, a zero-fill tail,
 * executable instructions or an IAT slot as link metadata. */
static int
k9offset(K9Module *m,RyzMemWord rva,unsigned n,unsigned rights,RyzMemWord *off)
{
    unsigned i;
    RyzMemWord start;
    PgSegment *s;

    if(!n || rva>=m->end-m->base || n>m->end-m->base-rva)return 0;
    for(i=1;i<m->image.count;i++){
        s=&m->image.loads[i];
        start=s->address-m->base;
        if(rva<start || n>s->file_bytes || rva-start>s->file_bytes-n)continue;
        if((s->flags&(PgR|PgX|(rights&PgW)))!=rights)return 0;
        *off=s->file_offset+(rva-start);
        return 1;
    }
    return 0;
}

/* Relocation sites are ordered by RVA, independently of raw section order.
 * The same index protects linker metadata and serves clean page faults. */
static unsigned
k14lower(K9Module *m,RyzMemWord rva)
{
    unsigned lo=0,hi=m->nfix,mid;

    while(lo<hi){
        mid=lo+(hi-lo)/2;
        if(m->fix[mid].site<rva)lo=mid+1;
        else hi=mid;
    }
    return lo;
}

static int
k13overlap(K9Module *m,RyzMemWord rva,unsigned n)
{
    K13Table *t;
    unsigned i;

    if(m->nfix){
        if(rva<m->reloc+m->relbytes && m->reloc<rva+n)return 1;
        i=k14lower(m,rva>7?rva-7:0);
        if(i<m->nfix && m->fix[i].site<rva+n)return 1;
    }
    for(i=0;i<m->tables;i++){
        t=&m->table[i];
        if(t->slots && rva<(RyzMemWord)t->rva+8*t->slots && t->rva<rva+n)return 1;
    }
    return 0;
}

static int
k9meta(K9Index *x,K9Module *m,RyzMemWord rva,unsigned char *p,unsigned n)
{
    RyzMemWord off;
    unsigned char *page;
    unsigned part;

    if(k13overlap(m,rva,n) || !k9offset(m,rva,n,PgR,&off))return 0;
    while(n){
        page=k9page(x,m,off);
        if(!page)return 0;
        part=PgSize-off%PgSize;
        if(part>n)part=n;
        memmove(p,page+off%PgSize,part);
        p+=part;
        off+=part;
        n-=part;
    }
    return 1;
}

/* K14 supports internal guest pointers in backed data, never instructions.
 * The destination can be in a mapped zero-fill tail, but not in a gap. */
static int
k14internal(K9Module *m,RyzMemWord va)
{
    PgSegment *s;
    unsigned i;

    for(i=1;i<m->image.count;i++){
        s=&m->image.loads[i];
        if(va>=s->address && va-s->address<s->memory_bytes)return 1;
    }
    return 0;
}

static int
k14relocs(K9Index *x,K9Module *m,unsigned dir,unsigned bytes)
{
    K9Link *g=x->link;
    unsigned char b[8];
    unsigned at=0,page=0,size,i,entry,site,before;
    RyzMemWord off,va;
    K14Fix *f;

    if(!bytes)return 1;
    if(dir%4 || bytes%4 || bytes>K14Bytes-g->relbytes ||
       !k9offset(m,dir,bytes,PgR,&off))return 0;
    g->relbytes+=bytes;
    /* Each site takes at least two directory bytes. Charge all modules. */
    m->fix=malloc((bytes/2)*sizeof *m->fix);
    if(!m->fix)return 0;
    while(at<bytes){
        if(bytes-at<8 || !k9meta(x,m,dir+at,b,8) || dm32(b)<=page)return 0;
        page=dm32(b);
        size=dm32(b+4);
        if(page%PgSize || size<12 || size%4 || size>bytes-at)return 0;
        before=m->nfix;
        for(i=8;i<size;i+=2){
            if(!k9meta(x,m,dir+at+i,b,2))return 0;
            entry=dm16(b);
            if(!entry && i+2==size)break; /* one ABSOLUTE padding word */
            site=page|(entry&4095);
            if((entry>>12)!=10 || site%8 || g->fixups==K14Fixups ||
               (m->nfix && site<=m->fix[m->nfix-1].site) ||
               ((RyzMemWord)site+8>dir && site<dir+bytes) ||
               !k9meta(x,m,site,b,8))return 0;
            va=dm64(b);
            if(!k14internal(m,va))return 0;
            f=&m->fix[m->nfix++];
            f->site=site;
            f->target=(unsigned)(va-m->base);
            g->fixups++;
        }
        if(before==m->nfix)return 0;
        at+=size;
    }
    /* From now on neither this directory nor its sites can double as
     * exports, import metadata, module handles or address tables. */
    m->reloc=dir;
    m->relbytes=bytes;
    return 1;
}

static int
k9text(K9Index *x,K9Module *m,RyzMemWord at,char *name,unsigned limit)
{
    unsigned i;
    unsigned char c;

    for(i=0;i<limit;i++){
        if(!k9meta(x,m,at+i,&c,1))return 0;
        name[i]=c;
        if(!c)return i!=0;
        if(c<33 || c>126)return 0;
    }
    return 0;
}

static int
k9string(K9Index *x,K9Module *m,RyzMemWord at,char *name)
{
    return k9text(x,m,at,name,K9Name);
}

static int
k9basename(char *name)
{
    unsigned i;
    char c;

    for(i=0;name[i];i++){
        c=name[i];
        if(c>='A' && c<='Z')c=name[i]=c+'a'-'A';
        if(!(c>='a' && c<='z') && !(c>='0' && c<='9') &&
           c!='_' && c!='-' && c!='.')return 0;
    }
    return i>4 && name[0]!='.' && !strcmp(name+i-4,".dll");
}

static int
k9exports(K9Index *x,K9Module *m,char *path)
{
    unsigned char h[40],b[4];
    unsigned i,n,rva;
    RyzMemWord functions,names,ordinals,off;
    char *p,*name,base[K9Name];

    for(p=path;*p;p++)if(*p=='/')path=p+1;
    if(strlen(path)>=K9Name)return 0;
    strcpy(base,path);
    if(!k9basename(base) || m->exbytes<40 ||
       !k9offset(m,m->exports,m->exbytes,PgR,&off) ||
       !k9meta(x,m,m->exports,h,40) || dm32(h) ||
       !k9string(x,m,dm32(h+12),m->name) || !k9basename(m->name) ||
       strcmp(base,m->name))return 0;
    for(i=1;i<m->id;i++)if(!strcmp(x->link->files[i].name,base))return 0;
    m->ordinal=dm32(h+16);
    n=dm32(h+20);
    if(!n || n>K9Exports-x->used || dm32(h+24)!=n ||
       !m->ordinal || m->ordinal>65536-n)return 0;
    functions=dm32(h+28);
    names=dm32(h+32);
    ordinals=dm32(h+36);
    m->start=x->used;
    m->symbols=n;
    /* Dense named exports, sorted as required by PE. Store targets in
     * ordinal order and keep the name-to-ordinal permutation separately. */
    for(i=0;i<n;i++){
        if(!k9meta(x,m,functions+4*i,b,4))return 0;
        rva=dm32(b);
        /* In-directory RVAs are forwarder strings. Resolve them only
         * after all DLL names and export permutations are known. */
        if((rva<m->exports || rva-m->exports>=m->exbytes) &&
           !k9offset(m,rva,1,PgR|PgX,&off))return 0;
        x->rva[m->start+i]=rva;
        name=x->names[m->start+i];
        if(!k9meta(x,m,names+4*i,b,4) || !k9string(x,m,dm32(b),name) ||
           (i && strcmp(x->names[m->start+i-1],name)>=0) ||
           !k9meta(x,m,ordinals+2*i,b,2) || dm16(b)>=n ||
           x->seen[m->start+dm16(b)])return 0;
        x->seen[m->start+dm16(b)]=1;
        x->order[m->start+i]=m->start+dm16(b);
    }
    x->used+=n;
    return 1;
}

static K9Module*
k9provider(K9Index *x,char *name)
{
    unsigned i;

    if(!k9basename(name))return 0;
    for(i=1;i<x->link->count;i++)
        if(!strcmp(name,x->link->files[i].name))return &x->link->files[i];
    return 0;
}

/* Both direct and forwarded references use the same global ordinal index.
 * K9Exports is outside the table even when the full budget is in use. */
static unsigned
k9lookup(K9Index *x,K9Module *dep,char *name,unsigned ordinal)
{
    unsigned lo,hi,mid;
    int cmp;

    if(!name){
        lo=ordinal-dep->ordinal;
        return lo<dep->symbols?dep->start+lo:K9Exports;
    }
    lo=dep->start;
    hi=lo+dep->symbols;
    while(lo<hi){
        mid=(lo+hi)/2;
        cmp=strcmp(name,x->names[mid]);
        if(!cmp)return x->order[mid];
        if(cmp<0)hi=mid;
        else lo=mid+1;
    }
    return K9Exports;
}

/* Accept STEM.Name and STEM.#ordinal only. Strings must terminate inside
 * the export directory. The stem indexes explicit grants, never a path. */
static int
k15forward(K9Index *x,K9Module *m,unsigned slot)
{
    char text[2*K9Name],dll[K9Name],*name;
    unsigned at=x->rva[slot],left,n,ordinal=0,to;
    K9Module *dep;

    if(at<m->exports || at-m->exports>=m->exbytes)return 1;
    left=m->exbytes-(at-m->exports);
    if(at-m->exports<40 ||
       !k9text(x,m,at,text,left<sizeof text?left:sizeof text))return 0;
    name=strchr(text,'.');
    if(!name)return 0;
    n=name-text;
    if(!n || n>K9Name-5)return 0;
    memmove(dll,text,n);
    strcpy(dll+n,".dll");
    dep=k9provider(x,dll);
    if(!dep || dep==m)return 0;
    name++;
    if(!*name || strlen(name)>=K9Name || strpbrk(name,"./\\:"))return 0;
    if(*name=='#'){
        if(!*++name || *name=='0')return 0;
        for(;*name;name++){
            if(*name<'0' || *name>'9')return 0;
            ordinal=10*ordinal+(*name-'0');
            if(ordinal>65535)return 0;
        }
        name=0;
    }
    to=k9lookup(x,dep,name,ordinal);
    if(to==K9Exports)return 0;
    x->provider[slot]=dep->id;
    x->target[slot]=to;
    m->edges|=1U<<dep->id;
    x->link->forwarders++;
    return 1;
}

static RyzMemWord
k9resolve(K9Index *x,K9Module *m,K9Module *dep,RyzMemWord value)
{
    char name[K9Name];
    unsigned char hint[2];
    unsigned slot,hops=0;

    if(value>>63){
        if(value&0x7fffffffffff0000ULL)return 0;
        slot=k9lookup(x,dep,0,(unsigned)value);
    }else{
        if(value>0xffffffffULL || (value&1) || !k9meta(x,m,value,hint,2) ||
           !k9string(x,m,value+2,name))return 0;
        slot=k9lookup(x,dep,name,0);
    }
    if(slot==K9Exports)return 0;
    /* Bind once per import, independent of the number of page refills.
     * The delay handle stays with the initial provider in k13delay. */
    for(;;){
        x->bound|=1U<<dep->id;
        if(!x->provider[slot])break;
        if(++hops>=K9Libraries)return 0;
        dep=&x->link->files[x->provider[slot]];
        slot=x->target[slot];
    }
    if(hops)x->link->forwarded++;
    if(hops>x->link->hops)x->link->hops=hops;
    return dep->load+x->rva[slot];
}

/* Reserve every patch before reading any symbol or export. Metadata cannot
 * borrow a slot that will later change meaning. No patch crosses sections. */
static int
k13reserve(K9Link *g,K9Module *m,unsigned rva,unsigned slots,unsigned rights)
{
    K13Table *t;

    if(m->tables>=K13Tables || !slots || slots>K9Slots-g->slots || rva%8 ||
       k13overlap(m,rva,8*slots))return 0;
    t=&m->table[m->tables];
    if(!k9offset(m,rva,8*slots,rights,&t->file) || t->file%8)return 0;
    t->rva=rva;
    t->slots=slots;
    t->first=g->slots;
    g->slots+=slots;
    m->tables++;
    return 1;
}

/* LLD emits AMD64 runtime function records for its delay helper. Accept
 * bounded, sorted ranges and version-one headers without handlers or
 * chained records. They are inert data. No exception dispatch is enabled. */
static int
k13unwind(K9Index *x,K9Module *m)
{
    RyzMemWord off;
    unsigned char rec[12],h[4];
    unsigned i,start,end=0,info,n;

    if(!m->unwind)return 1;
    if(!m->delay || m->unwind%4 || m->unbytes%12 || m->unbytes>4096*12 ||
       !k9offset(m,m->unwind,m->unbytes,PgR,&off))return 0;
    for(i=0;i<m->unbytes;i+=12){
        if(!k9meta(x,m,(RyzMemWord)m->unwind+i,rec,12))return 0;
        start=dm32(rec);
        if(start<end)return 0;
        end=dm32(rec+4);
        info=dm32(rec+8);
        if(end<=start || !k9offset(m,start,end-start,PgR|PgX,&off) ||
           info%4 || !k9meta(x,m,info,h,4) || h[0]!=1 || h[1]>end-start)return 0;
        n=4+4*((h[2]+1)/2);
        if(k13overlap(m,info,n) || !k9offset(m,info,n,PgR,&off))return 0;
    }
    return 1;
}

static int
k13layout(K9Index *x,K9Module *m)
{
    K9Link *g=x->link;
    unsigned char h[32],b[8];
    unsigned i,j,handle,iat,list;
    RyzMemWord off,thunk;

    if(m->iat){
        if(!m->imports || m->iatbytes%8 ||
           !k13reserve(g,m,m->iat,m->iatbytes/8,PgR))return 0;
    }else m->tables=1;
    if(!m->delay)return 1;
    if(m->delay%4 || m->delbytes<64 || m->delbytes%32 ||
       m->delbytes>(K9Libraries+1)*32 ||
       !k9offset(m,m->delay,m->delbytes,PgR,&off))return 0;
    for(i=0;i<m->delbytes;i+=32){
        if(!k9meta(x,m,(RyzMemWord)m->delay+i,h,32))return 0;
        if(i+32==m->delbytes){
            for(j=0;j<32;j++)if(h[j])return 0;
            break;
        }
        /* RVA descriptors only. No bound/unload tables or timestamps. */
        if(dm32(h)!=1 || dm32(h+20) || dm32(h+24) || dm32(h+28))return 0;
        handle=dm32(h+8);
        iat=dm32(h+12);
        list=dm32(h+16);
        if(iat%8 || list%8 || !k9meta(x,m,handle,b,8) || dm64(b) ||
           !k13reserve(g,m,handle,1,PgR|PgW))return 0;
        /* Every nonzero initial slot must point at backed local RX code.
         * Resolve it eagerly instead of calling the delay helper. */
        for(j=0;j<=K9Imports;j++){
            if(!k9meta(x,m,(RyzMemWord)iat+8*j,b,8))return 0;
            thunk=dm64(b);
            if(!thunk)break;
            if(thunk<m->base || !k9offset(m,thunk-m->base,1,PgR|PgX,&off))return 0;
        }
        if(!j || j>K9Imports || !k13reserve(g,m,iat,j+1,PgR|PgW) ||
           !k9offset(m,list,8*(j+1),PgR,&off))return 0;
    }
    return !k13overlap(m,m->delay,m->delbytes) && k13unwind(x,m);
}

static K9Module*
k13provider(K9Index *x,K9Module *m,unsigned rva,unsigned *seen)
{
    K9Module *dep;
    char name[K9Name];

    if(!k9string(x,m,rva,name))return 0;
    dep=k9provider(x,name);
    if(!dep || (*seen&(1U<<dep->id)))return 0;
    *seen|=1U<<dep->id;
    m->edges|=1U<<dep->id;
    return dep;
}

static int
k13delay(K9Index *x,K9Module *m)
{
    K9Link *g=x->link;
    K9Module *dep;
    K13Table *t;
    unsigned i,j,seen=0;
    unsigned char h[32],b[8];
    RyzMemWord list,v,va;

    for(i=1;i<m->tables;i+=2){
        if(!k9meta(x,m,(RyzMemWord)m->delay+32*((i-1)/2),h,32))return 0;
        dep=k13provider(x,m,dm32(h+4),&seen);
        if(!dep)return 0;
        g->targets[m->table[i].first]=dep->load;
        list=dm32(h+16);
        t=&m->table[i+1];
        for(j=0;j<t->slots;j++){
            if(!k9meta(x,m,list+8*j,b,8))return 0;
            v=dm64(b);
            if(j+1==t->slots){
                if(v)return 0;
                break;
            }
            if(!v || g->imports>=K9Imports || !(va=k9resolve(x,m,dep,v)))return 0;
            g->targets[t->first+j]=va;
            g->imports++;
            g->delayed++;
        }
    }
    return 1;
}

static int
k9imports(K9Index *x,K9Module *m)
{
    K9Link *g=x->link;
    K13Table *t=&m->table[0];
    unsigned char h[20],b[8],*page;
    unsigned i,j,seen=0,used=0;
    RyzMemWord list,slot,off,v,va;
    K9Module *dep;

    if(!k13delay(x,m))return 0;
    if(!m->imports)return !m->iat;
    if(m->imbytes<20 || !k9offset(m,m->imports,m->imbytes,PgR,&off))return 0;
    /* GNU ld includes the rest of .idata in the directory size. Scan only
     * the bounded descriptor prefix, including its mandatory null record. */
    for(i=0;i<=K9Libraries*20 && i+20<=m->imbytes;i+=20){
        if(!k9meta(x,m,(RyzMemWord)m->imports+i,h,20))return 0;
        list=dm32(h);
        if(!list){
            for(j=0;j<20;j++)if(h[j])return 0;
            return (i || m->id) && used==t->slots;
        }
        if(!m->iat || list%8 || dm32(h+4) || dm32(h+8) ||
           dm32(h+16)!=(RyzMemWord)m->iat+used*8)return 0;
        dep=k13provider(x,m,dm32(h+12),&seen);
        if(!dep)return 0;
        for(j=0;;j++){
            if(used>=t->slots || !k9meta(x,m,list+8*j,b,8))return 0;
            v=dm64(b);
            slot=t->file+8*used;
            page=k9page(x,m,slot);
            if(!page || dm64(page+slot%PgSize)!=v)return 0;
            used++;
            if(!v){
                if(!j)return 0;
                break;
            }
            if(g->imports>=K9Imports || !(va=k9resolve(x,m,dep,v)))return 0;
            g->targets[t->first+used-1]=va;
            g->imports++;
        }
    }
    return 0;
}

static int
k9open(K9Module *m,char *path)
{
#ifdef K9_PLAN9
    Dir *d;

    m->fd=open(path,OREAD);
    if(m->fd<0)return 0;
    d=dirfstat(m->fd);
    if(!d || (d->mode&DMDIR) || d->length<64){free(d);return 0;}
    m->length=d->length;
    free(d);
#else
    struct stat st;

    m->fd=open(path,O_RDONLY|O_NONBLOCK);
    if(m->fd<0 || fstat(m->fd,&st) || !S_ISREG(st.st_mode) || st.st_size<64)return 0;
    m->length=st.st_size;
#endif
    return 1;
}

/* Return a conflicting span's end. Unassigned modules have load zero. */
static RyzMemWord
k14conflict(K9Link *g,RyzMemWord start,RyzMemWord bytes)
{
    K9Module *m;
    unsigned i;
    RyzMemWord end;

    for(i=0;i<g->count;i++){
        m=&g->files[i];
        if(!m->load)continue;
        end=m->load+(m->end-m->base);
        if(start<end && m->load<start+bytes)return end;
    }
    return 0;
}

/* Reserve fixed images first. Give movable libraries their preferred
 * addresses in basename order before placing any displaced modules.
 * All addresses are in the interpreter's private guest address space. */
static int
k14place(K9Link *g)
{
    K9Module *order[K9Libraries],*m;
    unsigned i,j,n=0;
    RyzMemWord at,next,bytes;
    PgSegment *s;

    for(i=0;i<g->count;i++){
        m=&g->files[i];
        if(!m->nfix){
            if(k14conflict(g,m->base,m->end-m->base))return 0;
            m->load=m->base;
            continue;
        }
        for(j=n;j && strcmp(order[j-1]->name,m->name)>0;j--)
            order[j]=order[j-1];
        order[j]=m;
        n++;
    }
    for(i=0;i<n;i++){
        m=order[i];
        if(!k14conflict(g,m->base,m->end-m->base))m->load=m->base;
    }
    for(i=0;i<n;i++){
        m=order[i];
        if(m->load)continue;
        bytes=m->end-m->base;
        at=0x200000000ULL;
        for(;;){
            if(at>0x7fff00000000ULL-bytes)return 0;
            next=k14conflict(g,at,bytes);
            if(!next)break;
            at=(next+65535)&~65535ULL;
        }
        m->load=at;
        g->rebased++;
    }
    for(i=0;i<g->count;i++){
        m=&g->files[i];
        for(j=0;j<m->image.count;j++){
            s=&g->loads[g->segments++];
            *s=m->image.loads[j];
            s->address=m->load+(s->address-m->base);
            s->map_start=m->load+(s->map_start-m->base);
            s->map_end=m->load+(s->map_end-m->base);
            /* pg_fault adds offsets within this file, never to a host VA. */
            s->file_offset|=(RyzMemWord)i<<32;
        }
    }
    return 1;
}

static int
k9build(K9Index *x,unsigned n,char **paths)
{
    K9Link *g=x->link;
    K9Module *m;
    unsigned i,j,segments=0;
    RyzMemWord total=0;
    unsigned char *h,*o;

    for(i=0;i<=n;i++){
        m=&g->files[i];
        m->id=i;
        g->count=i+1;
        if(i && !k9open(m,paths[i-1]))return 0;
        if(m->length>0x100000000ULL || !(h=k9page(x,m,0)) ||
           !dm_pe(&m->image,h,m->length,i?DmLibrary:DmClient))return 0;
        o=h+dm32(h+60)+24;
        m->base=dm64(o+24);
        m->end=m->base+dm32(o+56);
        total+=m->end-m->base;
        if(total>ryzmem_bytes(RyzMemMaxMiB) ||
           m->image.count>RyzMemRegions-segments)return 0;
        segments+=m->image.count;
        m->exports=dm32(o+112);
        m->exbytes=dm32(o+116);
        m->imports=dm32(o+120);
        m->imbytes=dm32(o+124);
        m->iat=dm32(o+208);
        m->iatbytes=dm32(o+212);
        m->delay=dm32(o+216);
        m->delbytes=dm32(o+220);
        m->unwind=dm32(o+136);
        m->unbytes=dm32(o+140);
        if(!k14relocs(x,m,dm32(o+152),dm32(o+156)) || !k13layout(x,m))return 0;
        if(i && !k9exports(x,m,paths[i-1]))return 0;
    }
    if(!k14place(g))return 0;
    for(i=1;i<g->count;i++){
        m=&g->files[i];
        for(j=0;j<m->symbols;j++)
            if(!k15forward(x,m,m->start+j))return 0;
    }
    for(i=0;i<g->count;i++)if(!k9imports(x,&g->files[i]))return 0;
    /* Transitive closure. Refuse cycles and grants unreachable from the EXE. */
    for(i=1;i<g->count;i++)
        for(j=0;j<g->count;j++)
            if(g->files[j].edges&(1U<<i))g->files[j].edges|=g->files[i].edges;
    for(i=1;i<g->count;i++)if(g->files[i].edges&(1U<<i))return 0;
    /* Even dormant forwarders participate in cycle checks. They cannot
     * justify an unused grant. In a DAG every DLL needs a real incoming
     * import or a traversed hop, leaving the EXE as the sole root. */
    return g->files[0].edges==(1U<<g->count)-2 && x->bound==g->files[0].edges;
}

static void
k9drop(K9Link *g)
{
    unsigned i;

    if(!g)return;
    /* The caller owns the primary image descriptor. */
    for(i=0;i<g->count;i++){
        free(g->files[i].fix);
        if(i && g->files[i].fd>=0)close(g->files[i].fd);
    }
    free(g);
}

static K9Link*
k9plan(int fd,RyzMemWord length,unsigned n,char **paths)
{
    K9Link *g;
    K9Index *x;
    int ok;

    if(!n || n>K9Libraries)return 0;
    g=malloc(sizeof *g);
    x=malloc(sizeof *x);
    if(!g || !x){free(g);free(x);return 0;}
    memset(g,0,sizeof *g);
    memset(x,0,sizeof *x);
    g->files[0].fd=fd;
    g->files[0].length=length;
    x->link=g;
    ok=k9build(x,n,paths);
    free(x);
    if(ok)return g;
    k9drop(g);
    return 0;
}
#endif
