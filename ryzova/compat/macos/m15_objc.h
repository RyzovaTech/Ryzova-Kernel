/* SPDX-License-Identifier: GPL-3.0-only */
/* Terminal-only Objective-C runtime. Metadata and identity are private to
 * this launch. Guest addresses never become native function pointers. */
enum {
    OcNames = 320, OcWidth = 128, OcMethods = 128, OcCacheSlots = 64, OcInstances = 128,
    OcMaxInstance = 4096, OcStorage = Mac21Storage,
    OcDynamic = 0x22000, OcMethodHandle = 0x23000, OcDispatch = 6
};

typedef struct OcClass OcClass;
struct OcClass {
    Word cls, meta, parent, name;
    unsigned int size, registered;
};
typedef struct OcMethod OcMethod;
struct OcMethod {
    Word owner, sel, types, imp;
};
typedef struct OcInstance OcInstance;
struct OcInstance {
    Word address, cls;
    unsigned int size;
};
typedef struct OcCacheEntry OcCacheEntry;
struct OcCacheEntry {
    Word start;
    OcMethod *method;
};
typedef struct OcRuntime OcRuntime;
struct OcRuntime {
    Mac21IO *io;
    const Mac14Link *link;
    const Mac14Object *main_image;
    OcCacheEntry cache[OcCacheSlots];
    unsigned char *arena;
    unsigned int names, classes, methods, instances, used;
    char strings[OcNames][OcWidth];
    OcClass table[Mac15Classes];
    OcMethod method[OcMethods];
    OcInstance instance[OcInstances];
};

static int
oc_in(Word at, unsigned int size, Word base, unsigned int bytes)
{
    return size<=bytes && at>=base && at-base<=bytes-size;
}

static int
oc_code(const OcRuntime *rt, Word imp)
{
    const Mac14Object *o=rt->main_image;
    unsigned int i, j;
    int arm;
    if(rt->io)return rt->io->exported(rt->io->context,imp);
    arm=o->plan.cpu==Arm64;
    if(arm && imp%4)return 0;
    if(oc_in(imp,arm?4:1,MAC8_BASE+o->text,o->text_size))return 1;
    /* A private IMP must be an exact, validated guest function export.
     * Never admit arbitrary interiors, service tokens or native pointers. */
    for(i=1;i<=rt->link->count;i++){
        o=&rt->link->object[i];
        if(!oc_in(imp,arm?4:1,MAC8_BASE+o->base+o->text,o->text_size))continue;
        for(j=0;j<o->symbols;j++)
            if(imp==MAC8_BASE+o->base+o->symbol[j].offset)return 1;
    }
    return 0;
}

/* Metadata never borrows a frame. A subsequent name, selector or
 * superclass lookup can fault and evict the page we just read. */
static int
oc_image(const OcRuntime *rt, Word at, unsigned int size, unsigned char *dst, unsigned int rights)
{
    Mac21IO *io=rt->io;
    if(io){
        if(at<io->base || at>=io->end || size>io->end-at)return 0;
        return io->transfer(io->context,at,dst,size,rights);
    }
    if(!mac8_access(&rt->main_image->plan,at,size,rights))return 0;
    if(dst){
        if(rights==Mac8Write)memmove(rt->arena+(at-MAC8_BASE),dst,size);
        else memmove(dst,rt->arena+(at-MAC8_BASE),size);
    }
    return 1;
}

static Word
oc_heap(const OcRuntime *rt)
{
    return rt->io?rt->io->heap:HEAP_BASE;
}

static int
oc_storage(OcRuntime *rt,Word at,unsigned char *data,unsigned int size,int write)
{
    if(!oc_in(at,size,oc_heap(rt),OcStorage))return 0;
    if(rt->io)return rt->io->transfer(rt->io->context,at,data,size,write?Mac8Write:Mac8Read);
    if(write)memmove(rt->arena+(at-MAC8_BASE),data,size);
    else memmove(data,rt->arena+(at-MAC8_BASE),size);
    return 1;
}

static Word
oc_ref(OcRuntime *rt,Word at)
{
    unsigned char data[8];
    return oc_image(rt,at,8,data,Mac8Read)?read_le(data,8):0;
}

static Word
oc_intern(OcRuntime *rt, const char *key)
{
    unsigned int i;
    Word at;
    for(i=0;i<rt->names;i++)
        if(!strcmp(rt->strings[i],key))return oc_heap(rt)+i*OcWidth;
    if(i==OcNames)return 0;
    at=oc_heap(rt)+i*OcWidth;
    memmove(rt->strings[i],key,strlen(key)+1);
    if(!oc_storage(rt,at,(unsigned char *)rt->strings[i],strlen(key)+1,1))return 0;
    rt->names++;
    return at;
}

static const char *
oc_string(const OcRuntime *rt, Word key)
{
    Word offset=key-oc_heap(rt);
    if(offset%OcWidth || offset/OcWidth>=rt->names)return 0;
    return rt->strings[offset/OcWidth];
}

static Word
oc_key(OcRuntime *rt, Word at, const unsigned char *stack)
{
    unsigned int i;
    char name[OcWidth];
    unsigned char byte;
    const unsigned char *p;
    if(at>~(Word)0-OcWidth)return 0;
    for(i=0;i<OcWidth;i++){
        p=oc_image(rt,at+i,1,&byte,Mac8Read)?&byte:0;
        if(!p && rt->io && rt->io->objc &&
           (oc_in(at+i,1,rt->io->top-StackBytes,StackBytes) ||
            oc_in(at+i,1,rt->io->heap,OcStorage)) &&
           rt->io->transfer(rt->io->context,at+i,&byte,1,Mac8Read))p=&byte;
        if(!p && stack && stack_span(at+i,1))p=stack+(at+i-StackBase);
        if(!p && stack && oc_in(at+i,1,HEAP_BASE,Mac8HeapBytes))
            p=rt->arena+(at+i-MAC8_BASE);
        if(!p)return 0;
        if(!*p){
            name[i]=0;
            return i?oc_intern(rt,name):0;
        }
        if(*p<33 || *p>126)return 0;
        name[i]=*p;
    }
    return 0;
}

static OcClass *
oc_class(OcRuntime *rt, Word key)
{
    unsigned int i;
    for(i=0;i<rt->classes;i++){
        OcClass *c=&rt->table[i];
        if(c->cls==key || c->meta==key)return c;
    }
    return 0;
}

static OcClass *
oc_named(OcRuntime *rt, Word key)
{
    unsigned int i;
    for(i=0;i<rt->classes;i++)
        if(rt->table[i].name==key)return &rt->table[i];
    return 0;
}

static Word
oc_parent(OcRuntime *rt, Word key)
{
    OcClass *c=oc_class(rt,key), *parent;
    if(!c)return 0;
    if(c->cls==key)return c->parent;
    parent=oc_class(rt,c->parent);
    return parent?parent->meta:c->cls;
}

static OcMethod *
oc_find(OcRuntime *rt, Word owner, Word sel, int inherit)
{
    unsigned int i, depth;
    OcCacheEntry *slot=0;
    if(inherit && owner){
        slot=&rt->cache[((owner>>3)^(sel/OcWidth))%OcCacheSlots];
        if(slot->start==owner && slot->method && slot->method->sel==sel)
            return slot->method;
        slot->start=owner;
        slot->method=0;
    }
    for(depth=0;owner && depth<=2*Mac15Classes;depth++){
        for(i=0;i<rt->methods;i++){
            OcMethod *m=&rt->method[i];
            if(m->owner==owner && m->sel==sel){
                if(slot)slot->method=m;
                return m;
            }
        }
        if(!inherit)break;
        owner=oc_parent(rt,owner);
    }
    return 0;
}

/* Scalar and object registers only. Accept clang frame offsets or the
 * compact form (e.g. I@:I). Exclude floating, struct and variadic ABIs. */
static int
oc_signature(const char *types, const char *selector)
{
    unsigned int i=0, args=0;
    const char *s;
    if(!types || !selector || !strcmp(selector,"initialize") || !strcmp(selector,"load"))
        return 0;
    for(s=selector;*s;s++)if(*s==':')args++;
    if(args>4)return 0;
    while(*types){
        int c=*types++;
        if(i==1){if(c!='@')return 0;}
        else if(i==2){if(c!=':')return 0;}
        else if(!(i==0 && c=='v') && !strchr("@#:BcCsSiIlLqQ*",c))return 0;
        while(*types>='0' && *types<='9')types++;
        i++;
    }
    return i==args+3;
}

static int
oc_add(OcRuntime *rt, Word owner, Word key, Word types, Word imp)
{
    OcMethod *m;
    if(rt->methods==OcMethods || !oc_code(rt,imp) ||
       !oc_signature(oc_string(rt,types),oc_string(rt,key)) ||
       oc_find(rt,owner,key,0))return 0;
    /* A new override may shadow an entry cached on any descendant.
     * Replacements mutate the same stable OcMethod and need no flush. */
    memset(rt->cache,0,sizeof rt->cache);
    m=&rt->method[rt->methods++];
    m->owner=owner; m->sel=key; m->types=types; m->imp=imp;
    return 1;
}

static int
oc_method_list(OcRuntime *rt, Word owner, Word list)
{
    unsigned char p[24];
    Mac21IO *io=rt->io;
    const Mac14Object *o=rt->main_image;
    Word selectors=io?io->selectors:MAC8_BASE+o->objc.selectors;
    unsigned int refs=io?io->refs:o->objc.refs;
    unsigned int flags, size, count, i;
    Word name, types, imp, at;
    if(!list)return 1;
    if(list%4 || !oc_image(rt,list,8,p,Mac8Read))return 0;
    flags=read_le(p,4);
    if((flags!=24 || list%8) && flags!=0x8000000cU)return 0;
    size=flags&255;
    count=read_le(p+4,4);
    if(count>OcMethods-rt->methods || !oc_image(rt,list,8+size*count,0,Mac8Read))return 0;
    for(i=0;i<count;i++){
        at=list+8+i*size;
        if(!oc_image(rt,at,size,p,Mac8Read))return 0;
        if(size==12){
            name=at+sign_extend(read_le(p,4),32);
            types=at+4+sign_extend(read_le(p+4,4),32);
            imp=at+8+sign_extend(read_le(p+8,4),32);
            if(name%8 || !oc_in(name,8,selectors,8*refs))return 0;
            name=oc_ref(rt,name);
        }else{
            name=read_le(p,8); types=read_le(p+8,8); imp=read_le(p+16,8);
        }
        if(!oc_in(imp,1,io?io->base+io->text:MAC8_BASE+o->text,
                  io?io->bytes:o->text_size))return 0;
        name=oc_key(rt,name,0);
        types=oc_key(rt,types,0);
        if(!oc_add(rt,owner,name,types,imp))return 0;
    }
    return 1;
}

static int
oc_register_image(OcRuntime *rt)
{
    const Mac15Info *info=rt->io?0:&rt->main_image->objc;
    Word classes=info?MAC8_BASE+info->classes:rt->io->classes;
    Word selectors=info?MAC8_BASE+info->selectors:rt->io->selectors;
    unsigned int count=info?info->count:rt->io->count;
    unsigned int nrefs=info?info->refs:rt->io->refs;
    unsigned char p[40],ro[72],slot[8];
    unsigned int i, j, depth, flags;
    Word address, name, next, root, refs[Mac15Selectors];
    OcClass *c, *parent;
    if(count>Mac15Classes || nrefs>Mac15Selectors)return 0;
    for(i=0;i<count;i++){
        address=oc_ref(rt,classes+8*i);
        if(!oc_image(rt,address,40,p,Mac8Read) || address%8 || oc_class(rt,address))return 0;
        c=&rt->table[rt->classes];
        c->cls=address;
        c->meta=read_le(p,8);
        c->parent=read_le(p+8,8);
        if(c->meta==address || c->meta%8 || oc_class(rt,c->meta))return 0;
        for(j=0;j<2;j++){
            address=j?c->meta:c->cls;
            if(!oc_image(rt,address,40,p,Mac8Read) ||
               !oc_image(rt,address,40,0,Mac8Write))return 0;
            next=read_le(p+32,8);
            if(next%8 || !oc_image(rt,next,72,ro,Mac8Read))return 0;
            flags=read_le(ro,4);
            if((flags&3)!=(j|(c->parent?0U:2U)) || (flags&~3U) ||
               read_le(ro+40,8) || read_le(ro+64,8))return 0;
            name=oc_key(rt,read_le(ro+24,8),0);
            if(!name || (j?name!=c->name:oc_named(rt,name)!=0))return 0;
            if(!j){
                c->name=name;
                c->size=read_le(ro+8,4);
                if(c->size<8 || c->size>OcMaxInstance || read_le(ro+4,4)>c->size)return 0;
            }
            if(!oc_method_list(rt,address,read_le(ro+32,8)))return 0;
        }
        c->registered=1;
        rt->classes++;
    }
    /* Resolve the entire graph independently of the class list order. */
    for(i=0;i<rt->classes;i++){
        c=&rt->table[i];
        parent=c;
        for(depth=0;parent->parent;depth++){
            if(depth>=rt->classes)return 0;
            next=parent->parent;
            parent=oc_class(rt,next);
            if(!parent || next!=parent->cls || parent->size>c->size)return 0;
        }
        root=parent->meta;
        parent=oc_class(rt,c->parent);
        if(!oc_image(rt,c->meta,40,p,Mac8Read) || read_le(p,8)!=root || read_le(p+8,8)!=(parent?parent->meta:c->cls))return 0;
    }
    /* Delay canonicalization until all relative selector slots were read. */
    for(i=0;i<nrefs;i++){
        address=oc_ref(rt,selectors+8*i);
        refs[i]=oc_key(rt,address,0);
        if(!refs[i])return 0;
    }
    for(i=0;i<nrefs;i++){
        write_le(slot,8,refs[i]);
        if(rt->io){
            if(!oc_image(rt,selectors+8*i,8,slot,Mac8Write))return 0;
        }else write_le(rt->arena+info->selectors+8*i,8,refs[i]);
    }
    return 1;
}
