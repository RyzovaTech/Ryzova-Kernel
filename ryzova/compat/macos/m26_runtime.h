/* SPDX-License-Identifier: GPL-3.0-only */
#include "m26_objects.h"
#include "m26_plist.h"
#include "m26_cf.h"
#include "m26_ns.h"

static unsigned
m26_framework(const char *name)
{
    if(!strcmp(name,"/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation") ||
       !strcmp(name,"/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"))return M26CF;
    if(!strcmp(name,"/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation") ||
       !strcmp(name,"/System/Library/Frameworks/Foundation.framework/Foundation"))return M26NS;
    return 0;
}

/* Foundation re-exports CoreFoundation. Both providers can carry NS class
 * references. Runtime helpers are admitted only via the libobjc ordinal. */
static uint64_t
m26_bind(Mac22 *p,unsigned provider,const char *name)
{
    unsigned i;
    if(provider!=M20Files){
        if(!strncmp(name,"_OBJC_CLASS_$_",14)){
            i=m26_named(name+14);
            return i?M26ID(i):0;
        }
        if(!strcmp(name,"___kCFBooleanFalse"))return M26Handle+256;
        if(!strcmp(name,"___kCFBooleanTrue"))return M26Handle+513;
        for(i=0;i<sizeof m26_globals/sizeof m26_globals[0];i++)
            if(!strcmp(name,m26_globals[i]))return M26Global+16*i;
    }
    for(i=0;i<M26Calls && i<128;i++){
        if(strcmp(name,m26_calls[i]))continue;
        if((provider==M20Files)!=(!strncmp(name,"_objc_",6)))return 0;
        if(provider==M26CF && !strncmp(name,"_NS",3))return 0;
        p->framework_imports[i/64]|=UINT64_C(1)<<(i%64);
        return M26Base+16*i;
    }
    return 0;
}

static int
m26_start(M20Graph *g)
{
    Mac22 *p=g->posix;
    Mac26 *f=malloc(sizeof *f);
    M26Value *o;
    unsigned i;
    if(!f)return 0;
    memset(f,0,sizeof *f);
    p->foundation=f;
    f->base=p->base+M22Storage+M23DirBytes+M24Storage+M25Storage;
    for(i=0;i<2;i++){
        o=m26_scalar(f,FBoolean,i);
        if(!o || !m22_store(g,p->base+48+i*8,o->token,8))return 0;
        o->constant=1;
    }
    return 1;
}

static int
m26_objc(M20Graph *g,const char *op,Mac21Word *a,Mac21Word *r)
{
    Mac26 *f=g->posix->foundation;
    unsigned cls;
    M26Value *o;
    if(f->ui){
        int result=m30_objc(g,op,a,r);
        if(result>=0)return result;
    }
    if(f->animation){
        int result=m29_objc(g,op,a,r);
        if(result>=0)return result;
    }
    if(!strcmp(op,"_objc_autoreleasePoolPush"))return m26_push(f,r);
    if(!strcmp(op,"_objc_autoreleasePoolPop"))return m26_pop(g,a[0]);
    if(!strcmp(op,"_objc_getClass") || !strcmp(op,"_objc_lookUpClass")){
        if(m23_string(g,a[0],(char *)f->buf,128))return -1;
        cls=m26_named((char *)f->buf);
        if(!cls)return -1;
        *r=M26ID(cls);
        return 1;
    }
    cls=m26_class(a[0]);
    if(!strcmp(op,"_NSStringFromClass")){
        if(!cls)return 1;
        return m26_result(f,m26_blob(f,FString,(const unsigned char *)m26_classes[cls],
                                      strlen(m26_classes[cls])),r,1);
    }
    if(!strcmp(op,"_objc_alloc") || !strcmp(op,"_objc_alloc_init"))
        return m26_alloc(f,cls,!strcmp(op,"_objc_alloc_init"),r);
    o=m26_get(g,a[0]);
    if(!strcmp(op,"_NSClassFromString")){
        if(!m26_as(o,FString))return 0;
        cls=m26_named((char *)o->bytes);
        *r=cls?M26ID(cls):0;
        return 1;
    }
    if(!strcmp(op,"_objc_msgSend")){
        if(!o && !cls)return -1;
        return m26_send(g,o,cls,mac26_selector(&g->io,a[1]),a+2,r);
    }
    if(!strcmp(op,"_object_getClass")){
        if(!o)return -1;
        *r=M26ID(o->cls);
        return 1;
    }
    if(!strcmp(op,"_class_getName") && cls){
        uint64_t at;
        /* Class names have stable addresses in the two singleton pages. */
        at=f->base+cls*64;
        *r=at;
        return m22_copy(g,at,(unsigned char *)m26_classes[cls],strlen(m26_classes[cls])+1,PgW);
    }
    if(!strcmp(op,"_objc_retain") || !strcmp(op,"_objc_retainAutoreleasedReturnValue") ||
       !strcmp(op,"_objc_release") || !strcmp(op,"_objc_autorelease") ||
       !strcmp(op,"_objc_autoreleaseReturnValue")){
        if(!a[0] || cls){*r=a[0];return 1;}
        if(!o)return 0;
        if(!strcmp(op,"_objc_release"))return m26_release(g,o);
        if(!strncmp(op,"_objc_retain",12)){m26_hold(o);*r=o->token;return 1;}
        return m26_result(f,o,r,1);
    }
    return -1;
}

static int
m26_invoke(M20Graph *g,uint64_t pc,const char *name,Mac21Word *a,Mac21Word *r)
{
    Mac22 *p=g->posix;
    Mac26 *f=p->foundation;
    unsigned i;
    int ok,direct=name==NULL;
    if(direct){
        if(pc%16 || pc-M26Base>=M26Calls*16)return 0;
        i=(unsigned)((pc-M26Base)/16);
        if(i>=128 || !(p->framework_imports[i/64]&(UINT64_C(1)<<(i%64))))return 0;
        name=m26_calls[i];
    }
    if(p->calls>=M22CallLimit){g->error="posix-budget";return 0;}
    *r=0;
    if(!strncmp(name,"_CF",3)){
        f->calls++;
        ok=m26_cf(g,name+3,a,r);
    }else ok=m26_objc(g,name,a,r);
    if(ok<0 && !direct)return -1;
    p->calls++;
    if(ok==Mac25Invoke)return ok;
    if(ok<=0 && !g->error)g->error="foundation-service";
    return g->error?0:Mac21Return;
}

static void
m26_finish(Mac22 *p)
{
    Mac26 *f=p->foundation;
    unsigned i,owned=0;
    for(i=0;i<M26Values;i++){
        if(f->obj[i].refs && !f->obj[i].constant)owned++;
        if(f->obj[i].bytes)free(f->obj[i].bytes);
    }
    if(!p->task){
#ifdef CW_PLAN9
        fprint(2,"M26_FOUNDATION cf_calls=%ud ns_messages=%ud literals=%ud created=%ud value_peak=%ud owned=%ud pools=%ud drains=%ud deferred=%ud encoded=%ud decoded=%ud file_ops=%ud\n",
#else
        fprintf(stderr,"M26_FOUNDATION cf_calls=%u ns_messages=%u literals=%u created=%u value_peak=%u owned=%u pools=%u drains=%u deferred=%u encoded=%u decoded=%u file_ops=%u\n",
#endif
                f->calls,f->messages,f->literals,f->made,f->peak,owned,f->pushed,f->popped,
                f->pending,f->encoded,f->decoded,f->files);
    }
    free(f);
}
