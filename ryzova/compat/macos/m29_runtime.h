/* SPDX-License-Identifier: GPL-3.0-only */
#include "m29_motion.h"
#include "m29_tree.h"
#include "m29_composite.h"
#include "m29_layer.h"

static int
m29_framework(const char *name)
{
    return !strcmp(name,"/System/Library/Frameworks/QuartzCore.framework/Versions/A/QuartzCore") ||
           !strcmp(name,"/System/Library/Frameworks/QuartzCore.framework/QuartzCore");
}

static unsigned
a29_class(const char *name)
{
    unsigned i;
    for(i=0;i<M29Classes;i++)if(!strcmp(name,m29_classes[i]))return F29Layer+i;
    return 0;
}

static uint64_t
m29_bind(Mac22 *p,unsigned provider,const char *name)
{
    unsigned i;
    if(provider==M29QC){
        if(!strncmp(name,"_OBJC_CLASS_$_",14)){
            i=a29_class(name+14);
            return i?M29ID(i):0;
        }
        for(i=0;i<M29Keys;i++)if(!strcmp(name,m29_globals[i]))return M29Global+8*i;
    }
    for(i=0;i<M29Calls;i++){
        if(strcmp(name,m29_api[i]))continue;
        if(provider!=(i==0?M29QC:i==9?M20Files:0))return 0;
        p->ca_imports|=1U<<i;
        return M29Base+16*i;
    }
    return 0;
}

static int
m29_start(M20Graph *g)
{
    Mac22 *p=g->posix;
    Mac29 *ca=malloc(sizeof *ca);
    M26Value *v;
    unsigned i;
    if(!ca)return 0;
    memset(ca,0,sizeof *ca);
    p->animation=p->foundation->animation=ca;
    ca->q=p->graphics;
    ca->stack[0].duration=0.25;
    ca->stack[0].curve=a29_curves[0];
    for(i=0;i<M29Keys;i++){
        v=m26_blob(p->foundation,FString,(const unsigned char *)m29_strings[i],strlen(m29_strings[i]));
        if(!v || !m22_store(g,p->base+M29Offset+8*i,v->token,8))return 0;
        v->constant=1;
    }
    return 1;
}

static int
a29_factory(M20Graph *g,unsigned cls,const char *sel,Mac21Word *a,Mac21Word *r)
{
    M26Value *v;
    unsigned i,prop=A29Props;
    const char *key;
    double x[4];
    A29Curve c;
    if(cls==F29Transaction)return a29_transaction(g,sel,a[0],r);
    if(!strcmp(sel,"alloc") || !strcmp(sel,"new"))
        return m26_result(g->posix->foundation,a29_new(g,cls),r,0);
    if(cls==F29Layer && !strcmp(sel,"layer"))return a29_return(g,a29_new(g,cls),r);
    if(cls==F29Basic || cls==F29Keyframe){
        if(!strcmp(sel,"animationWithKeyPath:")){
            prop=a29_property(a29_string(g,a[0]));
            if(prop==A29Props)return 0;
        }else if(strcmp(sel,"animation"))return 0;
        v=a29_new(g,cls);
        if(!v)return 0;
        ((A29Spec *)v->bytes)->prop=prop;
        return a29_return(g,v,r);
    }
    if(cls!=F29Timing)return 0;
    if(!strcmp(sel,"functionWithName:")){
        key=a29_string(g,a[0]);
        if(!key)return 0;
        for(i=0;i<5;i++)if(!strcmp(key,m29_strings[i]))break;
        if(i==5)return 0;
        c=a29_curves[i];
    }else if(!strcmp(sel,"functionWithControlPoints::::")){
        for(i=0;i<4;i++)if(!a29_float(g,i,x+i))return 0;
        if(x[0]<0 || x[0]>1 || x[2]<0 || x[2]>1)return 0;
        c.x1=x[0];c.y1=x[1];c.x2=x[2];c.y2=x[3];
    }else return 0;
    v=a29_new(g,cls);
    if(!v)return 0;
    *(A29Curve *)v->bytes=c;
    return a29_return(g,v,r);
}

static int
a29_message(M20Graph *g,unsigned cls,M26Value *o,const char *sel,Mac21Word *a,Mac21Word *r)
{
    A29Spec *s;
    M26Value *v;
    uint64_t id;
    double x;
    if(!sel)return 0;
    if(cls==FNumber){
        if(!strcmp(sel,"numberWithDouble:")){
            if(!q27_numbers(g,0,&x,1))return 0;
        }else if(!strcmp(sel,"numberWithFloat:")){
            if(!a29_float(g,0,&x))return 0;
        }else return -1;
        v=a29_new(g,F29Number);
        if(!v)return 0;
        *(double *)v->bytes=x;
        return a29_return(g,v,r);
    }
    id=cls?M29ID(cls):o->kind==F29Number?M26ID(FNumber):M29ID(o->kind);
    if(!strcmp(sel,"class")){*r=id;return 1;}
    if(cls)return a29_factory(g,cls,sel,a,r);
    if(!strcmp(sel,"isKindOfClass:")){*r=a[0]==id || a[0]==M26ID(FObject);return 1;}
    if(!strcmp(sel,"retain") || !strcmp(sel,"release") || !strcmp(sel,"autorelease") ||
       !strcmp(sel,"init") || !strcmp(sel,"retainCount") || !strcmp(sel,"isEqual:"))return -1;
    if(o->kind==F29Layer)return a29_layer(g,o,sel,a,r);
    if(o->kind==F29Number){
        x=*(double *)o->bytes;
        if(!strcmp(sel,"floatValue"))return a29_single(g,x);
        if(!strcmp(sel,"doubleValue"))return t28_fp(g,x);
        return 0;
    }
    if(o->kind!=F29Basic && o->kind!=F29Keyframe)return 0;
    s=(A29Spec *)o->bytes;
    if(!strcmp(sel,"copy")){
        v=a29_new(g,o->kind);
        if(!v)return 0;
        *(A29Spec *)v->bytes=*s;
        *r=v->token;
        return 1;
    }
    if(!strcmp(sel,"duration"))return t28_fp(g,s->duration);
    if(!strcmp(sel,"beginTime"))return t28_fp(g,s->begin);
    if(!strcmp(sel,"timeOffset"))return t28_fp(g,s->offset);
    if(!strcmp(sel,"speed"))return a29_single(g,s->speed);
    if(!strcmp(sel,"repeatCount"))return a29_single(g,s->repeat);
    if(!strcmp(sel,"autoreverses"))*r=s->reverse;
    else if(!strcmp(sel,"isRemovedOnCompletion"))*r=!s->keep;
    else return a29_track_set(g,s,o->kind==F29Keyframe,sel,a[0]);
    return 1;
}

/* Leave non-Quartz receivers, retain/release and pool semantics to M26. */
static int
m29_objc(M20Graph *g,const char *op,Mac21Word *a,Mac21Word *r)
{
    Mac22 *p=g->posix;
    Mac26 *f=p->foundation;
    M26Value *o=NULL;
    unsigned cls=0;
    int ok;
    if(!p->quartz)return -1;
    if(!strcmp(op,"_objc_getClass") || !strcmp(op,"_objc_lookUpClass")){
        if(m23_string(g,a[0],(char *)f->buf,128))return -1;
        cls=a29_class((char *)f->buf);
        if(!cls)return -1;
        *r=M29ID(cls);
        return 1;
    }
    if(a[0]>=M29ID(F29Layer) && a[0]<=M29ID(F29Transaction) && !(a[0]%16))
        cls=F29Layer+(unsigned)((a[0]-M29ID(F29Layer))/16);
    if(cls && (!strcmp(op,"_objc_alloc") || !strcmp(op,"_objc_alloc_init")))
        ok=m26_result(f,a29_new(g,cls),r,0);
    else{
        if(strcmp(op,"_objc_msgSend") && strcmp(op,"_object_getClass"))return -1;
        if(a[0]==M26ID(FNumber))cls=FNumber;
        if(!cls){
            if(a[0]<M26Handle)return -1;
            o=m26_get(g,a[0]);
            if(!o || o->kind<F29Layer || o->kind>F29Number)return -1;
        }
        if(!strcmp(op,"_object_getClass")){
            if(cls)return -1;
            *r=o->kind==F29Number?M26ID(FNumber):M29ID(o->kind);
            return 1;
        }
        ok=a29_message(g,cls,o,mac26_selector(&g->io,a[1]),a+2,r);
        if(ok<0)return -1;
        f->messages++;
    }
    p->animation->calls++;
    if(!ok && !g->error)g->error="animation-service";
    return ok;
}

static int
m29_invoke(M20Graph *g,uint64_t pc,Mac21Word *a,Mac21Word *r)
{
    Mac22 *p=g->posix;
    M26Value *o;
    const char *sel;
    double rect[4];
    unsigned i;
    int ok;
    if(pc%16 || pc-M29Base>=M29Calls*16)return 0;
    i=(unsigned)((pc-M29Base)/16);
    if(!(p->ca_imports&(1U<<i)))return 0;
    if(p->calls>=M22CallLimit){g->error="posix-budget";return 0;}
    p->calls++;
    p->animation->calls++;
    *r=0;
    if(i==9){
        o=m26_get(g,a[1]);
        sel=mac26_selector(&g->io,a[2]);
        if(p->ui && o && o->kind>=F30App)
            return m30_stret(g,o,sel,a,r);
        ok=p->quartz && g->page==4096 && m26_as(o,F29Layer) && sel &&
           a29_rect_get(&((A29Layer *)o->bytes)->style,sel,rect) &&
           m22_copy(g,a[0],(unsigned char *)rect,sizeof rect,PgW);
        *r=a[0];
    }else if(i==1 && p->ui && (o=m26_get(g,a[0]))!=NULL && o->kind==F29Layer &&
             ((A29Layer *)o->bytes)->managed)ok=0;
    else if(p->ui && (i==2 || i==3 || i==4 || i==8) && u30_by_id(p->ui,a[0]))ok=0;
    else ok=a29_window(g,i,a,r);
    if(!ok && !g->error)g->error="animation-service";
    return g->error?0:Mac21Return;
}

static void
m29_finish(Mac22 *p)
{
    Mac29 *ca=p->animation;
    M26Value *o;
    A29Layer *l;
    unsigned i;
    for(i=0;i<M26Values;i++){
        o=p->foundation->obj+i;
        if(!o->refs || o->kind!=F29Layer)continue;
        l=(A29Layer *)o->bytes;
        a29_image(ca,&l->style,NULL);
        if(l->track)free(l->track);
    }
    if(!p->task){
#ifdef CW_PLAN9
        fprint(2,"M29_ANIMATION ca_calls=%ud ca_live=%ud ca_layers=%ud ca_peak=%ud ca_windows=%ud ca_depth=%ud ca_commits=%ud ca_tracks=%ud ca_samples=%ud ca_presents=%ud ca_renders=%ud ca_touched=%ud ca_changed=%ud ca_rows=%ud ca_skipped=%ud ca_hits=%ud ca_work=%ud\n",
#else
        fprintf(stderr,"M29_ANIMATION ca_calls=%u ca_live=%u ca_layers=%u ca_peak=%u ca_windows=%u ca_depth=%u ca_commits=%u ca_tracks=%u ca_samples=%u ca_presents=%u ca_renders=%u ca_touched=%u ca_changed=%u ca_rows=%u ca_skipped=%u ca_hits=%u ca_work=%u\n",
#endif
                ca->calls,ca->live,ca->created,ca->peak,ca->windows,ca->depth,ca->commits,
                ca->tracks,ca->samples,ca->presents,ca->renders,ca->touched,ca->written,
                ca->rows,ca->skipped,ca->hits,ca->work);
    }
    free(ca);
}
