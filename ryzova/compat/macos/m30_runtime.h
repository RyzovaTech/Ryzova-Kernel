/* SPDX-License-Identifier: GPL-3.0-only */
#include "m35_rtf.h"
#include "m35_edit.h"
#include "m30_views.h"
#include "m30_windows.h"
#include "m36_preview.h"
#include "m30_draw.h"
#include "m30_events.h"
#include "m30_controls.h"

static int
m30_framework(const char *name)
{
    return !strcmp(name,"/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit") ||
           !strcmp(name,"/System/Library/Frameworks/AppKit.framework/AppKit");
}

static unsigned
u30_class(const char *name)
{
    unsigned i;
    for(i=0;i<M30Classes;i++)if(!strcmp(name,m30_classes[i]))return F30App+i;
    return 0;
}

static uint64_t
m30_bind(Mac22 *p,unsigned provider,const char *name)
{
    unsigned i;
    if(provider==M30Kit){
        if(!strcmp(name,"_NSApp"))return M30Global;
        if(!strncmp(name,"_OBJC_CLASS_$_",14)){
            i=u30_class(name+14);
            return i?M30ID(i):0;
        }
    }
    for(i=0;i<M30Calls;i++){
        if(strcmp(name,m30_api[i]))continue;
        if(provider!=(i?0:M30Kit))return 0;
        p->ui_imports|=1U<<i;
        return M30Base+16*i;
    }
    return 0;
}

static int
m30_start(M20Graph *g)
{
    Mac22 *p=g->posix;
    Mac30 *ui=malloc(sizeof *ui);
    if(!ui)return 0;
    memset(ui,0,sizeof *ui);
    p->ui=p->foundation->ui=ui;
    ui->f=p->foundation;
    ui->ca=p->animation;
    ui->screen[0]=1024;ui->screen[1]=768;
    ui->empty=m26_blob(ui->f,FString,(const unsigned char *)"",0);
    ui->dict=m26_new(ui->f,FDict);
    ui->app=m26_new(ui->f,FObject);
    if(!ui->empty || !ui->dict || !ui->app)return 0;
    ui->app->kind=F30App;
    ui->app->constant=ui->empty->constant=ui->dict->constant=1;
    return m22_store(g,p->base+M30Offset,0,8);
}

static void
m30_finish(Mac22 *p)
{
    Mac30 *ui=p->ui;
    M26Value *o;
    unsigned i;
    u30_replace(ui->f,&ui->current,NULL);
    for(i=0;i<M26Values;i++){
        o=ui->f->obj+i;
        if(o->refs && o->kind==F30Color)m30_dispose(ui->f,o);
    }
    if(!p->task){
#ifdef CW_PLAN9
        fprint(2,"M30_APPKIT ui_calls=%ud ui_windows=%ud ui_views=%ud ui_peak=%ud ui_layout=%ud ui_paints=%ud ui_posted=%ud ui_events=%ud ui_pending=%ud ui_actions=%ud ui_callbacks=%ud ui_work=%ud\n",
#else
        fprintf(stderr,"M30_APPKIT ui_calls=%u ui_windows=%u ui_views=%u ui_peak=%u ui_layout=%u ui_paints=%u ui_posted=%u ui_events=%u ui_pending=%u ui_actions=%u ui_callbacks=%u ui_work=%u\n",
#endif
            ui->calls,ui->windows,ui->views,ui->peak,ui->layout,ui->paints,ui->posted,
            ui->events,ui->count,ui->actions,ui->callbacks,ui->work);
    }
    p->foundation->ui=p->ui=NULL;
    free(ui);
}

static int
m30_stret(M20Graph *g,M26Value *o,const char *sel,Mac21Word *a,Mac21Word *r)
{
    double *rect=NULL;
    if(g->page==4096 && g->posix->appkit && sel && (u30_view(o) || o->kind==F30Window)){
        if(!strcmp(sel,"frame"))rect=u30_data(o)->frame;
        if(!strcmp(sel,u30_view(o)?"bounds":"contentLayoutRect"))rect=u30_data(o)->bounds;
    }
    if(g->page==4096 && d31_screen_rect(g,o,sel,a,r))return g->error?0:Mac21Return;
    if(!rect || !m22_copy(g,a[0],(unsigned char *)rect,4*sizeof *rect,PgW)){
        if(!g->error)g->error="appkit-service";
        return 0;
    }
    g->posix->ui->calls++;
    *r=a[0];
    return Mac21Return;
}

static int
u30_event_msg(M20Graph *g,M26Value *o,const char *sel,Mac21Word *r)
{
    U30Event *e=(U30Event *)o->bytes;
    unsigned char b[4];
    unsigned n;
    double pt[2];
    if(!strcmp(sel,"type"))*r=e->type;
    else if(!strcmp(sel,"modifierFlags"))*r=e->flags;
    else if(g->posix->desktop && !strcmp(sel,"keyCode"))*r=e->key;
    else if(g->posix->desktop && !strcmp(sel,"buttonNumber"))*r=e->button;
    else if(g->posix->desktop && !strcmp(sel,"deltaX"))return t28_fp(g,e->dx);
    else if(g->posix->desktop && !strcmp(sel,"deltaY"))return t28_fp(g,e->dy);
    else if(g->posix->desktop && (!strcmp(sel,"scrollingDeltaY") || !strcmp(sel,"deltaZ")))return t28_fp(g,e->wheel);
    else if(!strcmp(sel,"timestamp"))return t28_fp(g,e->time);
    else if(!strcmp(sel,"locationInWindow")){
        pt[0]=e->x;pt[1]=e->y;
        return a29_vectors(g,pt,2);
    }else if(!strcmp(sel,"characters") || !strcmp(sel,"charactersIgnoringModifiers")){
        n=e->scalar?u30_encode(e->scalar,b):0;
        return a29_return(g,m26_blob(g->posix->foundation,FString,b,n),r);
    }else return 0;
    return 1;
}

static int
u30_app_msg(M20Graph *g,const char *sel,Mac21Word *a,Mac21Word *r,int *drain)
{
    Mac30 *ui=g->posix->ui;
    M26Value *list[M29Windows],*o;
    U30View *v;
    unsigned i,n;
    if(!strcmp(sel,"finishLaunching"))ui->launched=1;
    else if(!strcmp(sel,"activateIgnoringOtherApps:") || !strcmp(sel,"activate"))ui->active=1;
    else if(!strcmp(sel,"deactivate"))ui->active=0;
    else if(!strcmp(sel,"isRunning"))*r=ui->running;
    else if(!strcmp(sel,"isActive"))*r=ui->active;
    else if(!strcmp(sel,"isHidden"))*r=ui->hidden;
    else if(!strcmp(sel,"mainWindow") || !strcmp(sel,"keyWindow"))*r=ui->key;
    else if(!strcmp(sel,"orderedWindows") || !strcmp(sel,"windows")){
        n=u30_order(ui,list);
        if(!strcmp(sel,"windows")){
            for(i=0;i<M26Values;i++){
                o=ui->f->obj+i;
                if(!o->refs || o->kind!=F30Window)continue;
                v=u30_data(o);
                if(v->initialized && !v->closed && (!u30_visible(v) || ui->hidden || !u31_here(ui,v)))list[n++]=o;
            }
        }
        return u30_list(g,list,n,r);
    }else if(!strcmp(sel,"hide:") || !strcmp(sel,"unhide:")){
        ui->hidden=sel[0]=='h';
        ui->active=!ui->hidden;
        for(i=0;i<M26Values;i++){
            o=ui->f->obj+i;
            if(!o->refs || o->kind!=F30Window)continue;
            v=u30_data(o);
            if(v->window && u30_visible(v))ui->ca->window[v->window&255].hidden=ui->hidden || !u31_here(ui,v);
        }
        u30_key(ui,u30_order(ui,list)?list[0]:NULL);
    }else if(!strcmp(sel,"postEvent:atStart:"))return u30_post(ui,m26_get(g,a[0]),a[1]&255);
    else if(!strcmp(sel,"nextEventMatchingMask:untilDate:inMode:dequeue:")){
        o=u30_take(ui,a[0],a[3]&255);
        if(o && (a[3]&255))return a29_return(g,o,r);
        *r=o?o->token:0;
    }else if(!strcmp(sel,"currentEvent"))*r=ui->current?ui->current->token:0;
    else if(!strcmp(sel,"sendEvent:"))return u30_send(g,m26_get(g,a[0]),NULL);
    else if(!strcmp(sel,"sendAction:to:from:")){
        o=m26_get(g,a[2]);
        if(a[2] && !o)return 0;
        *r=u30_action(g,a[1],a[0],o);
    }else if(!strcmp(sel,"updateWindows"))return u30_update(g);
    else if(!strcmp(sel,"run")){
        if(ui->running)return 0;
        ui->active=ui->launched=ui->running=1;
        *drain=1;
    }else if(!strcmp(sel,"stop:") || !strcmp(sel,"terminate:")){
        ui->running=0;
        if(sel[0]=='t')ui->active=0;
    }else return 0;
    return 1;
}

static int
m30_objc(M20Graph *g,const char *op,Mac21Word *a,Mac21Word *r)
{
    Mac30 *ui=g->posix->ui;
    M26Value *o;
    unsigned cls=0,kind;
    int ok,drain=0;
    const char *sel;
    if(!g->posix->appkit)return -1;
    if(g->posix->desktop){
        int next=b32_objc(g,op,a,r);
        if(next<0)next=m31_objc(g,op,a,r);
        if(next>=0)return next;
    }
    if(!strcmp(op,"_objc_getClass") || !strcmp(op,"_objc_lookUpClass")){
        if(m23_string(g,a[0],(char *)ui->f->buf,128))return -1;
        cls=u30_class((char *)ui->f->buf);
        if(!cls)return -1;
        *r=M30ID(cls);
        return 1;
    }
    if(a[0]>=M30ID(F30App) && a[0]<=M30ID(F36View) && !(a[0]%16))
        cls=F30App+(unsigned)((a[0]-M30ID(F30App))/16);
    if(cls && (!strcmp(op,"_objc_alloc") || !strcmp(op,"_objc_alloc_init")))
        ok=m26_result(ui->f,u30_new(g,cls),r,0);
    else{
        if(strcmp(op,"_objc_msgSend") && strcmp(op,"_object_getClass"))return -1;
        o=u30_find(ui,a[0]);
        if(!cls && (!o || (o->kind<F30App && o->kind!=F28Font)))return -1;
        kind=cls?cls:o->kind==F28Font?F30Font:o->kind;
        if(!strcmp(op,"_object_getClass")){
            if(cls)return -1;
            *r=M30ID(kind);
            return 1;
        }
        sel=mac26_selector(&g->io,a[1]);
        if(!sel)return 0;
        if(!cls && (!strcmp(sel,"init") || !strcmp(sel,"retain") || !strcmp(sel,"release") ||
           !strcmp(sel,"autorelease") || !strcmp(sel,"retainCount") || !strcmp(sel,"isEqual:")))return -1;
        if(!strcmp(sel,"class")){*r=M30ID(kind);return 1;}
        if(!strcmp(sel,"isKindOfClass:")){
            *r=a[2]==M30ID(kind) || a[2]==M26ID(FObject) || (u30_view(o) && a[2]==M30ID(F30View));
            return 1;
        }
        if(cls)ok=u30_factory(g,cls,sel,a+2,r);
        else if(kind==F36Image)ok=i36_image_msg(g,o,sel,a+2,r);
        else if(kind==F30App)ok=u30_app_msg(g,sel,a+2,r,&drain);
        else if(u30_view(o) || kind==F30Window)ok=u30_message(g,o,sel,a+2,r);
        else if(kind==F30Color && !strcmp(sel,"CGColor")){
            *r=(*(Q27Value **)o->bytes)->id;ok=1;
        }else if(kind==F30Font && !strcmp(sel,"pointSize"))ok=t28_fp(g,((T28Font *)o->bytes)->size);
        else if(kind==F30Event)ok=u30_event_msg(g,o,sel,r);
        else ok=0;
        ui->f->messages++;
    }
    ui->calls++;
    if(ok && (ui->receiver || drain))ok=u30_continue(g,a,r,drain);
    if(!ok && !g->error)g->error="appkit-service";
    return ok;
}

static int
m30_invoke(M20Graph *g,uint64_t pc,Mac21Word *a,Mac21Word *r)
{
    Mac22 *p=g->posix;
    Mac30 *ui=p->ui;
    unsigned i;
    M26Value *o,*font;
    double d[2];
    int ok=0;
    if(pc%16 || pc-M30Base>=M30Calls*16)return 0;
    i=(unsigned)((pc-M30Base)/16);
    if(!p->appkit || !(p->ui_imports&(1U<<i)))return 0;
    if(p->calls>=M22CallLimit){g->error="posix-budget";return 0;}
    p->calls++;ui->calls++;*r=0;
    if(ui->desktop && ui->desktop->suspended){g->error="desktop-suspended";return 0;}
    if(i==0 || i==3){
        if(!ui->running && m22_store(g,p->base+M30Offset,ui->app->token,8)){
            ui->active=ui->launched=ui->running=1;
            ok=u30_continue(g,a,r,1);
        }
    }else if(i==1)ok=u30_update(g) && a29_window(g,6,a,r);
    else if(i==2)ok=u30_input(g,a);
    else if(i==4 && !p->desktop){
        if(q27_numbers(g,0,d,2) && d[0]>0 && d[1]>0 && d[0]<=M27Side && d[1]<=M27Side){
            memmove(ui->screen,d,sizeof d);ok=1;
        }
    }else if(i==5){
        o=m26_get(g,a[0]);font=m26_get(g,a[1]);
        if((u30_view(o) || m26_as(o,F30Window)) && (!a[1] || m26_as(font,F28Font))){
            u30_replace(ui->f,&u30_data(o)->font,font);
            u30_data(o)->dirty=1;ok=1;
        }
    }
    if(!ok && !g->error)g->error="appkit-service";
    return g->error?0:ok;
}
