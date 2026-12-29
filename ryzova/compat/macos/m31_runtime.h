/* SPDX-License-Identifier: GPL-3.0-only */
#include "m31_session.h"
#include "m31_input.h"
#include "m31_display.h"
#include "m31_quartz.h"

static const char *m31_calls[]={
    "_ryz_ws_open","_ryz_ws_step","_ryz_ws_read","_ryz_ws_hid","_ryz_ws_input",
    "_ryz_ws_space","_ryz_ws_move","_ryz_ws_tile","_ryz_ws_cursor","_ryz_ws_suspend",
    "_ryz_ws_damage","_ryz_ws_window_at",
    "_CGMainDisplayID","_CGDisplayPixelsWide","_CGDisplayPixelsHigh","_CGDisplayBounds",
    "_CGDisplayIsMain","_CGDisplayIsActive","_CGDisplayIsOnline","_CGGetActiveDisplayList",
    "_CGGetOnlineDisplayList","_CGDisplayHideCursor","_CGDisplayShowCursor","_CGCursorIsVisible",
    "_CGWarpMouseCursorPosition","_CGDisplayMoveCursorToPoint",
    "_CGEventCreateKeyboardEvent","_CGEventCreateMouseEvent","_CGEventCreateCopy",
    "_CGEventGetLocation","_CGEventSetLocation","_CGEventGetType","_CGEventGetFlags",
    "_CGEventSetFlags","_CGEventGetIntegerValueField","_CGEventPost"
};
#define M31Count (sizeof m31_calls/sizeof m31_calls[0])

static uint64_t
m31_bind(Mac22 *p,unsigned provider,const char *name)
{
    unsigned i;
    if(provider==M30Kit && !strcmp(name,"_OBJC_CLASS_$_NSScreen"))return M30ID(F31Screen);
    if(provider && provider!=M27CG)return 0;
    for(i=0;i<M31Count && i<64;i++){
        if(strcmp(name,m31_calls[i]))continue;
        if(provider!=(name[1]=='C'?M27CG:0))return 0;
        p->ws_imports|=UINT64_C(1)<<i;
        return M31Base+16*i;
    }
    return 0;
}

static int
m31_start(M20Graph *g)
{
    Mac22 *p=g->posix;
    Mac31 *d=malloc(sizeof *d);
    if(!d)return 0;
    memset(d,0,sizeof *d);
    p->desktop=p->ui->desktop=d;
    d->screen=m26_new(p->foundation,FObject);
    if(!d->screen)return 0;
    d->screen->kind=F31Screen;d->screen->constant=1;
    d->width=1024;d->height=768;d->space=1;
    d->connected=(cw_present!=NULL || b32_link.id) && !p->task;
    return b32_start(g);
}

static void
m31_finish(Mac22 *p)
{
    Mac31 *d=p->desktop;
    if(!p->task){
#ifdef CW_PLAN9
        fprint(2,"M31_DESKTOP ws_calls=%ud ws_frames=%ud ws_changed=%ud ws_skips=%ud ws_packets=%ud ws_bytes=%ud ws_hid=%ud ws_events=%ud ws_merged=%ud ws_spaces=%ud ws_native=%ud ws_closed=%ud\n",
#else
        fprintf(stderr,"M31_DESKTOP ws_calls=%u ws_frames=%u ws_changed=%u ws_skips=%u ws_packets=%u ws_bytes=%u ws_hid=%u ws_events=%u ws_merged=%u ws_spaces=%u ws_native=%u ws_closed=%u\n",
#endif
            d->calls,d->frames,d->changed,d->skips,d->packets,d->bytes,d->hid,d->events,
            d->merged,d->switches,d->connected,d->closed);
    }
    free(d->plane);free(d->packet);free(d->pixels);
    p->ui->desktop=p->desktop=NULL;
    free(d);
}

static int
d31_service(M20Graph *g,unsigned i,Mac21Word *a,Mac21Word *r)
{
    Mac22 *p=g->posix;
    Mac30 *ui=p->ui;
    Mac31 *d=p->desktop;
    int event=0;
    unsigned before=d->events;
    double pt[2];
    M26Value *w;
    *r=0;
    if(m31_calls[i][1]=='C')return d31_quartz(g,m31_calls[i]+3,a,r);
    if(!p->appkit)return 0;
    if(!i){*r=1;return d31_open(ui,a);}
    if(!d->opened || (d->closed && i!=2 && i!=10))return 0;
    if(i==1){
        if(ui->running || ui->count || !d31_present(g,&event))return 0;
        if(d->connected && !event){d->closed=1;d31_cancel(ui);return 1;}
        *r=1;
        if(!d->connected || d->suspended)return 1;
        if(!d31_native(ui,(unsigned)event))return 0;
        ui->running=ui->launched=ui->active=1;
        return u30_continue(g,a,r,1);
    }
    if(i==2)return d31_read(g,a,r);
    if(i==10){
        if(!d->frames || !m22_span(g,a[0],16,PgW))return 0;
        *r=d->right>d->left;
        return m22_store(g,a[0],d->left,4) && m22_store(g,a[0]+4,d->top,4) &&
            m22_store(g,a[0]+8,d->right-d->left,4) && m22_store(g,a[0]+12,d->bottom-d->top,4);
    }
    if(i==9){*r=1;return a[0]<=1 && d31_suspend(ui,(unsigned)a[0]);}
    if(d->suspended)return 0;
    if(i==3 || i==4){
        if(i==3?!d31_hid(g,a):(a[0]>0x07ffffff || !d31_native(ui,(unsigned)a[0])))return 0;
        *r=d->events-before;
        return 1;
    }
    if(i==11){
        if(!q27_numbers(g,0,pt,2))return 0;
        w=d31_hit(ui,pt[0],pt[1]);
        *r=w?u30_data(w)->number:0;
        return 1;
    }
    *r=1;
    if(i==5)return a[0]<=M31Spaces && d31_switch(ui,(unsigned)a[0]);
    if(i==6 || i==7)return d31_window(g,i==6,a);
    if(i==8 && a[0]<=1){d->cursor=(unsigned)a[0];return 1;}
    return 0;
}

static int
m31_invoke(M20Graph *g,uint64_t pc,Mac21Word *a,Mac21Word *r)
{
    Mac22 *p=g->posix;
    unsigned i;
    int ok;
    if(pc%16 || pc-M31Base>=M31Count*16)return 0;
    i=(unsigned)((pc-M31Base)/16);
    if(i>=64 || !(p->ws_imports&(UINT64_C(1)<<i)))return 0;
    if(p->calls>=M22CallLimit){g->error="posix-budget";return 0;}
    p->calls++;p->desktop->calls++;
    ok=d31_service(g,i,a,r);
    if(!ok && !g->error)g->error="desktop-service";
    return g->error?0:ok;
}
