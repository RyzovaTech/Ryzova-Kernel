/* SPDX-License-Identifier: GPL-3.0-only */
/* Event records are immutable. Queue ownership is independent of currentEvent
 * and of any user's retained reference to a dequeued event. */
static int
u30_post(Mac30 *ui,M26Value *o,int first)
{
    if(ui->count==M30Queue || !m26_as(o,F30Event))return 0;
    u30_pin(o);
    if(first)memmove(ui->queue+1,ui->queue,ui->count*sizeof o);
    ui->queue[first?0:ui->count]=o;
    ui->count++;
    ui->posted++;
    return 1;
}

static M26Value *
u30_take(Mac30 *ui,uint64_t mask,int dequeue)
{
    M26Value *o;
    unsigned i;
    for(i=0;i<ui->count;i++){
        o=ui->queue[i];
        if(!(mask&(UINT64_C(1)<<((U30Event *)o->bytes)->type)))continue;
        if(dequeue){
            ui->count--;
            memmove(ui->queue+i,ui->queue+i+1,(ui->count-i)*sizeof o);
            o->pinned--;
        }
        return o;
    }
    return NULL;
}

static int
u30_input(M20Graph *g,Mac21Word *a)
{
    Mac30 *ui=g->posix->ui;
    M26Value *o;
    U30Event *e;
    double pt[2];
    int ok;
    unsigned type=(unsigned)a[0],ch=(unsigned)a[1];
    if((type!=U30Down && type!=U30Up && type!=U30Move && type!=U30Drag &&
        type!=U30Key && type!=U30KeyUp) || ch>0x10ffff || (ch>=0xd800 && ch<=0xdfff) ||
       !q27_numbers(g,0,pt,2))return 0;
    o=u30_value(ui,F30Event,sizeof *e);
    if(!o)return 0;
    e=(U30Event *)o->bytes;
    e->type=type;e->x=pt[0];e->y=pt[1];e->scalar=ch;e->flags=(unsigned)a[2];
    e->time=a29_now(g);
    ok=u30_post(ui,o,0);
    m26_drop(ui->f,o);
    return ok;
}

static unsigned
u30_encode(unsigned c,unsigned char *b)
{
    if(c<128){b[0]=c;return 1;}
    if(c<2048){b[0]=192|(c>>6);b[1]=128|(c&63);return 2;}
    if(c<65536){b[0]=224|(c>>12);b[1]=128|((c>>6)&63);b[2]=128|(c&63);return 3;}
    b[0]=240|(c>>18);b[1]=128|((c>>12)&63);
    b[2]=128|((c>>6)&63);b[3]=128|(c&63);
    return 4;
}

static int
u30_edit(Mac30 *ui,U30View *v,unsigned ch)
{
    unsigned char *buf=ui->f->tmp,*p=v->text->bytes;
    unsigned i=v->cursor,j=i,k=0,n=v->text->count;
    if(!v->editable)return 1;
    if(ch==8 || ch==127 || ch==0xf702){
        if(!i)return 1;
        do{i--;}while(i && (p[i]&192)==128);
        if(ch==0xf702){v->cursor=i;v->dirty=1;return 1;}
    }else if(ch==0xf728 || ch==0xf703){
        if(j==n)return 1;
        do{j++;}while(j<n && (p[j]&192)==128);
        if(ch==0xf703){v->cursor=j;v->dirty=1;return 1;}
    }else{
        if(ch<32 || v->text->units+(ch>65535?2:1)>M30Chars)return 1;
        k=u30_encode(ch,buf+i);
    }
    memmove(buf,p,i);
    memmove(buf+i+k,p+j,n-j);
    if(!u30_text(ui,v,buf,i+k+n-j))return 0;
    v->cursor=i+k;
    return 1;
}

#include "m35_input.h"

static int
u30_action(M20Graph *g,uint64_t target,uint64_t selector,M26Value *sender)
{
    Mac30 *ui=g->posix->ui;
    const char *name=mac26_selector(&g->io,selector);
    M26Value *o;
    if(!name || (strchr(name,':') && strchr(name,':')[1]))return 0;
    if(!target){
        if(!strcmp(name,"stop:") || !strcmp(name,"terminate:"))target=ui->app->token;
        else target=ui->key;
    }
    o=u30_find(ui,target);
    if(o==ui->app && (!strcmp(name,"stop:") || !strcmp(name,"terminate:"))){
        ui->running=0;
        if(!strcmp(name,"terminate:"))ui->active=0;
    }else if(m26_as(o,F36View)){
        if(!i36_action((I36View *)o->bytes,name))return 0;
        if(u30_window(o))u30_focus(ui,u30_window(o),o);
    }else if(m26_as(o,F35Text)){
        if(!t35_action(g,(T35View *)o->bytes,name))return 0;
        if(u30_window(o))u30_focus(ui,u30_window(o),o);
    }else if(m26_as(o,F30Window)){
        if(!strcmp(name,"performClose:")){
            if(!u30_hide(g,o,1,0))return 0;
        }else if(!strcmp(name,"miniaturize:")){
            if(!u30_hide(g,o,0,1))return 0;
        }else if(!strcmp(name,"orderOut:")){
            if(!u30_hide(g,o,0,0))return 0;
        }else if(!strcmp(name,"makeKeyAndOrderFront:")){
            if(!u30_show(g,o,1))return 0;
        }else return 0;
    }else{
        if(!target || o || ui->receiver)return 0;
        ui->receiver=target;ui->selector=selector;
        ui->sender=sender?sender->token:0;
    }
    ui->actions++;
    return 1;
}

static int
u30_activate(M20Graph *g,M26Value *o)
{
    U30View *v=u30_data(o);
    if(!v->enabled)return 1;
    if(o->kind==F30Button && v->button)v->state=!v->state;
    v->dirty=1;
    return !v->action || u30_action(g,v->target,v->action,o);
}

static void
u30_slider(U30View *v,double value)
{
    if(value<v->minimum)value=v->minimum;
    if(value>v->maximum)value=v->maximum;
    if(v->value!=value){v->dirty=1;v->value=value;}
}

static int
u30_next(M26Value *o,M26Value **list,unsigned *count)
{
    unsigned i;
    U30View *v=u30_data(o);
    if(u30_layer(o)->style.hidden)return 1;
    if(o->kind!=F30View && v->enabled && (o->kind!=F30Field || v->editable || v->selectable)){
        if(*count==M29Nodes)return 0;
        list[(*count)++]=o;
    }
    for(i=0;i<o->count;i++)if(!u30_next(o->values[i],list,count))return 0;
    return 1;
}

static int
u30_keyboard(M20Graph *g,M26Value *w,U30Event *e)
{
    Mac30 *ui=g->posix->ui;
    M26Value *o=u30_find(ui,u30_data(w)->focus);
    M26Value *list[M29Nodes];
    unsigned i,n=0,ch=e->scalar;
    U30View *v;
    if(m26_as(o,F35Text) && u30_window(o)==w && u30_data(o)->enabled && ch!=27)
        return t35_key(g,(T35View *)o->bytes,ch,e->flags);
    if(ch==9){
        if(!w->count || !u30_next(w->values[0],list,&n))return 0;
        if(!n)return 1;
        for(i=0;i<n && list[i]!=o;i++)
            ;
        if(e->flags&0x20000)i=i?i-1:n-1;
        else i=i==n?0:(i+1)%n;
        return u30_focus(ui,w,list[i]);
    }
    if(ch==27)return u30_focus(ui,w,NULL);
    if(!o || u30_window(o)!=w || !u30_data(o)->enabled)return 1;
    v=u30_data(o);
    if(o->kind==F36View){
        const char *action=ch=='+' || ch=='='?"zoomIn:":ch=='-'?"zoomOut:":
            ch=='0'?"zoomToFit:":ch=='1'?"actualSize:":ch=='r'?"rotateRight:":ch=='l'?"rotateLeft:":NULL;
        if(ch=='p' || ch=='j')((I36View *)v)->exportFormat=ch=='p'?I36PNG:I36JPEG;
        return !action || i36_action((I36View *)v,action);
    }
    if(ch==13 || ch==10 || (ch==32 && o->kind==F30Button))return u30_activate(g,o);
    if(ui->desktop && o->kind==F30Field){
        if(e->flags&(M31Command|M31Control))return 1;
        if(ch==0xf700 || ch==0xf701){
            v->cursor=ch==0xf700?0:v->text->count;
            v->dirty=1;
            return 1;
        }
    }
    if(o->kind==F30Field)return u30_edit(ui,v,ch);
    if(o->kind==F30Slider && (ch==0xf702 || ch==0xf703)){
        u30_slider(v,v->value+(ch==0xf702?-1:1)*(v->maximum-v->minimum)/20);
        return u30_activate(g,o);
    }
    return 1;
}

static int
u30_mouse(M20Graph *g,M26Value *w,U30Event *e)
{
    Mac30 *ui=g->posix->ui;
    M26Value *o;
    U30View *v,*win=u30_data(w);
    double p[2],frame[4],ratio;
    int inside;
    p[0]=e->x-win->frame[0];p[1]=e->y-win->frame[1];
    if(e->type==U30Move || !w->count)return 1;
    if(e->type==U30Down){
        if(!u30_show(g,w,1))return 0;
        if(win->bar && p[1]>=win->bounds[3]){
            if((win->style&2) && q27_abs(p[0]-16)<=6 && q27_abs(p[1]-win->bounds[3]-14)<=6)
                return u30_hide(g,w,1,0);
            if((win->style&4) && q27_abs(p[0]-32)<=6 && q27_abs(p[1]-win->bounds[3]-14)<=6)
                return u30_hide(g,w,0,1);
            if(ui->desktop && (win->style&8) && q27_abs(p[0]-48)<=6 &&
               q27_abs(p[1]-win->bounds[3]-14)<=6){
                Mac21Word zoom[2];
                zoom[0]=w->token;zoom[1]=win->zoomed==3?0:3;
                return d31_window(g,0,zoom);
            }
            ui->capture=w->token;ui->drag=1;
            ui->dx=p[0];ui->dy=p[1];
            return 1;
        }
        o=u30_hit(w->values[0],p[0],p[1]);
        if(!o || o->kind==F30View)return u30_focus(ui,w,NULL);
        v=u30_data(o);
        if(!v->enabled || (o->kind==F30Field && !v->editable && !v->selectable))return 1;
        if(!u30_focus(ui,w,o))return 0;
        ui->capture=o->token;
    }else{
        o=u30_find(ui,ui->capture);
        if(!o)return 1;
        if(e->type==U30Up)ui->capture=0;
        if(ui->drag){
            if(e->type==U30Up)ui->drag=0;
            memmove(frame,win->frame,sizeof frame);
            frame[0]=e->x-ui->dx;frame[1]=e->y-ui->dy;
            return u30_window_frame(ui,w,frame);
        }
    }
    v=u30_data(o);
    inside=u30_hit(w->values[0],p[0],p[1])==o;
    if(o->kind==F30Button){
        v->pressed=e->type!=U30Up && inside;
        v->dirty=1;
        return e->type!=U30Up || !inside || u30_activate(g,o);
    }
    if(o->kind==F36View)return i36_mouse((I36View *)v,e);
    if(o->kind==F35Text){
        if(!u30_convert(NULL,o,p))return 0;
        return t35_mouse((T35View *)v,p,e);
    }
    if(o->kind==F30Slider && v->bounds[2]>16){
        if(!u30_convert(NULL,o,p))return 0;
        ratio=(p[0]-v->bounds[0]-8)/(v->bounds[2]-16);
        u30_slider(v,v->minimum+ratio*(v->maximum-v->minimum));
        if(e->type==U30Up)return u30_activate(g,o);
    }
    return 1;
}

static int
u30_send(M20Graph *g,M26Value *event,M26Value *win)
{
    Mac30 *ui=g->posix->ui;
    M26Value *o,*list[M29Windows];
    U30Event *e;
    unsigned n,i;
    double x,y;
    if(!m26_as(event,F30Event) || ui->events>=M30Events)return 0;
    ui->events++;
    e=(U30Event *)event->bytes;
    u30_replace(ui->f,&ui->current,event);
    if(ui->hidden || (ui->desktop && ui->desktop->suspended))return 1;
    if(e->type==3 || e->type==4 || e->type==7 || e->type==12 || e->type==22)return 1;
    if(e->type==U30Key || e->type==U30KeyUp){
        if(!win)win=u30_find(ui,ui->key);
        return !win || e->type==U30KeyUp || u30_keyboard(g,win,e);
    }
    if(e->type==U30Down){
        o=u30_find(ui,ui->capture);
        if(o){u30_data(o)->pressed=0;u30_data(o)->dirty=1;}
        ui->capture=0;ui->drag=0;
    }
    if(ui->capture)win=u30_window(u30_find(ui,ui->capture));
    if(!win){
        n=u30_order(ui,list);
        for(i=0;i<n;i++){
            o=list[i];
            x=e->x-u30_data(o)->frame[0];y=e->y-u30_data(o)->frame[1];
            if(a29_inside(&u30_layer(o)->style,x,y)){win=o;break;}
        }
    }
    return !win || !u30_visible(u30_data(win)) || u30_mouse(g,win,e);
}

/* An action executes as an interpreted Objective-C method. Use the same
 * checked return token and bounded continuation stack as M25 callbacks. */
static int
u30_continue(M20Graph *g,Mac21Word *a,Mac21Word *r,int drain)
{
    Mac30 *ui=g->posix->ui;
    M26Value *event,*sender;
    M25Frame *frame;
    int ok;
    Mac21Word result=*r;
    while(!ui->receiver && drain && ui->running && ui->count){
        event=u30_take(ui,UINT64_MAX,1);
        if(!event)return 0;
        ok=u30_send(g,event,NULL);
        m26_drop(ui->f,event);
        if(!ok)return 0;
    }
    if(!ui->receiver){
        if(drain){ui->running=0;u30_replace(ui->f,&ui->current,NULL);}
        return 1;
    }
    if(ui->callbacks>=M25Budget)return 0;
    a[0]=ui->receiver;a[1]=ui->selector;a[2]=ui->sender;
    ui->receiver=ui->selector=ui->sender=0;
    if(mac21_call(&g->io,"_objc_msgSend",a,r)!=Mac21Tail)return 0;
    frame=m25_wait(g,M25AppKit);
    if(!frame)return 0;
    frame->done=drain;frame->index=result;
    sender=u30_find(ui,a[2]);
    if(sender){u30_pin(sender);frame->once=sender->token;}
    g->io.callback_sp=frame->sp;
    ui->callbacks++;
    return Mac25Invoke;
}

static int
m30_resume(M20Graph *g,Mac21Word *a,Mac21Word *r)
{
    Mac30 *ui=g->posix->ui;
    Mac25 *d=g->posix->dispatch;
    M25Frame *frame=&d->frames[d->depth-1];
    int ok,drain=frame->done;
    if(!ui || g->io.callback_sp!=g->io.sp || frame->sp!=g->io.sp){
        g->error="appkit-return";
        return 0;
    }
    g->io.link=frame->link;
    d->depth--;
    g->io.callback_sp=d->depth?d->frames[d->depth-1].sp:0;
    if(frame->once)m26_unpin(ui->f,u30_find(ui,frame->once));
    *r=frame->index;
    ok=u30_continue(g,a,r,drain);
    if(!ok && !g->error)g->error="appkit-event";
    return g->error?0:ok;
}
