/* SPDX-License-Identifier: GPL-3.0-only */
static M26Value *
u30_find(Mac30 *ui,uint64_t token)
{
    unsigned i=(unsigned)token&255;
    M26Value *o;
    if(!token || i>=M26Values)return NULL;
    o=ui->f->obj+i;
    return o->refs && o->token==token?o:NULL;
}

static M26Value *
u30_by_id(Mac30 *ui,uint64_t id)
{
    M26Value *o;
    unsigned i;
    for(i=0;i<M26Values;i++){
        o=ui->f->obj+i;
        if(o->refs && o->kind==F30Window && u30_data(o)->window==id)return o;
    }
    return NULL;
}

static int
u30_visible(U30View *v)
{
    return v->visible && !v->mini && !v->closed;
}

static unsigned
u30_order(Mac30 *ui,M26Value **list)
{
    A29Window *ordered[M29Windows];
    unsigned n=a29_windows(ui->ca,ordered),count=0;
    M26Value *o;
    while(n){
        o=u30_by_id(ui,ordered[--n]->token);
        if(o)list[count++]=o;
    }
    return count;
}

static void
u30_key(Mac30 *ui,M26Value *o)
{
    M26Value *p=u30_find(ui,ui->key);
    M26Value *focus;
    if(o==p)return;
    if(p){
        u30_data(p)->dirty=1;
        focus=u30_find(ui,u30_data(p)->focus);
        if(focus)u30_data(focus)->dirty=1;
    }
    if(o){
        u30_data(o)->dirty=1;
        focus=u30_find(ui,u30_data(o)->focus);
        if(focus)u30_data(focus)->dirty=1;
    }
    ui->key=o?o->token:0;
}

static int
u30_content(M20Graph *g,M26Value *w,M26Value *o)
{
    Mac30 *ui=g->posix->ui;
    U30View *v=u30_data(w);
    double frame[4]={0,0,0,0};
    int ok;
    if(!u30_view(o))return 0;
    if(w->count && w->values[0]==o)return 1;
    if(m26_as(u30_data(o)->parent,F30Window))return 0;
    u30_pin(o);
    if(w->count)u30_detach(ui,w->values[0]);
    frame[2]=v->bounds[2];frame[3]=v->bounds[3];
    ok=u30_attach(g,w,o) && u30_frame(ui,o,frame,0);
    m26_unpin(ui->f,o);
    return ok;
}

static int
u30_window_frame(Mac30 *ui,M26Value *o,const double *r)
{
    U30View *v=u30_data(o);
    double header=v->bar?M30Title:0,bar[4],content[4]={0,0,0,0};
    if(!u30_valid(r) || r[3]<header)return 0;
    content[2]=r[2];content[3]=r[3]-header;
    memmove(v->frame,r,sizeof v->frame);
    memmove(v->bounds,content,sizeof content);
    content[3]=r[3];
    u30_geometry(&u30_layer(o)->style,r,content);
    if(v->bar){
        bar[0]=0;bar[1]=v->bounds[3];bar[2]=r[2];bar[3]=header;
        content[3]=header;
        u30_geometry(&((A29Layer *)v->bar->bytes)->style,bar,content);
    }
    v->dirty=1;
    return !o->count || u30_frame(ui,o->values[0],v->bounds,0);
}

static int
u30_init_window(M20Graph *g,M26Value *o,double *r,unsigned style)
{
    Mac30 *ui=g->posix->ui;
    U30View *v=u30_data(o);
    A29Style *s=&u30_layer(o)->style;
    M26Value *root;
    int ok;
    if(v->initialized || !u30_valid(r))return 0;
    v->style=style;
    if(style&1){
        v->bar=u30_backing(g);
        if(!v->bar || !a29_attach(g,v->layer,v->bar,0))return 0;
        r[3]+=M30Title;
        s->v[A29Shadow]=0.32;s->blur=10;s->shadow[1]=-6;
        s->v[A29Radius]=10;
        ((A29Layer *)v->bar->bytes)->style.v[A29Radius]=9;
    }
    if(!u30_window_frame(ui,o,r))return 0;
    root=u30_new(g,F30View);
    if(!root)return 0;
    ok=u30_content(g,o,root);
    m26_drop(ui->f,root);
    v->initialized=ok;
    return ok;
}

static int
u30_show(M20Graph *g,M26Value *o,int key)
{
    Mac30 *ui=g->posix->ui;
    U30View *v=u30_data(o);
    Mac21Word a[2],r=0;
    if(!v->initialized || v->closed)return 0;
    a[1]=(unsigned)v->level;
    if(!v->window){
        a[0]=v->layer->token;
        if(!a29_window(g,1,a,&r))return 0;
        v->window=r;
        u30_pin(o);
    }else{
        a[0]=v->window;
        if(!a29_window(g,3,a,&r))return 0;
    }
    if(ui->desktop){
        if(!v->space)v->space=ui->desktop->space;
        if(v->space!=ui->desktop->space)key=0;
    }
    ui->ca->window[v->window&255].hidden=ui->hidden || !u31_here(ui,v);
    v->visible=1;v->mini=0;
    if(key && !ui->hidden)u30_key(ui,o);
    return 1;
}

static int
u30_hide(M20Graph *g,M26Value *o,int close,int mini)
{
    Mac30 *ui=g->posix->ui;
    U30View *v=u30_data(o);
    Mac21Word a[2],r;
    M26Value *list[M29Windows];
    unsigned was=v->window!=0,release;
    if(v->closed)return 1;
    if(was){
        a[0]=v->window;
        if(close){
            if(!a29_window(g,2,a,&r))return 0;
            v->window=0;
        }else ui->ca->window[v->window&255].hidden=1;
    }
    v->visible=0;v->mini=mini;
    if(ui->key==o->token)u30_key(ui,u30_order(ui,list)?list[0]:NULL);
    u30_forget(ui,o);
    if(close){
        v->closed=1;
        release=v->release && o->refs>o->pinned;
        if(was)m26_unpin(ui->f,o);
        if(release)m26_drop(ui->f,o);
    }
    return 1;
}

static int
u30_focus(Mac30 *ui,M26Value *w,M26Value *o)
{
    U30View *win=u30_data(w),*v;
    M26Value *old,*p;
    if(o){
        if(!u30_view(o) || u30_window(o)!=w || !u30_data(o)->enabled)return 0;
        for(p=o;u30_view(p);p=u30_data(p)->parent)
            if(u30_layer(p)->style.hidden)return 0;
    }
    old=u30_find(ui,win->focus);
    if(old)u30_data(old)->dirty=1;
    win->focus=o?o->token:0;
    if(o){v=u30_data(o);v->dirty=1;v->cursor=v->text->count;}
    return 1;
}

static int
u30_window_msg(M20Graph *g,M26Value *o,const char *sel,Mac21Word *a,Mac21Word *r)
{
    Mac30 *ui=g->posix->ui;
    U30View *v=u30_data(o);
    A29Style *s=&u30_layer(o)->style;
    M26Value *p;
    double rect[4],pt[2];
    if(!strcmp(sel,"initWithContentRect:styleMask:backing:defer:")){
        if(!q27_box(g,rect) || !u30_init_window(g,o,rect,(unsigned)a[0]))return 0;
        *r=o->token;
        return 1;
    }
    if(!v->initialized)return 0;
    if(!strcmp(sel,"contentView"))*r=o->count?o->values[0]->token:0;
    else if(!strcmp(sel,"setContentView:"))return u30_content(g,o,m26_get(g,a[0]));
    else if(!strcmp(sel,"setTitle:"))return u30_string(g,v,a[0]);
    else if(!strcmp(sel,"title"))*r=v->text->token;
    else if(!strcmp(sel,"windowNumber"))*r=v->number;
    else if(!strcmp(sel,"styleMask"))*r=v->style;
    else if(!strcmp(sel,"isKeyWindow") || !strcmp(sel,"isMainWindow"))*r=ui->key==o->token;
    else if(!strcmp(sel,"isVisible"))*r=u30_visible(v) && !ui->hidden && u31_here(ui,v);
    else if(!strcmp(sel,"isMiniaturized"))*r=v->mini;
    else if(!strcmp(sel,"setReleasedWhenClosed:"))v->release=(a[0]&255)!=0;
    else if(!strcmp(sel,"isReleasedWhenClosed"))*r=v->release;
    else if(!strcmp(sel,"makeKeyAndOrderFront:") || !strcmp(sel,"deminiaturize:") ||
            !strcmp(sel,"makeKeyWindow"))return u30_show(g,o,1);
    else if(!strcmp(sel,"orderFront:") || !strcmp(sel,"orderFrontRegardless"))return u30_show(g,o,0);
    else if(!strcmp(sel,"orderOut:"))return u30_hide(g,o,0,0);
    else if(!strcmp(sel,"miniaturize:"))return u30_hide(g,o,0,1);
    else if(!strcmp(sel,"close") || !strcmp(sel,"performClose:"))return u30_hide(g,o,1,0);
    else if(!strcmp(sel,"setLevel:")){
        v->level=(int)(unsigned)a[0];
        if(v->window)ui->ca->window[v->window&255].level=v->level;
    }else if(!strcmp(sel,"level"))*r=(uint64_t)v->level;
    else if(!strcmp(sel,"setHasShadow:"))s->v[A29Shadow]=(a[0]&255)?0.32:0;
    else if(!strcmp(sel,"hasShadow"))*r=s->v[A29Shadow]>0;
    else if(!strcmp(sel,"makeFirstResponder:")){
        p=m26_get(g,a[0]);
        *r=(!a[0] || p) && u30_focus(ui,o,p==o?NULL:p);
    }else if(!strcmp(sel,"firstResponder"))*r=v->focus?v->focus:o->token;
    else if(!strcmp(sel,"nextResponder"))*r=ui->app->token;
    else if(!strcmp(sel,"frame"))return a29_vectors(g,v->frame,4);
    else if(!strcmp(sel,"contentLayoutRect"))return a29_vectors(g,v->bounds,4);
    else if(!strcmp(sel,"setFrame:display:") || !strcmp(sel,"setFrame:display:animate:"))
        return q27_box(g,rect) && u30_window_frame(ui,o,rect);
    else if(!strcmp(sel,"center") || !strcmp(sel,"setFrameOrigin:") || !strcmp(sel,"setContentSize:")){
        memmove(rect,v->frame,sizeof rect);
        if(!strcmp(sel,"center")){
            rect[0]=(ui->screen[0]-rect[2])/2;
            rect[1]=(ui->screen[1]-rect[3])/2;
        }else if(!q27_numbers(g,0,pt,2))return 0;
        else if(!strcmp(sel,"setContentSize:")){
            rect[1]+=v->bounds[3]-pt[1];
            rect[2]=pt[0];rect[3]=pt[1]+(v->bar?M30Title:0);
        }else{rect[0]=pt[0];rect[1]=pt[1];}
        return u30_window_frame(ui,o,rect);
    }else if(!strcmp(sel,"convertPointToScreen:") || !strcmp(sel,"convertPointFromScreen:")){
        if(!q27_numbers(g,0,pt,2))return 0;
        pt[0]+=sel[12]=='T'?v->frame[0]:-v->frame[0];
        pt[1]+=sel[12]=='T'?v->frame[1]:-v->frame[1];
        return a29_vectors(g,pt,2);
    }else return 0;
    return 1;
}
