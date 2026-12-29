/* SPDX-License-Identifier: GPL-3.0-only */
static void
d31_cancel(Mac30 *ui)
{
    Mac31 *d=ui->desktop;
    M26Value *o=u30_find(ui,ui->capture);
    if(o){u30_data(o)->pressed=0;u30_data(o)->dirty=1;}
    ui->capture=0;ui->drag=0;
    d->buttons=0;d->modifiers=0;d->caps=0;
    memset(d->keys,0,sizeof d->keys);
}

/* A space is a visibility group over the M29 order. Miniaturized and
 * ordered-out windows stay hidden until explicitly brought back. */
static void
d31_sync(Mac30 *ui,uint64_t preferred)
{
    M26Value *list[M29Windows],*o;
    U30View *v;
    unsigned i,n;
    for(i=0;i<M26Values;i++){
        o=ui->f->obj+i;
        if(!o->refs || o->kind!=F30Window)continue;
        v=u30_data(o);
        if(v->window)
            ui->ca->window[v->window&255].hidden=ui->hidden || !u30_visible(v) || !u31_here(ui,v);
    }
    n=u30_order(ui,list);
    for(i=0;i<n;i++)if(list[i]->token==preferred)break;
    u30_key(ui,n?list[i<n?i:0]:NULL);
}

static int
d31_switch(Mac30 *ui,unsigned space)
{
    Mac31 *d=ui->desktop;
    if(!space || space>M31Spaces || ui->count || ui->running)return 0;
    if(space!=d->space){
        d->focus[d->space-1]=ui->key;
        d31_cancel(ui);
        d->space=space;d->switches++;
        d31_sync(ui,d->focus[space-1]);
    }
    return 1;
}

static int
d31_suspend(Mac30 *ui,unsigned suspend)
{
    Mac31 *d=ui->desktop;
    M26Value *o;
    if(suspend>1 || ui->running)return 0;
    if(suspend==d->suspended)return 1;
    d31_cancel(ui);
    while(ui->count){
        o=u30_take(ui,UINT64_MAX,1);
        if(!o)return 0;
        m26_drop(ui->f,o);
    }
    u30_replace(ui->f,&ui->current,NULL);
    d->suspended=suspend;
    ui->active=!suspend && !ui->hidden;
    if(suspend){
        d->focus[d->space-1]=ui->key;
        u30_key(ui,NULL);
    }else d31_sync(ui,d->focus[d->space-1]);
    return 1;
}

static int
d31_window(M20Graph *g,int move,Mac21Word *a)
{
    Mac30 *ui=g->posix->ui;
    Mac31 *d=ui->desktop;
    M26Value *o=u30_find(ui,a[0]);
    U30View *v;
    double rect[4];
    if(!m26_as(o,F30Window))return 0;
    v=u30_data(o);
    if(v->closed || !v->initialized || d->suspended)return 0;
    if(move){
        if(a[1]<1 || a[1]>M31Spaces || ui->count || ui->running)return 0;
        if(ui->capture && u30_window(u30_find(ui,ui->capture))==o)d31_cancel(ui);
        v->space=(unsigned)a[1];
        d31_sync(ui,ui->key);
        return 1;
    }
    if(a[1]>3)return 0;
    if(!a[1]){
        if(!v->zoomed)return 1;
        v->zoomed=0;
        return u30_window_frame(ui,o,v->restore);
    }
    rect[0]=rect[1]=0;rect[2]=d->width;rect[3]=d->height;
    if(a[1]==1)rect[2]=d->width/2;
    if(a[1]==2){rect[0]=d->width/2;rect[2]-=rect[0];}
    if(!rect[2] || (v->bar && d->height<M30Title))return 0;
    if(!v->zoomed)memmove(v->restore,v->frame,sizeof rect);
    v->zoomed=(unsigned)a[1];
    return u30_window_frame(ui,o,rect);
}

static M26Value *
d31_hit(Mac30 *ui,double x,double y)
{
    M26Value *list[M29Windows];
    unsigned n=u30_order(ui,list),i;
    U30View *v;
    if(x<0 || y<0 || x>=ui->screen[0] || y>=ui->screen[1])return NULL;
    for(i=0;i<n;i++){
        v=u30_data(list[i]);
        if(a29_inside(&u30_layer(list[i])->style,x-v->frame[0],y-v->frame[1]))return list[i];
    }
    return NULL;
}

static int
d31_screen(M20Graph *g,const char *sel,Mac21Word *r)
{
    Mac31 *d=g->posix->desktop;
    double rect[4]={0,0,0,0};
    rect[2]=d->width;rect[3]=d->height;
    if(!strcmp(sel,"frame") || !strcmp(sel,"visibleFrame"))return a29_vectors(g,rect,4);
    if(!strcmp(sel,"backingScaleFactor"))return t28_fp(g,1);
    if(!strcmp(sel,"class")){*r=M30ID(F31Screen);return 1;}
    return -1;
}

static int
d31_screen_rect(M20Graph *g,M26Value *o,const char *sel,Mac21Word *a,Mac21Word *r)
{
    Mac31 *d=g->posix->desktop;
    double rect[4]={0,0,0,0};
    if(!d || o!=d->screen || !sel || (strcmp(sel,"frame") && strcmp(sel,"visibleFrame")))return 0;
    rect[2]=d->width;rect[3]=d->height;
    if(!m22_copy(g,a[0],(unsigned char *)rect,sizeof rect,PgW) && !g->error)g->error="desktop-screen";
    *r=a[0];d->calls++;
    return 1;
}

static int
m31_objc(M20Graph *g,const char *op,Mac21Word *a,Mac21Word *r)
{
    Mac31 *d=g->posix->desktop;
    M26Value *o;
    const char *sel;
    double pt[2];
    if(!strcmp(op,"_objc_getClass") || !strcmp(op,"_objc_lookUpClass")){
        if(m23_string(g,a[0],(char *)g->posix->buf,64) || strcmp((char *)g->posix->buf,"NSScreen"))return -1;
        *r=M30ID(F31Screen);
        return 1;
    }
    if(!strcmp(op,"_object_getClass") && a[0]==d->screen->token){*r=M30ID(F31Screen);return 1;}
    if(strcmp(op,"_objc_msgSend"))return -1;
    sel=mac26_selector(&g->io,a[1]);
    if(!sel)return -1;
    if(a[0]==M30ID(F31Screen)){
        if(!strcmp(sel,"mainScreen"))*r=d->screen->token;
        else if(!strcmp(sel,"screens"))return u30_list(g,&d->screen,1,r);
        else return 0;
    }else if(a[0]==d->screen->token)return d31_screen(g,sel,r);
    else if(a[0]==M30ID(F30Event)){
        if(!strcmp(sel,"pressedMouseButtons"))*r=d->buttons;
        else if(!strcmp(sel,"modifierFlags"))*r=d->modifiers;
        else if(!strcmp(sel,"mouseLocation")){
            pt[0]=d->x;pt[1]=d->y;
            return a29_vectors(g,pt,2);
        }else return -1;
    }else{
        o=u30_find(g->posix->ui,a[0]);
        if(!m26_as(o,F30Window))return -1;
        if(!strcmp(sel,"screen"))*r=d->screen->token;
        else if(!strcmp(sel,"backingScaleFactor"))return t28_fp(g,1);
        else if(!strcmp(sel,"isOnActiveSpace"))*r=u31_here(g->posix->ui,u30_data(o));
        else if(!strcmp(sel,"isZoomed"))*r=u30_data(o)->zoomed==3;
        else if(!strcmp(sel,"zoom:") || !strcmp(sel,"performZoom:")){
            Mac21Word action[2];
            action[0]=a[0];action[1]=u30_data(o)->zoomed==3?0:3;
            return d31_window(g,0,action);
        }else return -1;
    }
    d->calls++;
    return 1;
}
