/* SPDX-License-Identifier: GPL-3.0-only */
/* Controls rasterize only after invalidation. Their immutable image backing
 * then follows the ordinary layer clip, opacity and compositing path. */
static int
u30_shape(M20Graph *g,Q27Context *c,unsigned color,int oval,double x,double y,double w,double h)
{
    Q27Path *path=&g->posix->graphics->temp;
    double box[4];
    if(w<=0 || h<=0)return 1;
    box[0]=x;box[1]=y;box[2]=w;box[3]=h;
    c->states[0].fill=color;
    path->n=0;
    if(oval?!q27_ellipse(path,&q27_identity,box):!q27_rect(path,&q27_identity,box))return 0;
    return q27_render(g,c,path,QFill,NULL);
}

#include "m35_layout.h"

static int
u30_label(M20Graph *g,M26Value *o,Q27Value *bitmap,int focused)
{
    Mac30 *ui=g->posix->ui;
    U30View *v=u30_data(o);
    Q27Context *c=bitmap->ptr;
    Q27State *st=c->states;
    unsigned i,n=0;
    double w=c->surface.w,h=c->surface.h,x=0,y=h/2,caret=0,pad;
    T28Run *run=&g->posix->text->scratch;
    T28Font fallback,*font;
    const unsigned char *p;
    int ch;
    if(o->kind==F35Text)return t35_paint(g,(T35View *)v,bitmap,focused);
    if(o->kind==F30Slider){
        if(w<18)return 1;
        x=(w-16)*(v->value-v->minimum)/(v->maximum-v->minimum);
        return u30_shape(g,c,0xffe2ddd8U,0,8,y-2,w-16,4) &&
               u30_shape(g,c,v->tint,0,8,y-2,x,4) &&
               u30_shape(g,c,0xffb4a89fU,1,x,y-8,16,16) &&
               u30_shape(g,c,0xffffffffU,1,x+1,y-7,14,14);
    }
    if(o->kind==F30Window){
        if(!u30_shape(g,c,ui->key==o->token?0xfffbfaf9U:0xffeae9e7U,0,0,0,w,h) ||
           !u30_shape(g,c,0xffdedbd7U,0,0,0,w,1))return 0;
        if(w>=70 && (!u30_shape(g,c,0xff5b5bffU,1,11,y-5,10,10) ||
           !u30_shape(g,c,0xff42baffU,1,27,y-5,10,10) ||
           !u30_shape(g,c,0xff59c834U,1,43,y-5,10,10)))return 0;
    }else if(o->kind==F30Button){
        if(v->pressed && !u30_shape(g,c,0x29000000U,0,0,0,w,h))return 0;
        if(v->button && v->state && !u30_shape(g,c,v->tint,1,6,y-4,8,8))return 0;
    }
    if(!v->text->count && !focused)return 1;
    fallback.size=14;fallback.matrix=q27_identity;fallback.face=NULL;
    font=v->font?(T28Font *)v->font->bytes:&fallback;
    if(!t28_layout(g->posix->text,run,font,v->text,ui->dict,0,v->text->units,0,0,NULL))return 0;
    pad=o->kind==F30Field && !v->editable?0:7;
    if(o->kind==F30Window || v->alignment==1)x=(w-run->width)/2;
    else if(v->alignment==2)x=w-run->width-pad;
    else x=pad;
    if(o->kind==F30Window && x<60)x=60;
    if(o->kind==F30Field && focused && v->editable){
        p=v->text->bytes;
        while(p<v->text->bytes+v->cursor){
            ch=compact_utf8_next(&p,v->text->bytes+v->cursor);
            if(ch<0)return 0;
            n++;
        }
        caret=n<run->n?run->item[n].x:run->width;
        if(x+caret>w-pad)x=w-pad-caret;
        if(x+caret<pad)x=pad-caret;
        if(!u30_shape(g,c,v->tint,0,x+caret,4,1,h-8))return 0;
    }
    st->fill=v->enabled?v->ink:0xffa29c98U;
    y-=(run->ascent-run->descent)/2;
    for(i=0;i<run->n;i++){
        run->item[i].x+=x;
        run->item[i].y+=y;
    }
    return t28_draw(g,bitmap->id,font,run,0,run->n,0);
}

static int
u30_paint(M20Graph *g,M26Value *o)
{
    Mac30 *ui=g->posix->ui;
    Mac27 *q=ui->ca->q;
    U30View *v=u30_data(o);
    M26Value *w=u30_window(o),*backing=o->kind==F30Window?v->bar:v->layer;
    A29Style *s;
    Mac21Word a[6],context=0,image=0;
    Q27Value *space,*c,*snap;
    double width,height;
    int ok,focused=w && ui->key==w->token && u30_data(w)->focus==o->token;
    if(!v->dirty)return 1;
    v->dirty=0;
    if(!backing || o->kind==F30View)return 1;
    s=&((A29Layer *)backing->bytes)->style;
    width=s->v[A29Width];height=s->v[A29Height];
    if(!width || !height){a29_image(ui->ca,s,NULL);return 1;}
    if(width>M27Side || height>M27Side)return 0;
    a[0]=0;a[1]=(unsigned)width+(width>(unsigned)width);
    a[2]=(unsigned)height+(height>(unsigned)height);
    a[3]=8;a[4]=4*a[1];
    if(!u30_charge(ui,(unsigned)(a[1]*a[2])))return 0;
    if(o->kind==F36View)return i36_paint(ui,(I36View *)v,s,(unsigned)a[1],(unsigned)a[2]);
    space=q27_new(q,QSpace,0);
    if(!space)return 0;
    space->info=3;
    a[5]=space->id;
    ok=q27_context(g,a,0x4001,&context);
    q27_drop(q,space);
    c=q27_get(q,context,QContext);
    if(!ok || !c)return 0;
    ok=u30_label(g,o,c,focused) && q27_snapshot(g,&((Q27Context *)c->ptr)->surface,&image);
    q27_drop(q,c);
    snap=q27_get(q,image,QImage);
    if(!ok || !snap)return 0;
    a29_image(ui->ca,s,snap);
    q27_drop(q,snap);
    ui->paints++;
    return 1;
}

static int
u30_display(M20Graph *g,M26Value *o)
{
    unsigned i;
    if(!u30_paint(g,o))return 0;
    for(i=0;i<o->count;i++)
        if(!u30_layer(o->values[i])->style.hidden && !u30_display(g,o->values[i]))return 0;
    return 1;
}

static int
u30_update(M20Graph *g)
{
    M26Value *list[M29Windows];
    unsigned i=u30_order(g->posix->ui,list);
    while(i)if(!u30_display(g,list[--i]))return 0;
    return 1;
}
