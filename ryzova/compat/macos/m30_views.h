/* SPDX-License-Identifier: GPL-3.0-only */
static int
u30_charge(Mac30 *ui,unsigned n)
{
    if(n>M30Work-ui->work)return 0;
    ui->work+=n;
    return 1;
}

static int
u30_view(M26Value *o)
{
    return o && ((o->kind>=F30View && o->kind<=F30Slider) || o->kind==F35Text || o->kind==F36View);
}

static U30View *
u30_data(M26Value *o)
{
    return (U30View *)o->bytes;
}

static A29Layer *
u30_layer(M26Value *o)
{
    return (A29Layer *)u30_data(o)->layer->bytes;
}

static M26Value *
u30_window(M26Value *o)
{
    while(u30_view(o))o=u30_data(o)->parent;
    return m26_as(o,F30Window)?o:NULL;
}

static void
u30_pin(M26Value *o)
{
    if(o && !o->constant){m26_hold(o);o->pinned++;}
}

static void
u30_replace(Mac26 *f,M26Value **slot,M26Value *v)
{
    M26Value *old=*slot;
    u30_pin(v);
    *slot=v;
    m26_unpin(f,old);
}

static M26Value *
u30_value(Mac30 *ui,unsigned kind,unsigned size)
{
    M26Value *o;
    if(!u30_charge(ui,size))return NULL;
    o=m26_new(ui->f,FObject);
    if(!o)return NULL;
    o->bytes=malloc(size);
    if(!o->bytes){m26_drop(ui->f,o);return NULL;}
    memset(o->bytes,0,size);
    o->kind=kind;
    return o;
}

static M26Value *
u30_backing(M20Graph *g)
{
    M26Value *o=a29_new(g,F29Layer);
    A29Layer *l;
    if(!o)return NULL;
    l=(A29Layer *)o->bytes;
    l->managed=l->style.clip=1;
    o->pinned++;
    return o;
}

static void
u30_free_layer(Mac26 *f,M26Value *o)
{
    if(o){
        ((A29Layer *)o->bytes)->managed=0;
        m26_unpin(f,o);
    }
}

/* Drop weak links before M26 unwinds child references. A retained
 * descendant and an externally retained layer can both survive. */
static void
m30_dispose(Mac26 *f,M26Value *o)
{
    Mac30 *ui=f->ui;
    U30View *v;
    Q27Value *c;
    unsigned i;
    i36_dispose(o);
    if(o->kind==F30Color){
        c=*(Q27Value **)o->bytes;
        if(c){c->pins--;q27_drop(ui->ca->q,c);}
        return;
    }
    if(!u30_view(o) && o->kind!=F30Window)return;
    v=u30_data(o);
    if(o->kind==F36View)m26_unpin(f,((I36View *)v)->image);
    if(o->kind==F35Text)m26_unpin(f,((T35View *)v)->document);
    if(ui->capture==o->token){ui->capture=0;ui->drag=0;}
    if(ui->key==o->token)ui->key=0;
    for(i=0;i<o->count;i++){
        u30_data(o->values[i])->parent=NULL;
        a29_detach(f,u30_data(o->values[i])->layer);
    }
    if(v->bar)a29_detach(f,v->bar);
    u30_free_layer(f,v->bar);
    u30_free_layer(f,v->layer);
    m26_unpin(f,v->text);
    m26_unpin(f,v->font);
    if(o->kind==F30Window)ui->windows--;
    else ui->views--;
}

static M26Value *
u30_new(M20Graph *g,unsigned kind)
{
    Mac30 *ui=g->posix->ui;
    M26Value *o;
    U30View *v;
    A29Style *s;
    if(kind==F36Image)return i36_object(ui->f,kind);
    if(kind<F30Window || (kind>F30Slider && kind!=F35Text && kind!=F36View) || (kind==F30Window && ui->windows==M29Windows))
        return NULL;
    o=u30_value(ui,kind,kind==F35Text?sizeof(T35View):kind==F36View?sizeof(I36View):sizeof *v);
    if(!o)return NULL;
    if(kind==F30Window)ui->windows++;
    else if(++ui->views>ui->peak)ui->peak=ui->views;
    v=u30_data(o);
    v->layer=u30_backing(g);
    if(!v->layer){m26_drop(ui->f,o);return NULL;}
    s=&u30_layer(o)->style;
    v->text=ui->empty;
    v->resize=v->enabled=v->dirty=1;
    v->maximum=1;
    v->ink=0xff382317U;
    v->tint=0xffcf6324U;
    if(kind==F30Window){
        v->number=++ui->serial;
        v->release=1;
        s->color=0xfff8f8f8U;
        s->clip=0;
    }else if(kind==F36View){
        ((I36View *)v)->zoom=1;
    }else if(kind==F35Text){
        v->editable=v->selectable=1;
        s->color=0xffffffffU;
    }else if(kind==F30Button || kind==F30Field){
        v->editable=v->selectable=kind==F30Field;
        v->alignment=kind==F30Button?1:0;
        s->color=0xffffffffU;
        s->border=0xffd9d6ceU;
        s->v[A29Border]=1;
        s->v[A29Radius]=kind==F30Button?7:4;
    }
    return o;
}

static int
u30_text(Mac30 *ui,U30View *v,const unsigned char *p,unsigned n)
{
    M26Value *s;
    if(n>M30Chars*4 || !u30_charge(ui,n+1))return 0;
    s=m26_blob(ui->f,FString,p,n);
    if(!s)return 0;
    if(s->units>M30Chars){m26_drop(ui->f,s);return 0;}
    u30_replace(ui->f,&v->text,s);
    m26_drop(ui->f,s);
    v->cursor=n;
    v->dirty=1;
    return 1;
}

static int
u30_string(M20Graph *g,U30View *v,uint64_t token)
{
    M26Value *s=m26_get(g,token);
    return m26_as(s,FString) && u30_text(g->posix->ui,v,s->bytes,s->count);
}

static void
u30_forget(Mac30 *ui,M26Value *o)
{
    M26Value *w=u30_window(o),*p;
    unsigned i;
    if(w && u30_data(w)->focus==o->token)u30_data(w)->focus=0;
    if(ui->capture==o->token){ui->capture=0;ui->drag=0;}
    for(i=0;i<o->count;i++){
        p=o->values[i];
        u30_forget(ui,p);
    }
    u30_data(o)->pressed=0;
    u30_data(o)->dirty=1;
}

static void
u30_detach(Mac30 *ui,M26Value *o)
{
    U30View *v=u30_data(o);
    M26Value *p=v->parent;
    unsigned i;
    if(!p)return;
    u30_forget(ui,o);
    for(i=0;i<p->count && p->values[i]!=o;i++)
        ;
    if(i==p->count)return;
    v->parent=NULL;
    a29_detach(ui->f,v->layer);
    p->count--;
    for(;i<p->count;i++)p->values[i]=p->values[i+1];
    m26_unpin(ui->f,o);
}

static int
u30_attach(M20Graph *g,M26Value *parent,M26Value *child)
{
    Mac30 *ui=g->posix->ui;
    Mac26 *f=ui->f;
    U30View *v;
    M26Value *p;
    unsigned i;
    if(!u30_view(child))return 0;
    v=u30_data(child);
    if(parent->count==M26Items && v->parent!=parent)return 0;
    if(m26_as(v->parent,F30Window))return v->parent==parent;
    for(p=parent;p;p=u30_data(p)->parent)if(p==child)return 0;
    u30_pin(child);
    u30_detach(ui,child);
    if(!a29_attach(g,u30_data(parent)->layer,v->layer,u30_data(parent)->layer->count)){
        m26_unpin(f,child);
        return 0;
    }
    parent->values[parent->count++]=child;
    v->parent=parent;
    f->stamp++;
    for(i=0;i<M26Values;i++)
        if(f->obj[i].refs && !m26_height(f,f->obj+i,M26Depth))return 0;
    return 1;
}

static int
u30_valid(const double *r)
{
    return q27_valid(r[0]) && q27_valid(r[1]) && q27_valid(r[2]) && q27_valid(r[3]) &&
           r[2]>=0 && r[3]>=0 && q27_valid(r[0]+r[2]) && q27_valid(r[1]+r[3]);
}

static void
u30_geometry(A29Style *s,const double *frame,const double *bounds)
{
    unsigned i;
    for(i=0;i<2;i++){
        s->v[A29X+i]=frame[i]+s->anchor[i]*frame[i+2];
        s->v[A29Width+i]=bounds[i+2];
        s->origin[i]=bounds[i];
    }
    s->transform=q27_identity;
    s->transform.a=bounds[2]?frame[2]/bounds[2]:1;
    s->transform.d=bounds[3]?frame[3]/bounds[3]:1;
}

/* Share the size delta between flexible edges and the flexible span.
 * When all flexible components are zero, distribute the delta evenly. */
static void
u30_axis(double *r,unsigned flags,double before,double after,double origin)
{
    double part[3],sum=0,delta=after-before;
    unsigned i,n=0;
    if(delta==0 || !(flags&7))return;
    part[0]=r[0]-origin;part[1]=r[2];part[2]=before-part[0]-part[1];
    for(i=0;i<3;i++)if(flags&(1U<<i)){
        if(part[i]<0)part[i]=0;
        sum+=part[i];n++;
    }
    if(flags&1)r[0]+=delta*(sum?part[0]/sum:1.0/n);
    if(flags&2)r[2]+=delta*(sum?part[1]/sum:1.0/n);
    if(r[2]<0)r[2]=0;
}

static int
u30_frame(Mac30 *ui,M26Value *o,const double *r,int bounds)
{
    U30View *v=u30_data(o),*sub;
    double w=v->bounds[2],h=v->bounds[3],b[4];
    unsigned i;
    if(!u30_valid(r) || !u30_charge(ui,1+o->count))return 0;
    if(bounds){
        memmove(v->bounds,r,sizeof b);
        v->explicitSize=1;
    }else{
        memmove(v->frame,r,sizeof b);
        if(!v->explicitSize){v->bounds[2]=r[2];v->bounds[3]=r[3];}
    }
    if((v->bounds[2] && !q27_valid(v->frame[2]/v->bounds[2])) ||
       (v->bounds[3] && !q27_valid(v->frame[3]/v->bounds[3])))return 0;
    u30_geometry(&u30_layer(o)->style,v->frame,v->bounds);
    v->dirty=1;
    ui->layout++;
    if(!v->resize || (w==v->bounds[2] && h==v->bounds[3]))return 1;
    for(i=0;i<o->count;i++){
        sub=u30_data(o->values[i]);
        if(!sub->mask)continue;
        memmove(b,sub->frame,sizeof b);
        u30_axis(b,sub->mask,w,v->bounds[2],v->bounds[0]);
        u30_axis(b+1,sub->mask>>3,h,v->bounds[3],v->bounds[1]);
        if(!u30_frame(ui,o->values[i],b,0))return 0;
    }
    return 1;
}

static int
u30_transform(M26Value *o,Q27Matrix *m)
{
    if(!u30_view(o))return 1;
    return u30_transform(u30_data(o)->parent,m) && a29_transform(&u30_layer(o)->style,m);
}

static int
u30_convert(M26Value *from,M26Value *to,double *p)
{
    Q27Matrix a=q27_identity,b=q27_identity,inv;
    Q27Point v;
    if((from && !u30_view(from)) || (to && !u30_view(to)) ||
       (from && to && u30_window(from)!=u30_window(to)) ||
       !u30_transform(from,&a) || !u30_transform(to,&b) || !q27_inverse(&b,&inv))return 0;
    v=q27_map(&a,p[0],p[1]);
    v=q27_map(&inv,v.x,v.y);
    p[0]=v.x;p[1]=v.y;
    return q27_valid(v.x) && q27_valid(v.y);
}

static M26Value *
u30_hit(M26Value *o,double x,double y)
{
    Q27Matrix m=q27_identity,inv;
    Q27Point p;
    A29Style *s=&u30_layer(o)->style;
    M26Value *hit;
    unsigned i;
    if(s->hidden || s->v[A29Opacity]<0.01 || !a29_transform(s,&m) || !q27_inverse(&m,&inv))return NULL;
    p=q27_map(&inv,x,y);
    if(!a29_inside(s,p.x-s->origin[0],p.y-s->origin[1]))return NULL;
    for(i=o->count;i;i--){
        hit=u30_hit(o->values[i-1],p.x,p.y);
        if(hit)return hit;
    }
    return o;
}

static M26Value *
u30_tag(M26Value *o,uint64_t tag)
{
    unsigned i;
    M26Value *v;
    if(u30_data(o)->tag==tag)return o;
    for(i=0;i<o->count;i++){
        v=u30_tag(o->values[i],tag);
        if(v)return v;
    }
    return NULL;
}
