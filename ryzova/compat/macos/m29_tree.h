/* SPDX-License-Identifier: GPL-3.0-only */
static M26Value *
a29_new(M20Graph *g,unsigned kind)
{
    Mac29 *ca=g->posix->animation;
    Mac26 *f=g->posix->foundation;
    A29Layer *l;
    M26Value *o;
    unsigned size=sizeof(A29Spec);
    if(kind==F29Layer){
        if(ca->live>=M29Nodes)return NULL;
        size=sizeof(A29Layer);
    }else if(kind==F29Timing)size=sizeof(A29Curve);
    else if(kind==F29Number)size=sizeof(double);
    else if(kind!=F29Basic && kind!=F29Keyframe)return NULL;
    if(!a29_charge(ca,size/8))return NULL;
    o=m26_new(f,FObject);
    if(!o)return NULL;
    o->bytes=malloc(size);
    if(!o->bytes){m26_drop(f,o);return NULL;}
    memset(o->bytes,0,size);
    o->kind=kind;
    if(kind==F29Layer){
        l=(A29Layer *)o->bytes;
        l->style.anchor[0]=l->style.anchor[1]=0.5;
        l->style.transform=q27_identity;
        l->style.v[A29Opacity]=l->style.v[A29Scale]=l->style.scale=l->speed=1;
        l->style.shade=l->style.border=0xff000000U;
        l->style.shadow[1]=-3;
        l->style.blur=3;
        ca->created++;
        if(++ca->live>ca->peak)ca->peak=ca->live;
    }else if(kind==F29Basic || kind==F29Keyframe)a29_defaults((A29Spec *)o->bytes);
    return o;
}

static void
a29_image(Mac29 *ca,A29Style *style,Q27Value *v)
{
    Q27Value *old=style->image;
    if(v){v->refs++;v->pins++;}
    style->image=v;
    if(old){
        old->pins--;
        q27_drop(ca->q,old);
    }
}

/* Parent links are weak. Drop them before unpinning children, including
 * when a retained sublayer survives the entire original hierarchy. */
static void
m29_dispose(Mac29 *ca,M26Value *o)
{
    A29Layer *l=(A29Layer *)o->bytes;
    unsigned i;
    for(i=0;i<o->count;i++)((A29Layer *)o->values[i]->bytes)->parent=NULL;
    a29_image(ca,&l->style,NULL);
    if(l->track)free(l->track);
    ca->live--;
}

static void
a29_detach(Mac26 *f,M26Value *o)
{
    A29Layer *l=(A29Layer *)o->bytes;
    M26Value *parent=l->parent;
    unsigned i;
    if(!parent)return;
    for(i=0;i<parent->count;i++)if(parent->values[i]==o)break;
    l->parent=NULL;
    parent->count--;
    for(;i<parent->count;i++)parent->values[i]=parent->values[i+1];
    m26_unpin(f,o);
}

static int
a29_attach(M20Graph *g,M26Value *o,M26Value *child,unsigned index)
{
    Mac26 *f=g->posix->foundation;
    A29Layer *l;
    M26Value *v;
    unsigned i,n=0;
    if(!m26_as(child,F29Layer) || index>o->count)return 0;
    l=(A29Layer *)child->bytes;
    if(l->frozen || l->window || (o->count==M26Items && l->parent!=o))return 0;
    for(v=o;v;v=((A29Layer *)v->bytes)->parent){
        if(v==child || ++n>=M29Depth)return 0;
    }
    f->stamp++;
    if(!m26_height(f,child,M29Depth-n))return 0;
    /* Reserve the new edge first. Moving a borrowed child must not
     * destroy it between detachment and insertion. */
    m26_hold(child);child->pinned++;
    a29_detach(f,child);
    if(index>o->count)index=o->count;
    for(i=o->count;i>index;i--)o->values[i]=o->values[i-1];
    o->values[index]=child;
    o->count++;
    l->parent=o;
    f->stamp++;
    for(i=0;i<M26Values;i++)
        if(f->obj[i].refs && !m26_height(f,f->obj+i,M26Depth))return 0;
    return 1;
}

static M26Value *
a29_snapshot(M20Graph *g,M26Value *o,double parent)
{
    Mac26 *f=g->posix->foundation;
    Mac29 *ca=g->posix->animation;
    A29Layer *model=(A29Layer *)o->bytes,*l;
    M26Value *v=a29_new(g,F29Layer),*child;
    unsigned i;
    double t=a29_time(model,parent);
    if(!v)return NULL;
    l=(A29Layer *)v->bytes;
    l->frozen=1;
    if(!a29_style(ca,model,&l->style,t,1)){
        l->style.image=NULL;
        m26_drop(f,v);
        return NULL;
    }
    l->style.image=NULL;
    a29_image(ca,&l->style,model->style.image);
    for(i=0;i<o->count;i++){
        child=a29_snapshot(g,o->values[i],t);
        if(!child){m26_drop(f,v);return NULL;}
        t28_pin(v,child);
        ((A29Layer *)child->bytes)->parent=v;
        m26_drop(f,child);
    }
    return v;
}

static int
a29_transform(A29Style *s,Q27Matrix *m)
{
    Q27Matrix a=q27_identity,b=q27_identity;
    double *v=s->v;
    a.tx=v[A29X];a.ty=v[A29Y];
    b.tx=-s->origin[0]-s->anchor[0]*v[A29Width];
    b.ty=-s->origin[1]-s->anchor[1]*v[A29Height];
    if(!q27_concat(m,&a) || !q27_concat(m,&s->transform))return 0;
    if(v[A29Rotation])q27_rotate(&a,v[A29Rotation]);
    a.tx=a.ty=0;
    a.a*=v[A29Scale];a.b*=v[A29Scale];a.c*=v[A29Scale];a.d*=v[A29Scale];
    return q27_concat(m,&a) && q27_concat(m,&b);
}

static double
a29_radius(A29Style *s)
{
    double r=s->v[A29Radius],w=s->v[A29Width],h=s->v[A29Height];
    if(r>w/2)r=w/2;
    if(r>h/2)r=h/2;
    return r;
}

/* Signed distance to an axis-aligned rounded rectangle, in local units. */
static double
a29_distance(A29Style *s,double x,double y)
{
    double w=s->v[A29Width]/2,h=s->v[A29Height]/2,r=a29_radius(s);
    double a=q27_abs(x-w)-w+r,b=q27_abs(y-h)-h+r;
    if(a>0 && b>0)return q27_sqrt(a*a+b*b)-r;
    return (a>b?a:b)-r;
}

static int
a29_inside(A29Style *s,double x,double y)
{
    return x>=0 && y>=0 && x<s->v[A29Width] && y<s->v[A29Height] &&
           (!s->v[A29Radius] || a29_distance(s,x,y)<=0);
}

static void
a29_rect(A29Node *node,unsigned w,unsigned h)
{
    A29Style *s=&node->style;
    double x0=s->origin[0],y0=s->origin[1],x1=x0+s->v[A29Width],y1=y0+s->v[A29Height];
    double r=s->blur*2,l=w,b=h,u=0,t=0;
    Q27Point p;
    unsigned i;
    if(s->v[A29Shadow]>0){
        if(s->shadow[0]-r<0)x0+=s->shadow[0]-r;
        if(s->shadow[1]-r<0)y0+=s->shadow[1]-r;
        if(s->shadow[0]+r>0)x1+=s->shadow[0]+r;
        if(s->shadow[1]+r>0)y1+=s->shadow[1]+r;
    }
    for(i=0;i<4;i++){
        p=q27_map(&node->world,i&1?x1:x0,i&2?y1:y0);
        if(p.x<l)l=p.x;
        if(p.x>u)u=p.x;
        if(p.y<b)b=p.y;
        if(p.y>t)t=p.y;
    }
    node->left=(unsigned)q27_bound(l,w);
    node->bottom=(unsigned)q27_bound(b,h);
    u=q27_bound(u,w);t=q27_bound(t,h);
    node->right=(unsigned)u+(u>(unsigned)u);
    node->top=(unsigned)t+(t>(unsigned)t);
}

static void
a29_gravity(A29Node *node)
{
    A29Style *s=&node->style;
    Q27Surface *im=s->image->ptr;
    double *r=node->paint.rect;
    double w=s->v[A29Width],h=s->v[A29Height],x=w/im->w,y=h/im->h;
    node->paint.image=im;
    r[2]=w;r[3]=h;
    if(s->gravity){
        if(s->gravity==3)x=1/s->scale;
        else if((s->gravity==1 && y<x) || (s->gravity==2 && y>x))x=y;
        r[2]=x*im->w;r[3]=x*im->h;
    }
    r[0]=(w-r[2])/2;
    r[1]=(h-r[3])/2;
}

/* Resolve time, transforms, z order and visible bounds only once per frame.
 * Pre-order storage makes a complete subtree skippable via its next index. */
static int
a29_build(Mac29 *ca,M26Value *o,Q27Matrix *parent,double now,unsigned depth,
          unsigned w,unsigned h,int root,int animated)
{
    A29Layer *l=(A29Layer *)o->bytes;
    M26Value *child[M26Items];
    A29Node *node,*sub;
    double z[M26Items],key;
    unsigned i,j;
    if(ca->count>=M29Nodes || depth>M29Depth || !a29_charge(ca,1+o->count))return 0;
    node=ca->nodes+ca->count++;
    node->model=o;
    node->depth=depth;
    now=a29_time(l,now);
    /* Children were sampled by their parent before stable z sorting. */
    if(depth>1)node->style=l->sampled;
    else if(!a29_style(ca,l,&node->style,now,animated))return 0;
    node->world=*parent;
    if(!root && !a29_transform(&node->style,&node->world))return 0;
    if(node->style.hidden || node->style.v[A29Opacity]<=0 ||
       !q27_inverse(&node->world,&node->inv)){
        node->left=node->right=node->top=node->bottom=0;
        node->next=ca->count;
        node->style.hidden=1;
        return 1;
    }
    a29_rect(node,w,h);
    if(node->style.image)a29_gravity(node);
    for(i=0;i<o->count;i++){
        l=(A29Layer *)o->values[i]->bytes;
        if(!a29_style(ca,l,&l->sampled,a29_time(l,now),animated))return 0;
        key=l->sampled.v[A29Z];
        for(j=i;j && key<z[j-1];j--){z[j]=z[j-1];child[j]=child[j-1];}
        z[j]=key;child[j]=o->values[i];
    }
    for(i=0;i<o->count;i++){
        sub=ca->nodes+ca->count;
        if(!a29_build(ca,child[i],&node->world,now,depth+1,w,h,0,animated))return 0;
        if(node->style.clip || sub->style.hidden)continue;
        if(sub->left<node->left)node->left=sub->left;
        if(sub->bottom<node->bottom)node->bottom=sub->bottom;
        if(sub->right>node->right)node->right=sub->right;
        if(sub->top>node->top)node->top=sub->top;
    }
    node->next=ca->count;
    return 1;
}

static M26Value *
a29_hit(Mac29 *ca,unsigned i,double x,double y)
{
    A29Node *node=ca->nodes+i;
    A29Style *s=&node->style;
    Q27Point p;
    unsigned j;
    M26Value *hit=NULL,*v;
    if(s->hidden || s->v[A29Opacity]<0.01)return NULL;
    p=q27_map(&node->inv,x,y);
    if(a29_inside(s,p.x-s->origin[0],p.y-s->origin[1]))hit=node->model;
    else if(s->clip)return NULL;
    for(j=i+1;j<node->next;j=ca->nodes[j].next){
        v=a29_hit(ca,j,x,y);
        if(v)hit=v;
    }
    return hit;
}
