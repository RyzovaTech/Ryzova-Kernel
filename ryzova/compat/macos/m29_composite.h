/* SPDX-License-Identifier: GPL-3.0-only */
/* Scratch pixels are packed premultiplied RGBA. The only access to the
 * target goes through M27's format converters and the checked pager. */
static unsigned
a29_pack(const unsigned *p)
{
    return p[0]|(p[1]<<8)|(p[2]<<16)|(p[3]<<24);
}

static unsigned
a29_fade(unsigned p,unsigned a)
{
    if(!a)return 0;
    if(a==255)return p;
    return q27_mul(p&255,a) | (q27_mul((p>>8)&255,a)<<8) |
           (q27_mul((p>>16)&255,a)<<16) | (q27_mul(p>>24,a)<<24);
}

static unsigned
a29_premul(unsigned p)
{
    return a29_fade(p|0xff000000U,p>>24);
}

static unsigned
a29_over(unsigned src,unsigned dst)
{
    if(!src)return dst;
    if(!dst || src>>24==255)return src;
    /* Both channels are bounded by their alpha, so addition cannot
     * carry into another byte. */
    return src+a29_fade(dst,255-(src>>24));
}

static unsigned
a29_coverage(A29Node *node,double x,double y,double inset,int aa)
{
    Q27Matrix *m=&node->inv;
    A29Style *s=&node->style;
    unsigned i,j,n=0;
    double dx,dy,bound,d=a29_distance(s,x,y)+inset;
    if(!aa)return d<=0?255:0;
    bound=0.5*(q27_abs(m->a)+q27_abs(m->b)+q27_abs(m->c)+q27_abs(m->d));
    if(d < -bound)return 255;
    if(d > bound)return 0;
    for(i=0;i<4;i++)for(j=0;j<4;j++){
        dx=(2.0*i-3)/8;dy=(2.0*j-3)/8;
        if(a29_distance(s,x+dx*m->a+dy*m->c,y+dx*m->b+dy*m->d)+inset<=0)n++;
    }
    return (n*255+8)/16;
}

static unsigned
a29_shadow(A29Style *s,double x,double y)
{
    double d,k;
    if(!s->v[A29Shadow] || s->clip || !(s->shade>>24))return 0;
    d=a29_distance(s,x-s->shadow[0],y-s->shadow[1]);
    if(s->blur==0)k=d<=0?1:0;
    else{
        k=0.5-d/(4*s->blur);
        if(k<=0)return 0;
        if(k>1)k=1;
        k=k*k*(3-2*k);
    }
    return a29_fade(a29_premul(s->shade),q27_byte(k*s->v[A29Shadow]));
}

static int
a29_row(Mac29 *ca,unsigned i,unsigned y,unsigned left,unsigned right,int aa)
{
    A29Node *node=ca->nodes+i;
    A29Style *s=&node->style;
    unsigned *row=ca->row[node->depth],*dst=ca->row[node->depth-1];
    unsigned x,j,alpha,outer,inner,p,bg,border,rgba[4],shade;
    double *r=node->paint.rect,edge=s->v[A29Border];
    Q27Point pt;
    int area=s->v[A29Width]>0 && s->v[A29Height]>0;
    if(y<node->bottom || y>=node->top || s->hidden)return 1;
    if(left<node->left)left=node->left;
    if(right>node->right)right=node->right;
    if(left>=right)return 1;
    if(!a29_charge(ca,(right-left)*(s->image?3:1)))return 0;
    bg=a29_premul(s->color);
    border=a29_premul(s->border);
    alpha=q27_byte(s->v[A29Opacity]);
    for(x=left;x<right;x++){
        p=0;
        if(area && (bg || s->image)){
            pt=q27_map(&node->inv,x+0.5,y+0.5);
            pt.x-=s->origin[0];pt.y-=s->origin[1];
            p=bg;
            if(s->image && pt.x>=r[0] && pt.y>=r[1] && pt.x<r[0]+r[2] && pt.y<r[1]+r[3]){
                q27_image(&node->paint,pt,rgba,0);
                p=a29_over(a29_pack(rgba),p);
            }
            if(!s->clip)p=a29_fade(p,a29_coverage(node,pt.x,pt.y,0,aa));
        }
        row[x]=p;
    }
    for(j=i+1;j<node->next;j=ca->nodes[j].next)
        if(!a29_row(ca,j,y,left,right,aa))return 0;
    for(x=left;x<right;x++){
        p=row[x];
        if(s->clip || edge || s->v[A29Shadow]){
            pt=q27_map(&node->inv,x+0.5,y+0.5);
            pt.x-=s->origin[0];pt.y-=s->origin[1];
            outer=area?a29_coverage(node,pt.x,pt.y,0,aa):0;
            if(edge && outer){
                inner=a29_coverage(node,pt.x,pt.y,edge,aa);
                p=a29_over(a29_fade(border,s->clip?(outer-inner)*255/outer:outer-inner),p);
            }
            if(s->clip)p=a29_fade(p,outer);
            else if(area && s->v[A29Shadow]){
                shade=a29_shadow(s,pt.x,pt.y);
                p=a29_over(p,shade);
            }
        }
        dst[x]=a29_over(a29_fade(p,alpha),dst[x]);
    }
    return 1;
}

static int
a29_above(A29Window *a,A29Window *b)
{
    return a->level>b->level || (a->level==b->level && a->order>b->order);
}

static unsigned
a29_windows(Mac29 *ca,A29Window **ordered)
{
    unsigned i,j,n=0;
    A29Window *v;
    for(i=0;i<M29Windows;i++){
        v=ca->window+i;
        if(!v->root || v->hidden)continue;
        for(j=n;j && a29_above(ordered[j-1],v);j--)ordered[j]=ordered[j-1];
        ordered[j]=v;
        n++;
    }
    return n;
}

static int
a29_render(M20Graph *g,M26Value *root,uint64_t context,Mac21Word *result)
{
    Mac29 *ca=g->posix->animation;
    Mac27 *q=ca->q;
    Q27Value *target=q27_get(q,context,QContext);
    Q27Context *c;
    Q27Surface *s;
    Q27State *st;
    A29Window *order[M29Windows];
    uint64_t addr;
    unsigned i,n,w,h,x,y,b,bytes,p,mask,src[4],left,right,written=0;
    double now=a29_now(g);
    if(!target || (!root && ca->depth))return 0;
    c=target->ptr;s=&c->surface;st=c->states+c->level;
    w=s->w;h=s->h;b=s->bpp;bytes=w*b;
    if(!a29_charge(ca,w*h))return 0;
    ca->count=0;
    if(root){
        if(!a29_build(ca,root,&st->ctm,now,1,w,h,1,0))return 0;
        ca->renders++;
    }else{
        n=a29_windows(ca,order);
        for(i=0;i<n;i++)
            if(!a29_build(ca,order[i]->root,&st->ctm,now,1,w,h,0,1))return 0;
        ca->presents++;
    }
    for(y=0;y<h;y++){
        memset(ca->row[0],0,w*sizeof(unsigned));
        for(i=0;i<ca->count;i=ca->nodes[i].next)
            if(!a29_row(ca,i,y,0,w,st->aa))return 0;
        addr=s->address+(h-1-y)*s->stride;
        if(!m22_copy(g,addr,ca->original,bytes,PgR))return 0;
        memmove(q->row,ca->original,bytes);
        left=w;right=0;
        for(x=0;x<w;x++){
            p=ca->row[0][x];
            if(root && !p)continue;
            mask=st->clip?q27_bits(st->clip[y*w+x]):16;
            if(!mask)continue;
            src[0]=p&255;src[1]=(p>>8)&255;src[2]=(p>>16)&255;src[3]=p>>24;
            q27_compose(s,q->row+x*b,src,st->alpha,root?st->blend:17,mask);
            if(!memcmp(q->row+x*b,ca->original+x*b,b))continue;
            if(x<left)left=x;
            right=x+1;
            written++;
        }
        if(left<right){
            if(!m22_copy(g,addr+left*b,q->row+left*b,(right-left)*b,PgW))return 0;
            ca->rows++;
        }else ca->skipped++;
    }
    ca->written+=written;
    ca->touched+=w*h;
    if(!root)*result=written;
    return 1;
}

static int
a29_clock(M20Graph *g)
{
    Mac29 *ca=g->posix->animation;
    double t;
    if(ca->depth || !q27_numbers(g,0,&t,1) || t<a29_now(g))return 0;
    ca->clock=t;
    return 1;
}

/* Local window tokens never identify a host window, process or display. */
static int
a29_window(M20Graph *g,unsigned op,Mac21Word *a,Mac21Word *r)
{
    Mac29 *ca=g->posix->animation;
    A29Window *v,*order[M29Windows];
    Q27Matrix identity=q27_identity;
    M26Value *o;
    A29Layer *l;
    unsigned i;
    double p[2];
    if(op==0)return t28_fp(g,a29_now(g));
    if(op==6)return a29_clock(g) && a29_render(g,NULL,a[0],r);
    if(op==7)return a29_clock(g);
    if(op==5){
        if(ca->depth || !q27_numbers(g,0,p,2))return 0;
        i=a29_windows(ca,order);
        while(i){
            v=order[--i];
            if(v->pass)continue;
            ca->count=0;
            if(!a29_build(ca,v->root,&identity,a29_now(g),1,M27Side,M27Side,0,1))return 0;
            if(a29_hit(ca,0,p[0],p[1])){*r=v->token;ca->hits++;break;}
        }
        return 1;
    }
    if(op==1){
        o=m26_get(g,a[0]);
        if(!m26_as(o,F29Layer))return 0;
        l=(A29Layer *)o->bytes;
        if(l->parent || l->frozen || l->window || ca->windows==M29Windows)return 0;
        for(i=0;i<M29Windows;i++)if(!ca->window[i].root)break;
        v=ca->window+i;
        memset(v,0,sizeof *v);
        v->token=M29Window+((uint64_t)++ca->serial<<8)+i;
        v->root=o;
        l->window=1;
        m26_hold(o);o->pinned++;
        ca->windows++;
        *r=v->token;
    }else{
        i=(unsigned)a[0]&255;
        if(i>=M29Windows)return 0;
        v=ca->window+i;
        if(!v->root || v->token!=a[0])return 0;
    }
    if(op==1 || op==3){
        v->level=(int)(unsigned)a[1];
        v->order=++ca->orders;
    }else if(op==4)v->hidden=!(unsigned)a[1];
    else if(op==8)v->pass=(unsigned)a[1]!=0;
    else if(op==2){
        o=v->root;
        ((A29Layer *)o->bytes)->window=0;
        v->root=NULL;
        ca->windows--;
        m26_unpin(g->posix->foundation,o);
    }else return 0;
    return 1;
}
