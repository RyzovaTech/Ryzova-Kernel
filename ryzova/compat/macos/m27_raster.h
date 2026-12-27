/* SPDX-License-Identifier: GPL-3.0-only */
/* Porter-Duff operations use premultiplied channels. Apply sample coverage
 * to the result, so Clear and Copy also respect partial edge coverage. */
static unsigned
q27_mul(unsigned a,unsigned b)
{
    return (a*b+127)/255;
}

static unsigned
q27_clamp(unsigned x)
{
    return x>255?255:x;
}

static void
q27_read(Q27Surface *s,const unsigned char *p,unsigned *rgba)
{
    unsigned i;
    if(s->bpp==1){
        rgba[0]=rgba[1]=rgba[2]=p[0];
        rgba[3]=255;
        return;
    }
    rgba[3]=(s->info&31)>2?255:p[s->offset[3]];
    for(i=0;i<3;i++){
        rgba[i]=p[s->offset[i]];
        if(rgba[i]>rgba[3])rgba[i]=rgba[3];
    }
}

static void
q27_write(Q27Surface *s,unsigned char *p,unsigned *rgba)
{
    unsigned i;
    if(s->bpp==1){
        p[0]=(77*rgba[0]+150*rgba[1]+29*rgba[2]+128)>>8;
        return;
    }
    for(i=0;i<3;i++)p[s->offset[i]]=rgba[i];
    if((s->info&31)<=2)p[s->offset[3]]=rgba[3];
}

static void
q27_solid(unsigned color,unsigned *rgba)
{
    unsigned i;
    rgba[3]=color>>24;
    for(i=0;i<3;i++)rgba[i]=q27_mul((color>>(i*8))&255,rgba[3]);
}

static void
q27_compose(Q27Surface *s,unsigned char *pixel,unsigned *src,unsigned alpha,
            unsigned mode,unsigned coverage)
{
    unsigned dst[4],i,sa,da,fs,fd,value;
    q27_read(s,pixel,dst);
    for(i=0;i<4;i++)src[i]=q27_mul(src[i],alpha);
    sa=src[3];da=dst[3];
    fs=255;fd=255-sa;
    switch(mode){
    case 16:fs=fd=0;break;
    case 17:fd=0;break;
    case 18:fs=da;fd=0;break;
    case 19:fs=255-da;fd=0;break;
    case 20:fs=da;break;
    case 21:fs=255-da;fd=255;break;
    case 22:fs=0;fd=sa;break;
    case 23:fs=0;break;
    case 24:fs=255-da;fd=sa;break;
    case 25:fs=255-da;break;
    case 27:fd=255;break;
    }
    for(i=0;i<4;i++){
        if(mode==1)value=q27_mul(src[i],255-da)+q27_mul(dst[i],255-sa)+q27_mul(src[i],dst[i]);
        else if(mode==2)value=src[i]+dst[i]-q27_mul(src[i],dst[i]);
        else value=(src[i]*fs+dst[i]*fd+127)/255;
        dst[i]=(q27_clamp(value)*coverage+dst[i]*(16-coverage)+8)/16;
    }
    q27_write(s,pixel,dst);
}

static int
q27_gradient(Q27Paint *paint,Q27Point p,unsigned *src)
{
    Q27Gradient *g=paint->gradient;
    double *r=paint->rect;
    double t=((p.x-r[0])*r[2]+(p.y-r[1])*r[3]);
    unsigned i,j,other[4];
    if((t<0 && !(paint->flags&1)) || (t>1 && !(paint->flags&2)))return 0;
    for(i=0;i<g->count && g->at[i]<=t;i++);
    if(!i || i==g->count)q27_solid(g->color[i?i-1:0],src);
    else{
        q27_solid(g->color[i-1],src);
        q27_solid(g->color[i],other);
        t=(t-g->at[i-1])/(g->at[i]-g->at[i-1]);
        for(j=0;j<4;j++)src[j]=(unsigned)(src[j]*(1-t)+other[j]*t+0.5);
    }
    return 1;
}

static double
q27_bound(double x,unsigned end)
{
    return x<=0?0:x>=end?end:x;
}

static void
q27_sample(Q27Surface *im,unsigned x,unsigned y,unsigned *src)
{
    q27_read(im,im->snapshot+(im->h-1-y)*im->stride+x*im->bpp,src);
}

static void
q27_image(Q27Paint *paint,Q27Point p,unsigned *src,int nearest)
{
    Q27Surface *im=paint->image;
    double *r=paint->rect;
    double u=(p.x-r[0])*im->w/r[2],v=(p.y-r[1])*im->h/r[3];
    unsigned x,y,i,right,up,b[4],c[4],d[4];
    u=q27_bound(u-(nearest?0:0.5),im->w-1);
    v=q27_bound(v-(nearest?0:0.5),im->h-1);
    x=(unsigned)u;y=(unsigned)v;
    q27_sample(im,x,y,src);
    if(nearest)return;
    right=x+1==im->w?x:x+1;
    up=y+1==im->h?y:y+1;
    q27_sample(im,right,y,b);
    q27_sample(im,x,up,c);
    q27_sample(im,right,up,d);
    u-=x;v-=y;
    for(i=0;i<4;i++)src[i]=(unsigned)(((1-u)*src[i]+u*b[i])*(1-v)+((1-u)*c[i]+u*d[i])*v+0.5);
}

/* Horizontal spans are half-open in both axes. Every pixel carries a
 * 4x4 sample mask. Intersect masks before counting covered samples. */
static void
q27_span(Mac27 *q,unsigned w,double left,double right,unsigned sub,int aa)
{
    unsigned i,j,k;
    left=q27_bound(left,w);
    right=q27_bound(right,w);
    if(left>=right)return;
    if(!aa){
        for(i=(unsigned)left;i<right;i++)
            if(i+0.5>=left && i+0.5<right)q->coverage[i]=65535;
    }else{
        j=(unsigned)(left*4);
        k=(unsigned)(right*4);
        for(i=j;i<=k && i<w*4;i++){
            if(i+0.5>=left*4 && i+0.5<right*4)
                q->coverage[i/4]|=1U<<(sub*4+i%4);
        }
    }
}

static int
q27_scan(Mac27 *q,Q27Path *p,unsigned w,unsigned y,int even,int aa)
{
    Q27Point a,b;
    Q27Cross *hits=q->crossings;
    double sample,x;
    unsigned i,j,n,sub,first;
    int winding,prior;
    memset(q->coverage,0,w*sizeof q->coverage[0]);
    for(sub=0;sub<(aa?4U:1U);sub++){
        sample=y+(aa?(sub+0.5)*0.25:0.5);
        n=first=0;
        for(i=0;i<p->n;i++){
            a=p->v[i];
            if(a.flags&QMove)first=i;
            b=(i+1==p->n || (p->v[i+1].flags&QMove))?p->v[first]:p->v[i+1];
            if((a.y>sample)==(b.y>sample))continue;
            x=a.x+(sample-a.y)*(b.x-a.x)/(b.y-a.y);
            j=n++;
            while(j && hits[j-1].x>x){
                hits[j]=hits[j-1];
                j--;
            }
            if(!q27_charge(q,n-j))return 0;
            hits[j].x=x;
            hits[j].winding=a.y<b.y?1:-1;
        }
        winding=0;
        for(i=0;i<n;i++){
            prior=winding;
            winding=even?!winding:winding+hits[i].winding;
            if(prior && i)q27_span(q,w,hits[i-1].x,hits[i].x,sub,aa);
        }
    }
    return 1;
}

static unsigned
q27_bits(unsigned mask)
{
    mask-=(mask>>1)&0x5555;
    mask=(mask&0x3333)+((mask>>2)&0x3333);
    mask=(mask+(mask>>4))&0x0f0f;
    return (mask+(mask>>8))&31;
}

static int
q27_render(M20Graph *g,Q27Context *c,Q27Path *path,unsigned op,Q27Paint *paint)
{
    Mac27 *q=g->posix->graphics;
    Q27Surface *s=&c->surface;
    Q27State *st=c->states+c->level;
    unsigned w=s->w,h=s->h,x,y,mask,src[4],dirty,color,mode,bytes=w*h*2;
    int clip=op==QClip || op==QEOClip;
    uint64_t addr;
    Q27Point pt;
    if(op==QStroke){
        if(st->dashes){
            if(!q27_dashed(&q->dashed,path,st))return 0;
            path=&q->dashed;
        }
        if(!q27_outline(&q->outline,path,st,st->width))return 0;
        path=&q->outline;
    }
    if(!q27_charge(q,h*(w+(st->aa?4:1)*path->n)))return 0;
    if(clip){
        if(!st->clip){
            st->clip=q27_alloc(q,bytes);
            if(!st->clip)return 0;
            memset(st->clip,255,bytes);
        }
        q->clips++;
    }else q->draws++;
    color=op==QStroke?st->stroke:st->fill;
    mode=op==QClear?16:st->blend;
    for(y=0;y<h;y++){
        if(!q27_scan(q,path,w,y,op==QEven || op==QEOClip,st->aa))return 0;
        addr=s->address+(h-1-y)*s->stride;
        dirty=0;
        for(x=0;x<w;x++){
            mask=q->coverage[x];
            if(clip){
                st->clip[y*w+x]&=mask;
                continue;
            }
            if(st->clip)mask&=st->clip[y*w+x];
            if(!mask)continue;
            if(paint){
                pt=q27_map(&paint->inv,x+0.5,y+0.5);
                if(op==QBlit)q27_image(paint,pt,src,st->interpolation==1);
                else if(!q27_gradient(paint,pt,src))continue;
            }else q27_solid(color,src);
            if(!dirty && !m22_copy(g,addr,q->row,w*s->bpp,PgR))return 0;
            dirty=1;
            q27_compose(s,q->row+x*s->bpp,src,st->alpha,mode,q27_bits(mask));
            q->pixels++;
        }
        if(dirty && !m22_copy(g,addr,q->row,w*s->bpp,PgW))return 0;
    }
    return 1;
}
