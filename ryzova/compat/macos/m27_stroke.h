/* SPDX-License-Identifier: GPL-3.0-only */
/* Generate a union of consistently wound contours. Rasterize the whole
 * outline once, including at joints and at self-intersections. */
static Q27Point
q27_shift(Q27Point a,Q27Point v,double k)
{
    return q27_xy(a.x+k*v.x,a.y+k*v.y);
}

static Q27Point
q27_direction(Q27Point a,Q27Point b)
{
    double x=b.x-a.x,y=b.y-a.y,length=q27_length(x,y);
    return length>0?q27_xy(x/length,y/length):q27_xy(0,0);
}

static int
q27_round(Q27Path *out,Q27Point a,double w)
{
    double bounds[4];
    bounds[0]=a.x-w;bounds[1]=a.y-w;
    bounds[2]=bounds[3]=2*w;
    return q27_ellipse(out,&q27_identity,bounds);
}

static int
q27_join(Q27Path *out,Q27Point at,Q27Point u,Q27Point v,double w,Q27State *s)
{
    Q27Point n,t,first,last,bisect;
    double turn=u.x*v.y-u.y*v.x,d=1+u.x*v.x;
    if(q27_abs(turn)<1e-10 && d>1)return 1;
    if(s->join==1)return q27_round(out,at,w);
    if(q27_abs(turn)<1e-10)return 1;
    n=q27_xy(u.y,-u.x);
    t=q27_xy(v.y,-v.x);
    if(turn<0){
        first=q27_shift(at,t,-w);
        last=q27_shift(at,n,-w);
        w=-w;
    }else{
        first=q27_shift(at,n,w);
        last=q27_shift(at,t,w);
    }
    if(!q27_vertex(out,at,QMove) || !q27_vertex(out,first,0))return 0;
    if(!s->join && d>1e-10 && 2<=s->miter*s->miter*d){
        bisect=q27_xy(n.x+t.x,n.y+t.y);
        if(!q27_vertex(out,q27_shift(at,bisect,w/d),0))return 0;
    }
    return q27_vertex(out,last,QClose);
}

static int
q27_outline(Q27Path *out,Q27Path *src,Q27State *s,double width)
{
    Q27Matrix inv;
    const Q27Matrix *m=&s->ctm;
    Q27Point a,b,first,prev,u,n,v,begin;
    unsigned i,j,k,closed,have;
    double w=width*0.5;
    out->n=0;
    if(width==0){m=&q27_identity;w=0.5;}
    if(!q27_inverse(m,&inv))return 0;
    for(i=0;i<src->n;i=j){
        for(j=i+1;j<src->n && !(src->v[j].flags&QMove);j++);
        closed=src->v[j-1].flags&QClose;
        a=begin=q27_map(&inv,src->v[i].x,src->v[i].y);
        have=0;
        prev=first=q27_xy(0,0);
        for(k=i+1;k<j+(closed!=0);k++){
            b=k==j?begin:q27_map(&inv,src->v[k].x,src->v[k].y);
            if(a.x==b.x && a.y==b.y)continue;
            u=q27_direction(a,b);
            if(have){
                if(!q27_join(out,a,prev,u,w,s))return 0;
            }else first=u;
            prev=u;
            n=q27_xy(-u.y,u.x);
            if(!q27_vertex(out,q27_shift(a,n,-w),QMove) ||
               !q27_vertex(out,q27_shift(b,n,-w),0) ||
               !q27_vertex(out,q27_shift(b,n,w),0) ||
               !q27_vertex(out,q27_shift(a,n,w),QClose))return 0;
            have=1;
            a=b;
        }
        if(!have)continue;
        if(closed){
            if(!q27_join(out,begin,prev,first,w,s))return 0;
        }else if(s->cap==1){
            if(!q27_round(out,begin,w) || !q27_round(out,a,w))return 0;
        }else if(s->cap==2){
            for(k=0;k<2;k++){
                v=k?prev:q27_xy(-first.x,-first.y);
                b=k?a:begin;
                n=q27_xy(-v.y,v.x);
                u=q27_shift(b,v,w);
                if(!q27_vertex(out,q27_shift(b,n,-w),QMove) ||
                   !q27_vertex(out,q27_shift(u,n,-w),0) ||
                   !q27_vertex(out,q27_shift(u,n,w),0) ||
                   !q27_vertex(out,q27_shift(b,n,w),QClose))return 0;
            }
        }
    }
    for(i=0;i<out->n;i++){
        a=out->v[i];
        b=q27_map(m,a.x,a.y);
        if(!q27_valid(b.x)||!q27_valid(b.y))return 0;
        out->v[i].x=b.x;
        out->v[i].y=b.y;
    }
    return 1;
}

/* Dash lengths and phase are user-space distances. Carry the distance
 * through corners and restart the pattern at each new subpath. */
static int
q27_dashed(Q27Path *dst,Q27Path *src,Q27State *s)
{
    Q27Matrix inv;
    Q27Point a,b,delta;
    unsigned i,j,k,index=0;
    double phase,remaining=0,total=0,len,at,take;
    int drawing=0;
    dst->n=0;
    if(!q27_inverse(&s->ctm,&inv))return 0;
    for(i=0;i<s->dashes;i++)total+=s->dash[i];
    if(s->dashes&1)total*=2;
    for(i=0;i<src->n;i=j){
        for(j=i+1;j<src->n && !(src->v[j].flags&QMove);j++);
        phase=s->phase-(int)(s->phase/total)*total;
        if(phase<0)phase+=total;
        index=0;
        while(phase>=s->dash[index%s->dashes])phase-=s->dash[index++%s->dashes];
        remaining=s->dash[index%s->dashes]-phase;
        drawing=0;
        a=src->v[i];
        for(k=i+1;k<j+((src->v[j-1].flags&QClose)!=0);k++){
            b=k==j?src->v[i]:src->v[k];
            delta=q27_xy(b.x-a.x,b.y-a.y);
            len=q27_length(inv.a*delta.x+inv.c*delta.y,inv.b*delta.x+inv.d*delta.y);
            at=0;
            while(at<len){
                take=remaining<len-at?remaining:len-at;
                if(!(index&1)){
                    if(!drawing && !q27_vertex(dst,q27_shift(a,delta,at/len),QMove))return 0;
                    if(!q27_vertex(dst,q27_shift(a,delta,(at+take)/len),0))return 0;
                    drawing=1;
                }else drawing=0;
                remaining-=take;
                if(remaining<=1e-10)remaining=s->dash[++index%s->dashes];
                if(take>=len-at)break;
                at+=take;
            }
            a=b;
        }
    }
    return 1;
}
