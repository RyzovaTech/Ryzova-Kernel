/* SPDX-License-Identifier: GPL-3.0-only */
/* Transform coordinates on insertion, so changing the CTM cannot move
 * previously appended geometry. Paths are independent of the state stack. */
static const Q27Matrix q27_identity={1,0,0,1,0,0};

static double
q27_abs(double x)
{
    return x<0?-x:x;
}

static int
q27_valid(double x)
{
    return x>=-1048576 && x<=1048576;
}

/* Halve the binary64 exponent for an initial estimate, then refine.
 * The hosted runner and native guest need no external math library. */
static double
q27_sqrt(double v)
{
    uint64_t bits;
    double t,scale=1;
    int i;
    if(v<=0)return 0;
    if(v<1e-300){v*=1e100;scale=1e-50;}
    memmove(&bits,&v,8);
    bits=(bits>>1)+UINT64_C(0x1ff8000000000000);
    memmove(&t,&bits,8);
    for(i=0;i<5;i++)t=(t+v/t)*0.5;
    return t*scale;
}

static double
q27_length(double x,double y)
{
    double v,t;
    int i;
    x=q27_abs(x);
    y=q27_abs(y);
    t=x>y?x:y;
    if(t==0)return 0;
    v=x*x+y*y;
    for(i=0;i<6;i++)t=(t+v/t)*0.5;
    return t;
}

static Q27Point
q27_xy(double x,double y)
{
    Q27Point p;
    p.x=x;p.y=y;p.flags=0;
    return p;
}

static Q27Point
q27_map(const Q27Matrix *m,double x,double y)
{
    return q27_xy(m->a*x+m->c*y+m->tx,m->b*x+m->d*y+m->ty);
}

static int
q27_concat(Q27Matrix *m,const Q27Matrix *n)
{
    Q27Matrix t;
    t.a=m->a*n->a+m->c*n->b;
    t.b=m->b*n->a+m->d*n->b;
    t.c=m->a*n->c+m->c*n->d;
    t.d=m->b*n->c+m->d*n->d;
    t.tx=m->a*n->tx+m->c*n->ty+m->tx;
    t.ty=m->b*n->tx+m->d*n->ty+m->ty;
    if(!q27_valid(t.a)||!q27_valid(t.b)||!q27_valid(t.c)||!q27_valid(t.d)||
       !q27_valid(t.tx)||!q27_valid(t.ty))return 0;
    *m=t;
    return 1;
}

static int
q27_inverse(const Q27Matrix *m,Q27Matrix *i)
{
    double det=m->a*m->d-m->b*m->c;
    if(q27_abs(det)<1e-12)return 0;
    i->a=m->d/det;i->b=-m->b/det;i->c=-m->c/det;i->d=m->a/det;
    i->tx=-(i->a*m->tx+i->c*m->ty);
    i->ty=-(i->b*m->tx+i->d*m->ty);
    return 1;
}

/* Range-reduce to one quadrant. No platform math library in the guest. */
static void
q27_rotate(Q27Matrix *m,double a)
{
    double pi=3.14159265358979323846,t,c=1,s,x,y;
    int k;
    a-=(int)(a/(2*pi))*(2*pi);
    if(a>pi)a-=2*pi;
    if(a<-pi)a+=2*pi;
    if(a>pi/2){a-=pi;c=-1;}
    if(a<-pi/2){a+=pi;c=-1;}
    t=-a*a;
    s=y=a*c;
    x=c;
    for(k=2;k<=20;k+=2){
        x*=t/(k*(k-1));c+=x;
        y*=t/(k*(k+1));s+=y;
    }
    m->a=m->d=c;
    m->b=s;m->c=-s;
}

static int
q27_vertex(Q27Path *p,Q27Point pt,unsigned flags)
{
    if(p->n==M27Vertices || !q27_valid(pt.x) || !q27_valid(pt.y))return 0;
    if(!p->n || (flags&QMove)){
        p->first=p->n;
        flags|=QMove;
    }
    pt.flags=flags;
    p->v[p->n++]=pt;
    return 1;
}

static int
q27_resume(Q27Path *p)
{
    if(!p->n)return 0;
    if(p->v[p->n-1].flags&QClose)return q27_vertex(p,p->v[p->first],QMove);
    return 1;
}

static void
q27_close(Q27Path *p)
{
    if(p->n)p->v[p->n-1].flags|=QClose;
}

static int
q27_append(Q27Path *p,const Q27Path *other,const Q27Matrix *m)
{
    unsigned i;
    Q27Point v;
    if(other==p || other->n>M27Vertices-p->n)return 0;
    for(i=0;i<other->n;i++){
        v=other->v[i];
        if(!q27_vertex(p,q27_map(m,v.x,v.y),v.flags))return 0;
    }
    return 1;
}

static int
q27_rect(Q27Path *p,const Q27Matrix *m,const double *a)
{
    double x=a[0],y=a[1],r=x+a[2],b=y+a[3];
    return q27_vertex(p,q27_map(m,x,y),QMove) &&
           q27_vertex(p,q27_map(m,r,y),0) &&
           q27_vertex(p,q27_map(m,r,b),0) &&
           q27_vertex(p,q27_map(m,x,b),QClose);
}

static Q27Point
q27_mid(Q27Point a,Q27Point b)
{
    return q27_xy((a.x+b.x)*0.5,(a.y+b.y)*0.5);
}

/* Subdivide until both second differences are under 1/4 pixel. Also
 * bound recursion and vertex count for almost-degenerate curves. */
static int
q27_cubic(Q27Path *p,Q27Point a,Q27Point b,Q27Point c,Q27Point d,unsigned depth)
{
    Q27Point ab,bc,cd,l,r,mid;
    if(depth==10 || (q27_abs(a.x-2*b.x+c.x)<=0.25 && q27_abs(a.y-2*b.y+c.y)<=0.25 &&
       q27_abs(b.x-2*c.x+d.x)<=0.25 && q27_abs(b.y-2*c.y+d.y)<=0.25))
        return q27_vertex(p,d,0);
    ab=q27_mid(a,b);bc=q27_mid(b,c);cd=q27_mid(c,d);
    l=q27_mid(ab,bc);r=q27_mid(bc,cd);mid=q27_mid(l,r);
    return q27_cubic(p,a,ab,l,mid,depth+1) && q27_cubic(p,mid,r,cd,d,depth+1);
}

static int
q27_curve(Q27Path *p,const Q27Matrix *m,const double *a,int quad)
{
    Q27Point start,b,c,d;
    if(!q27_resume(p))return 0;
    start=p->v[p->n-1];
    b=q27_map(m,a[0],a[1]);
    d=q27_map(m,a[2],a[3]);
    if(quad){
        c=q27_xy((2*b.x+d.x)/3,(2*b.y+d.y)/3);
        b=q27_xy((2*b.x+start.x)/3,(2*b.y+start.y)/3);
    }else{
        c=d;
        d=q27_map(m,a[4],a[5]);
    }
    return q27_cubic(p,start,b,c,d,0);
}

static int
q27_ellipse(Q27Path *p,const Q27Matrix *m,const double *a)
{
    static const int axis[]={1,0,0,1,-1,0,0,-1,1,0};
    double x=a[0]+a[2]*0.5,y=a[1]+a[3]*0.5,k=0.5522847498307936;
    double dx,dy,ex,ey;
    Q27Point start,b,c,d;
    unsigned i;
    start=q27_map(m,x+a[2]*0.5,y);
    if(!q27_vertex(p,start,QMove))return 0;
    for(i=0;i<8;i+=2){
        dx=axis[i]*a[2]*0.5;dy=axis[i+1]*a[3]*0.5;
        ex=axis[i+2]*a[2]*0.5;ey=axis[i+3]*a[3]*0.5;
        b=q27_map(m,x+dx+k*ex,y+dy+k*ey);
        c=q27_map(m,x+ex+k*dx,y+ey+k*dy);
        d=q27_map(m,x+ex,y+ey);
        if(!q27_cubic(p,start,b,c,d,0))return 0;
        start=d;
    }
    q27_close(p);
    return 1;
}

/* A circular arc is split into at most four cubic spans. Compute the
 * tangent multiplier from the unit half angle, including full circles. */
static int
q27_arc(Q27Path *p,const Q27Matrix *m,double *v,int clockwise)
{
    Q27Matrix t=q27_identity,step=q27_identity;
    double tau=6.2831853071795864769,sweep=v[4]-v[3],radius=v[2],k;
    double dx,dy,ex,ey;
    unsigned i,n;
    Q27Point start,b,c,d;
    if(radius<0)return 0;
    if(q27_abs(sweep)>=tau)sweep=clockwise?-tau:tau;
    else if(clockwise && sweep>0)sweep-=tau;
    else if(!clockwise && sweep<0)sweep+=tau;
    n=1;
    while(q27_abs(sweep)>n*tau*0.25)n++;
    q27_rotate(&t,v[3]);
    q27_rotate(&step,sweep/n);
    k=4*step.b/(3*(1+step.a+q27_length(1+step.a,step.b)));
    /* tan(theta/4) = sin(theta)/(1 + cos(theta) + 2 cos(theta/2)). */
    dx=radius*t.a;dy=radius*t.b;
    start=q27_map(m,v[0]+dx,v[1]+dy);
    if(p->n && !q27_resume(p))return 0;
    if(!q27_vertex(p,start,p->n?0:QMove))return 0;
    for(i=0;i<n;i++){
        ex=step.a*dx-step.b*dy;ey=step.b*dx+step.a*dy;
        b=q27_map(m,v[0]+dx-k*dy,v[1]+dy+k*dx);
        c=q27_map(m,v[0]+ex+k*ey,v[1]+ey-k*ex);
        d=q27_map(m,v[0]+ex,v[1]+ey);
        if(!q27_cubic(p,start,b,c,d,0))return 0;
        start=d;dx=ex;dy=ey;
    }
    return 1;
}

static int
q27_rounded(Q27Path *p,const Q27Matrix *m,const double *v)
{
    static const int axis[]={0,-1,1,0,0,1,-1,0,0,-1};
    double rx=v[4],ry=v[5],x,y,dx,dy,ex,ey,k=0.5522847498307936;
    unsigned i;
    Q27Point start,b,c,d;
    if(rx<0 || ry<0 || v[2]<0 || v[3]<0)return 0;
    if(rx>v[2]*0.5)rx=v[2]*0.5;
    if(ry>v[3]*0.5)ry=v[3]*0.5;
    if(!rx || !ry)return q27_rect(p,m,v);
    for(i=0;i<8;i+=2){
        x=v[0]+(i<4?v[2]-rx:rx);
        y=v[1]+(i==2 || i==4?v[3]-ry:ry);
        dx=axis[i]*rx;dy=axis[i+1]*ry;
        ex=axis[i+2]*rx;ey=axis[i+3]*ry;
        start=q27_map(m,x+dx,y+dy);
        b=q27_map(m,x+dx+k*ex,y+dy+k*ey);
        c=q27_map(m,x+ex+k*dx,y+ey+k*dy);
        d=q27_map(m,x+ex,y+ey);
        if(!q27_vertex(p,start,i?0:QMove) || !q27_cubic(p,start,b,c,d,0))return 0;
    }
    q27_close(p);
    return 1;
}
