/* SPDX-License-Identifier: GPL-3.0-only */
/* The clock is virtual. Dispatch and an explicit frame time both advance
 * it. Reading a layer never advances time. */
static const A29Curve a29_curves[]={
    {0,0,1,1},{0.42,0,1,1},{0,0,0.58,1},{0.42,0,0.58,1},{0.25,0.1,0.25,1}
};
static const char *a29_props[]={
    "position.x","position.y","zPosition","opacity","bounds.size.width",
    "bounds.size.height","cornerRadius","borderWidth","transform.scale",
    "transform.rotation","shadowOpacity"
};

static double
a29_now(M20Graph *g)
{
    Mac22 *p=g->posix;
    double d=(double)(p->dispatch->now-1)/1000000000.0;
    return d>p->animation->clock?d:p->animation->clock;
}

static int
a29_charge(Mac29 *ca,unsigned n)
{
    if(n>M29Work-ca->work)return 0;
    ca->work+=n;
    return 1;
}

static int
a29_float(M20Graph *g,unsigned i,double *out)
{
    unsigned bits=(unsigned)g->io.vector_args[i];
    float x;
    if(((bits>>23)&255)==255)return 0;
    memmove(&x,&bits,4);
    *out=x;
    return q27_valid(*out);
}

static int
a29_single(M20Graph *g,double value)
{
    float x=(float)value;
    g->io.fp0=0;
    memmove(&g->io.fp0,&x,4);
    g->io.fpresult=1;
    return 1;
}

static const char *
a29_string(M20Graph *g,uint64_t id)
{
    M26Value *o=m26_get(g,id);
    return m26_as(o,FString)?(const char *)o->bytes:NULL;
}

static int
a29_number(M26Value *o,double *value)
{
    if(!o)return 0;
    if(o->kind==F29Number)*value=*(double *)o->bytes;
    else if(o->kind==FNumber || o->kind==FBoolean){
        if(o->number<=1048576)*value=(double)o->number;
        else if(o->number>=UINT64_MAX-1048575)*value=-(double)(UINT64_MAX-o->number+1);
        else return 0;
    }else return 0;
    return 1;
}

static unsigned
a29_property(const char *key)
{
    unsigned i;
    if(!key)return A29Props;
    if(!strcmp(key,"transform.rotation.z"))return A29Rotation;
    for(i=0;i<A29Props;i++)if(!strcmp(a29_props[i],key))break;
    return i;
}

static double
a29_cubic(double t,double a,double b)
{
    double u=1-t;
    return t*(3*u*(u*a+t*b)+t*t);
}

/* Invert x, then evaluate y. Bisection stays well defined even for
 * endpoint tangents with zero horizontal speed. */
static double
a29_ease(const A29Curve *c,double x)
{
    unsigned i;
    double lo=0,hi=1,t;
    if(x<=0)return 0;
    if(x>=1)return 1;
    if(c->x1==c->y1 && c->x2==c->y2)return x;
    for(i=0;i<28;i++){
        t=(lo+hi)/2;
        if(a29_cubic(t,c->x1,c->x2)<x)lo=t;
        else hi=t;
    }
    return a29_cubic((lo+hi)/2,c->y1,c->y2);
}

static void
a29_defaults(A29Spec *s)
{
    memset(s,0,sizeof *s);
    s->prop=A29Props;
    s->speed=1;
    s->curve=a29_curves[0];
}

static int
a29_track_set(M20Graph *g,A29Spec *s,int frames,const char *sel,uint64_t arg)
{
    M26Value *v;
    const char *key;
    double x;
    unsigned i;
    if(!strcmp(sel,"setKeyPath:")){
        s->prop=a29_property(a29_string(g,arg));
        return s->prop<A29Props;
    }
    if(!strcmp(sel,"setTimingFunction:")){
        v=m26_get(g,arg);
        if(!m26_as(v,F29Timing))return 0;
        s->curve=*(A29Curve *)v->bytes;
        s->custom=1;
        return 1;
    }
    if(!strcmp(sel,"setAutoreverses:")){s->reverse=(arg&255)!=0;return 1;}
    if(!strcmp(sel,"setRemovedOnCompletion:")){s->keep=!(arg&255);return 1;}
    if(!strcmp(sel,"setFillMode:")){
        key=a29_string(g,arg);
        if(!key)return 0;
        if(!strcmp(key,"removed"))s->fill=0;
        else if(!strcmp(key,"forwards"))s->fill=A29After;
        else if(!strcmp(key,"backwards"))s->fill=A29Before;
        else if(!strcmp(key,"both"))s->fill=A29Before|A29After;
        else return 0;
        return 1;
    }
    if(!strcmp(sel,"setSpeed:") || !strcmp(sel,"setRepeatCount:")){
        if(!a29_float(g,0,&x) || x<0 || x>65536)return 0;
        if(sel[3]=='S')s->speed=x;
        else s->repeat=x;
        return 1;
    }
    if(!strcmp(sel,"setDuration:") || !strcmp(sel,"setBeginTime:") || !strcmp(sel,"setTimeOffset:")){
        if(!q27_numbers(g,0,&x,1))return 0;
        if(sel[3]=='D'){
            if(x<0 || (x>0 && x<0.000001))return 0;
            s->duration=x;
        }else if(sel[3]=='B')s->begin=x;
        else s->offset=x;
        return 1;
    }
    if(frames){
        if(!strcmp(sel,"setCalculationMode:")){
            key=a29_string(g,arg);
            if(!key || (strcmp(key,"linear") && strcmp(key,"discrete")))return 0;
            s->discrete=!strcmp(key,"discrete");
            return 1;
        }
        if(strcmp(sel,"setValues:") && strcmp(sel,"setKeyTimes:"))return 0;
        v=m26_get(g,arg);
        if(!m26_as(v,FArray) || v->count<2 || v->count>M29Stops)return 0;
        for(i=0;i<v->count;i++){
            if(!a29_number(v->values[i],&x))return 0;
            if(sel[3]=='V')s->value[i]=x;
            else{
                if(x<0 || x>1 || (i && x<=s->at[i-1]))return 0;
                s->at[i]=x;
            }
        }
        if(sel[3]=='V')s->values=v->count;
        else s->times=v->count;
        return 1;
    }
    if(!a29_number(m26_get(g,arg),&x))return 0;
    if(!strcmp(sel,"setFromValue:")){s->from=x;s->has|=1;}
    else if(!strcmp(sel,"setToValue:")){s->to=x;s->has|=2;}
    else if(!strcmp(sel,"setByValue:")){s->by=x;s->has|=4;}
    else return 0;
    return 1;
}

static double
a29_time(A29Layer *l,double parent)
{
    return (parent-l->begin)*l->speed+l->offset;
}

static double
a29_local(M26Value *o,double now)
{
    A29Layer *l=(A29Layer *)o->bytes;
    return a29_time(l,l->parent?a29_local(l->parent,now):now);
}

static double
a29_cycles(A29Spec *s)
{
    return (s->repeat?s->repeat:1)*(s->reverse?2:1);
}

static double
a29_elapsed(A29Spec *s,double now)
{
    return (now-s->begin)*s->speed+s->offset;
}

static int
a29_sample(A29Spec *s,double now,double *out)
{
    unsigned i,whole;
    double t=a29_elapsed(s,now),cycles=a29_cycles(s),x;
    if(t<0){
        if(!(s->fill&A29Before))return 0;
        t=0;
    }else if(t>=s->duration*cycles){
        if(!s->keep || !(s->fill&A29After))return 0;
        t=cycles;
    }else t/=s->duration;
    whole=(unsigned)t;
    x=t-whole;
    if(t==cycles && x==0 && whole){whole--;x=1;}
    if(s->reverse && (whole&1))x=1-x;
    x=a29_ease(&s->curve,x);
    if(!s->values)*out=s->from+(s->to-s->from)*x;
    else if(x<=0)*out=s->value[0];
    else if(x>=1)*out=s->value[s->values-1];
    else{
        for(i=1;i<s->values-1 && s->at[i]<=x;i++)
            ;
        t=s->discrete?0:(x-s->at[i-1])/(s->at[i]-s->at[i-1]);
        *out=s->value[i-1]+t*(s->value[i]-s->value[i-1]);
    }
    return 1;
}

static double
a29_limit(unsigned prop,double x)
{
    if(prop==A29Opacity || prop==A29Shadow)return x<0?0:x>1?1:x;
    if(prop>=A29Width && prop<=A29Border && x<0)return 0;
    return x;
}

static int
a29_style(Mac29 *ca,A29Layer *l,A29Style *out,double now,int animated)
{
    unsigned i,p;
    double x;
    *out=l->style;
    if(animated)for(i=0;i<l->tracks;i++){
        ca->samples++;
        p=l->track[i].prop;
        if(a29_sample(l->track+i,now,&x)){
            if(!q27_valid(x))return 0;
            out->v[p]=a29_limit(p,x);
        }
    }
    return 1;
}

static void
a29_remove(A29Layer *l,const char *key,double now)
{
    unsigned i,j;
    A29Spec *s;
    for(i=j=0;i<l->tracks;i++){
        s=l->track+i;
        if((key && !strcmp(s->key,key)) || (!s->keep && a29_elapsed(s,now)>=s->duration*a29_cycles(s)))continue;
        if(i!=j)l->track[j]=*s;
        j++;
    }
    l->tracks=j;
}

/* The installed track is a value copy. Subsequent edits to the originating
 * CAAnimation or its NSNumber arrays cannot alter a running animation. */
static int
a29_install(M20Graph *g,M26Value *o,A29Spec *s,const char *key,int frames)
{
    Mac29 *ca=g->posix->animation;
    A29Layer *l=(A29Layer *)o->bytes;
    A29Frame *tx=ca->stack+ca->depth;
    A29Spec *tracks;
    unsigned i,n;
    double now=a29_local(o,a29_now(g)),model;
    if(s->prop>=A29Props || !key || !*key || strlen(key)>=sizeof s->key)return 0;
    if(frames){
        if(s->values<2 || (s->times && (s->times!=s->values || s->at[0]!=0 ||
           s->at[s->values-1]!=1)))return 0;
        if(!s->times)for(i=0;i<s->values;i++)s->at[i]=(double)i/(s->values-1);
    }else{
        if(!s->has || s->has==7)return 0;
        model=l->style.v[s->prop];
        if(!(s->has&1))s->from=s->has==6?s->to-s->by:model;
        if(!(s->has&2))s->to=(s->has&4)?s->from+s->by:model;
    }
    if(!s->begin)s->begin=now;
    if(!s->duration)s->duration=tx->duration;
    if(!s->custom)s->curve=tx->curve;
    memmove(s->key,key,strlen(key)+1);
    a29_remove(l,key,now);
    if(!s->duration)return 1;
    if(l->tracks==M29Tracks)return 0;
    /* Static layers need no animation storage. Reserve only the active
     * layer's tracks, never more than M29Tracks even on a busy tree. */
    if(l->tracks==l->capacity){
        n=l->capacity?2*l->capacity:2;
        if(n>M29Tracks)n=M29Tracks;
        if(!a29_charge(ca,n*sizeof *tracks/8))return 0;
        tracks=malloc(n*sizeof *tracks);
        if(!tracks)return 0;
        if(l->track){
            memmove(tracks,l->track,l->tracks*sizeof *tracks);
            free(l->track);
        }
        l->track=tracks;
        l->capacity=n;
    }
    l->track[l->tracks++]=*s;
    ca->tracks++;
    return 1;
}

static int
a29_change(M20Graph *g,M26Value *o,unsigned prop,double value)
{
    Mac29 *ca=g->posix->animation;
    A29Layer *l=(A29Layer *)o->bytes;
    A29Style prior;
    A29Spec spec;
    double now;
    if(!q27_valid(value))return 0;
    value=a29_limit(prop,value);
    if(ca->depth && !ca->stack[ca->depth].disabled && value!=l->style.v[prop]){
        now=a29_local(o,a29_now(g));
        if(!a29_style(ca,l,&prior,now,1))return 0;
        a29_defaults(&spec);
        spec.has=3;spec.prop=prop;
        spec.from=prior.v[prop];spec.to=value;
        if(!a29_install(g,o,&spec,a29_props[prop],0))return 0;
    }
    l->style.v[prop]=value;
    return 1;
}

static int
a29_transaction(M20Graph *g,const char *sel,uint64_t arg,Mac21Word *r)
{
    Mac29 *ca=g->posix->animation;
    A29Frame *f=ca->stack+ca->depth;
    M26Value *v;
    double duration;
    if(!strcmp(sel,"begin")){
        if(ca->depth==M29Depth)return 0;
        ca->stack[++ca->depth]=*f;
    }else if(!strcmp(sel,"commit")){
        if(!ca->depth)return 0;
        ca->depth--;
        ca->commits++;
    }else if(!strcmp(sel,"flush"))return !ca->depth;
    else if(!strcmp(sel,"setDisableActions:"))f->disabled=(arg&255)!=0;
    else if(!strcmp(sel,"disableActions"))*r=f->disabled;
    else if(!strcmp(sel,"setAnimationDuration:")){
        if(!q27_numbers(g,0,&duration,1) || duration<0 || (duration && duration<0.000001))return 0;
        f->duration=duration;
    }else if(!strcmp(sel,"animationDuration"))return t28_fp(g,f->duration);
    else if(!strcmp(sel,"setAnimationTimingFunction:")){
        v=m26_get(g,arg);
        if(!m26_as(v,F29Timing))return 0;
        f->curve=*(A29Curve *)v->bytes;
    }else return 0;
    return 1;
}
