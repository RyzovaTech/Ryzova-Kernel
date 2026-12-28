/* SPDX-License-Identifier: GPL-3.0-only */
static int
q27_charge(Mac27 *q,unsigned n)
{
    if(n>M27Work-q->work)return 0;
    q->work+=n;
    return 1;
}

static void *
q27_alloc(Mac27 *q,unsigned bytes)
{
    void *data;
    if(bytes>M27Memory-q->memory || !q27_charge(q,bytes/16))return NULL;
    data=malloc(bytes);
    if(data){
        memset(data,0,bytes);
        q->memory+=bytes;
        if(q->memory>q->high)q->high=q->memory;
    }
    return data;
}

static void
q27_free(Mac27 *q,void *data,unsigned bytes)
{
    if(data){
        q->memory-=bytes;
        free(data);
    }
}

static Q27Value *
q27_new(Mac27 *q,unsigned kind,unsigned bytes)
{
    Q27Value *v;
    unsigned i;
    for(i=0;i<M27Slots;i++){
        v=&q->values[i];
        if(v->refs)continue;
        memset(v,0,sizeof *v);
        if(bytes && !(v->ptr=q27_alloc(q,bytes)))return NULL;
        v->bytes=bytes;
        v->id=M27Handle+((uint64_t)++q->serial<<8)+i;
        v->kind=kind;
        v->refs=1;
        if(++q->live>q->peak)q->peak=q->live;
        return v;
    }
    return NULL;
}

static Q27Value *
q27_get(Mac27 *q,uint64_t id,unsigned kind)
{
    unsigned i=id&255;
    Q27Value *v;
    if(i>=M27Slots)return NULL;
    v=q->values+i;
    return v->id==id && v->refs && (!kind || v->kind==kind)?v:NULL;
}

static void
q27_drop(Mac27 *q,Q27Value *v)
{
    Q27Context *c;
    Q27Surface *s=NULL;
    unsigned i;
    if(--v->refs)return;
    if(v->kind==QContext){
        c=v->ptr;
        s=&c->surface;
        for(i=0;i<=c->level;i++)q27_free(q,c->states[i].clip,s->w*s->h*2);
    }else if(v->kind==QImage)s=v->ptr;
    if(s){
        q27_free(q,s->snapshot,s->bytes);
        if(s->space){
            s->space->pins--;
            q27_drop(q,s->space);
        }
    }
    q27_free(q,v->ptr,v->bytes);
    q->live--;
}

static int
q27_release(Mac27 *q,Q27Value *v)
{
    if(v->refs<=v->pins)return 0;
    q27_drop(q,v);
    return 1;
}

static int
m27_cf(Mac27 *q,const char *name,Mac21Word *a,Mac21Word *r)
{
    Q27Value *v=q27_get(q,a[0],0);
    if(!v)return 0;
    if(!strcmp(name,"Retain")){v->refs++;*r=v->id;}
    else if(!strcmp(name,"Release"))return q27_release(q,v);
    else if(!strcmp(name,"GetRetainCount"))*r=v->refs;
    else if(!strcmp(name,"GetTypeID"))*r=64+v->kind;
    else if(!strcmp(name,"Equal"))*r=v->id==a[1];
    else return 0;
    return 1;
}

static unsigned
q27_byte(double x)
{
    return x<=0?0:x>=1?255:(unsigned)(x*255+0.5);
}

static unsigned
q27_color(const double *v,int gray)
{
    unsigned r=q27_byte(v[0]),g=gray?r:q27_byte(v[1]),b=gray?r:q27_byte(v[2]);
    return r | (g<<8) | (b<<16) | (q27_byte(v[gray?1:3])<<24);
}

/* First-fit within private guest storage. Reading the pixels back from
 * the pager on every operation preserves writes through GetData and aliases. */
static uint64_t
q27_buffer(Mac27 *q,unsigned bytes)
{
    Q27Surface *s;
    Q27Context *c;
    unsigned i;
    uint64_t at=q->base;
    for(i=0;i<M27Slots;){
        Q27Value *v=q->values+i++;
        if(!v->refs || v->kind!=QContext)continue;
        c=v->ptr;
        s=&c->surface;
        if(!s->managed || !s->address)continue;
        if(at<s->address+s->bytes && s->address<at+bytes){
            at=s->address+((s->bytes+63U)&~63U);
            i=0;
        }
    }
    return at+bytes<=q->base+M27Storage?at:0;
}

static int
q27_format(Q27Surface *s,unsigned info,unsigned channels)
{
    unsigned alpha=info&31,order=(info>>12)&7,i,b;
    if(info&~0x701fU)return 0;
    if(channels==1){
        if(alpha || order)return 0;
        s->bpp=1;
    }else{
        if((order && order!=2 && order!=4) ||
           (alpha!=1 && alpha!=2 && alpha!=5 && alpha!=6))return 0;
        s->bpp=4;
        for(i=0;i<4;i++){
            b=(i+(alpha==2 || alpha==6))%4;
            s->offset[i]=order==2?3-b:b;
        }
    }
    s->info=info;
    return 1;
}

static int
q27_context(M20Graph *g,Mac21Word *a,unsigned info,Mac21Word *r)
{
    Mac27 *q=g->posix->graphics;
    Q27Value *space=q27_get(q,a[5],QSpace),*v;
    Q27Context *c;
    Q27State *st;
    Q27Surface desc,*s;
    unsigned n;
    memset(&desc,0,sizeof desc);
    if(!space)return 0;
    if(!a[1] || !a[2] || a[1]>M27Side || a[2]>M27Side || a[3]!=8 ||
       !q27_format(&desc,info,space->info))return 1;
    desc.w=a[1];desc.h=a[2];
    if(a[4]>M27Storage/desc.h || (a[4]<desc.w*desc.bpp && (a[0] || a[4])))return 1;
    desc.stride=a[4]?(unsigned)a[4]:(desc.w*desc.bpp+63)&~63U;
    desc.bytes=desc.h*desc.stride;
    desc.address=a[0]?a[0]:q27_buffer(q,desc.bytes);
    if(!desc.address || !m22_span(g,desc.address,desc.bytes,PgR) ||
       !m22_span(g,desc.address,desc.bytes,PgW))return 1;
    desc.managed=!a[0];
    v=q27_new(q,QContext,sizeof *c);
    if(!v)return 0;
    c=v->ptr;
    s=&c->surface;
    *s=desc;
    s->space=space;space->refs++;space->pins++;
    if(s->managed){
        memset(q->row,0,sizeof q->row);
        for(n=0;n<s->bytes;n+=sizeof q->row){
            unsigned size=s->bytes-n;
            if(size>sizeof q->row)size=sizeof q->row;
            if(!m22_copy(g,s->address+n,q->row,size,PgW))return 0;
        }
    }
    st=c->states;
    st->ctm=st->textmatrix=q27_identity;
    st->fill=st->stroke=0xff000000U;
    st->alpha=255;st->width=1;st->aa=1;st->miter=10;
    *r=v->id;
    return 1;
}

static int
q27_snapshot(M20Graph *g,Q27Surface *s,Mac21Word *r)
{
    Mac27 *q=g->posix->graphics;
    Q27Value *v=q27_new(q,QImage,sizeof *s);
    Q27Surface *image;
    if(!v)return 0;
    image=v->ptr;
    *image=*s;
    image->space->refs++;image->space->pins++;
    image->snapshot=q27_alloc(q,s->bytes);
    /* A full window backing store can span many pager transfers. */
    if(image->snapshot){
        unsigned off,n;
        for(off=0;off<s->bytes;off+=n){
            n=s->bytes-off;
            if(n>PgSize)n=PgSize;
            if(!m22_copy(g,s->address+off,image->snapshot+off,n,PgR))break;
        }
        if(off==s->bytes){
            image->address=0;
            image->managed=0;
            q->images++;
            *r=v->id;
            return 1;
        }
    }
    q27_drop(q,v);
    return 0;
}

static int
q27_save(Mac27 *q,Q27Context *c,int save)
{
    Q27State *s=c->states+c->level;
    unsigned bytes=c->surface.w*c->surface.h*2;
    if(save){
        if(c->level+1==M27States)return 0;
        s[1]=s[0];
        if(s->clip){
            s[1].clip=q27_alloc(q,bytes);
            if(!s[1].clip)return 0;
            memmove(s[1].clip,s->clip,bytes);
        }
        c->level++;
        q->saves++;
    }else{
        if(!c->level)return 0;
        q27_free(q,s->clip,bytes);
        c->level--;
        q->restores++;
    }
    return 1;
}
