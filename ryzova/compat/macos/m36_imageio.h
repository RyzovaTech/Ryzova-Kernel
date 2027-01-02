/* SPDX-License-Identifier: GPL-3.0-only */
/* ImageIO uses Foundation identities with protected CoreGraphics edges.
 * Source and destination are deliberately single-frame. */
#include "m36_pixels.h"
#define M36Base (M27Base+3072)
enum { M36IO=M30Kit+1 };
typedef struct I36Ref I36Ref;
struct I36Ref { Mac27 *q; Q27Value *image; unsigned format,done; double width,height; };
static const char *m36_names[]={
    "SourceCreateWithData","SourceCreateWithDataProvider","SourceGetCount","SourceGetType",
    "SourceCreateImageAtIndex","SourceCreateThumbnailAtIndex","DestinationCreateWithData",
    "DestinationAddImage","DestinationFinalize","SourceGetStatus","SourceGetStatusAtIndex"
};

static int
m36_framework(const char *s)
{
    return !strcmp(s,"/System/Library/Frameworks/ImageIO.framework/ImageIO") ||
        !strcmp(s,"/System/Library/Frameworks/ImageIO.framework/Versions/A/ImageIO");
}

static uint64_t
m36_bind(Mac22 *p,const char *s)
{
    unsigned i;
    if(!p || !p->options.graphics || strncmp(s,"_CGImage",8))return 0;
    for(i=0;i<sizeof m36_names/sizeof m36_names[0];i++){
        if(strcmp(s+8,m36_names[i]))continue;
        p->image_imports|=1U<<i;
        return M36Base+16*i;
    }
    return 0;
}

static Q27Value *
i36_surface(Mac27 *q,unsigned w,unsigned h)
{
    Q27Surface *s;
    Q27Value *v;
    if(!i36_size(w,h) || !q27_charge(q,w*h))return NULL;
    v=q27_new(q,QImage,sizeof *s);
    if(!v)return NULL;
    s=v->ptr;
    s->w=w;s->h=h;s->stride=w*4;s->bytes=s->stride*h;
    q27_format(s,0x4001,3);
    s->space=q27_new(q,QSpace,0);
    if(s->space){
        s->space->info=3;s->space->pins++;
        s->snapshot=q27_alloc(q,s->bytes);
    }
    if(!s->snapshot){q27_drop(q,v);return NULL;}
    q->images++;
    return v;
}

static void
i36_attach(I36Ref *ref,Mac27 *q,Q27Value *v)
{
    if(v){v->refs++;v->pins++;}
    if(ref->image){
        ref->image->pins--;
        q27_drop(ref->q,ref->image);
    }
    ref->image=v;ref->q=q;
}

static void
i36_dispose(M26Value *o)
{
    if(o->kind==F36Image || o->kind==F36Source || o->kind==F36Dest)
        i36_attach((I36Ref *)o->bytes,NULL,NULL);
}

static void
i36_finish(Mac22 *p)
{
    unsigned i;
    for(i=0;i<M26Values;i++)
        if(p->foundation->obj[i].refs)i36_dispose(p->foundation->obj+i);
}

static M26Value *
i36_object(Mac26 *f,unsigned kind)
{
    M26Value *o=m26_new(f,FObject);
    if(!o)return NULL;
    o->bytes=malloc(sizeof(I36Ref));
    if(!o->bytes){m26_drop(f,o);return NULL;}
    memset(o->bytes,0,sizeof(I36Ref));
    o->kind=kind;
    return o;
}

static int
i36_load(Mac27 *q,I36Ref *ref,M26Value *data)
{
    I36Pixels im;
    Q27Value *v;
    unsigned i,k,n;
    unsigned char *d;
    if(!data || (data->kind!=FData && data->kind!=F28Provider))return 0;
    n=data->kind==FData?data->count:(unsigned)data->number;
    /* Reserve a decode even for a malformed stream that fails at its end. */
    if(!q27_charge(q,I36Side*I36Side+n) || !i36_decode(&im,data->bytes,n))return 0;
    v=i36_surface(q,im.w,im.h);
    if(v){
        d=((Q27Surface *)v->ptr)->snapshot;
        for(i=0;i<4*im.w*im.h;i+=4){
            d[i+3]=im.rgba[i+3];
            for(k=0;k<3;k++)d[i+k]=q27_mul(im.rgba[i+k],d[i+3]);
        }
        i36_attach(ref,q,v);
        ref->format=im.format;
        q27_drop(q,v);
    }
    free(im.rgba);
    return v!=NULL;
}

static void
i36_sample(Q27Surface *s,unsigned turns,unsigned x,unsigned y,unsigned *color)
{
    unsigned u=x,v=y;
    if(turns==1){u=y;v=s->h-1-x;}
    if(turns==2){u=s->w-1-x;v=s->h-1-y;}
    if(turns==3){u=s->w-1-y;v=x;}
    q27_read(s,s->snapshot+s->stride*v+u*s->bpp,color);
}

static Q27Value *
i36_thumb(Mac27 *q,Q27Surface *s)
{
    unsigned side=s->w>s->h?s->w:s->h,w=s->w,h=s->h,x,y,c[4];
    Q27Value *v;
    Q27Surface *t;
    if(side>128){w=(128*w+side-1)/side;h=(128*h+side-1)/side;}
    v=i36_surface(q,w,h);
    if(!v)return NULL;
    t=v->ptr;
    for(y=0;y<h;y++)for(x=0;x<w;x++){
        i36_sample(s,0,x*s->w/w,y*s->h/h,c);
        q27_write(t,t->snapshot+4*(y*w+x),c);
    }
    return v;
}

static int
i36_export(Mac27 *q,Q27Value *v,unsigned turns,unsigned format,unsigned quality,M26Value *data)
{
    Q27Surface *s=v->ptr;
    I36Pixels im;
    unsigned x,y,k,c[4],n;
    unsigned char *d,*out;
    int ok=0;
    im.w=turns%2?s->h:s->w;im.h=turns%2?s->w:s->h;
    if(!q27_charge(q,im.w*im.h*4))return 0;
    d=im.rgba=q27_alloc(q,4*im.w*im.h);
    if(!d)return 0;
    for(y=0;y<im.h;y++)for(x=0;x<im.w;x++,d+=4){
        i36_sample(s,turns,x,y,c);
        d[3]=c[3];
        for(k=0;k<3;k++)d[k]=c[3]?(255*c[k]+c[3]/2)/c[3]:0;
    }
    out=malloc(M26Bytes);
    if(out){
        n=i36_encode(&im,format,quality,out,M26Bytes-1);
        if(n)ok=m26_bytes(data,out,n);
        free(out);
    }
    q27_free(q,im.rgba,4*im.w*im.h);
    return ok;
}

static int
i36_call(M20Graph *g,unsigned op,Mac21Word *a,Mac21Word *r)
{
    Mac26 *f=g->posix->foundation;
    Mac27 *q=g->posix->graphics;
    M26Value *o=m26_get(g,a[0]),*v,*obj;
    I36Ref *ref;
    Q27Value *image;
    const char *uti;
    unsigned fmt;
    if(op<=1){
        if(!m26_as(o,op?F28Provider:FData) || a[1])return 1;
        obj=i36_object(f,F36Source);
        if(!obj)return 0;
        ref=(I36Ref *)obj->bytes;
        if(!i36_load(q,ref,o)){m26_drop(f,obj);return 1;}
        uti=ref->format==I36PNG?"public.png":"public.jpeg";
        v=m26_blob(f,FString,(const unsigned char *)uti,strlen(uti));
        if(!v){m26_drop(f,obj);return 0;}
        obj->values[0]=v;obj->count=1;v->pinned++;
        *r=obj->token;
        return 1;
    }
    if(op==6){
        v=m26_get(g,a[1]);
        if(!o || o->cls!=FMutableData || !m26_as(v,FString) || a[2]!=1 || a[3])return 1;
        fmt=!strcmp((char *)v->bytes,"public.png")?I36PNG:
            !strcmp((char *)v->bytes,"public.jpeg")?I36JPEG:0;
        if(!fmt)return 1;
        obj=i36_object(f,F36Dest);
        if(!obj)return 0;
        ((I36Ref *)obj->bytes)->format=fmt;
        obj->values[0]=o;obj->count=1;m26_hold(o);o->pinned++;
        *r=obj->token;
        return 1;
    }
    if(op==7 || op==8){
        if(!m26_as(o,F36Dest))return 0;
        ref=(I36Ref *)o->bytes;
        if(ref->done)return 1;
        if(op==7){
            image=q27_get(q,a[1],QImage);
            if(a[2] || ref->image || !image)return 0;
            i36_attach(ref,q,image);
        }else if(ref->image){
            *r=i36_export(q,ref->image,0,ref->format,85,o->values[0]);
            ref->done=1;
            i36_attach(ref,NULL,NULL);
        }
        return 1;
    }
    if(!m26_as(o,F36Source))return 0;
    ref=(I36Ref *)o->bytes;
    if(op==2)*r=1;
    else if(op==3)*r=o->values[0]->token;
    else if(op==4 || op==5){
        if(a[1] || a[2])return 1;
        image=ref->image;
        if(op==5)image=i36_thumb(q,image->ptr);
        else image->refs++;
        if(image)*r=image->id;
    }else if(op==10 && a[1])*r=(Mac21Word)-17012;
    return 1;
}

static int
m36_invoke(M20Graph *g,uint64_t pc,Mac21Word *a,Mac21Word *r)
{
    Mac22 *p=g->posix;
    unsigned i;
    if(pc%16 || pc-M36Base>=16*(sizeof m36_names/sizeof m36_names[0]))return 0;
    i=(unsigned)((pc-M36Base)/16);
    if(!(p->image_imports&(1U<<i)))return 0;
    if(p->calls>=M22CallLimit){g->error="posix-budget";return 0;}
    p->calls++;*r=0;
    if(!i36_call(g,i,a,r)){
        if(!g->error)g->error="imageio-service";
        return 0;
    }
    return Mac21Return;
}
