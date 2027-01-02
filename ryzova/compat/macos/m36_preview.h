/* SPDX-License-Identifier: GPL-3.0-only */
/* Image view transforms live here, never on the shared NSImage. The
 * viewport can be clipped or panned without cropping the exported pixels. */
static int
i36_copy_data(M20Graph *g,I36Ref *ref,unsigned turns,const char *sel,Mac21Word *a,Mac21Word *r)
{
    Mac26 *f=g->posix->foundation;
    M26Value *data;
    unsigned fmt=!strcmp(sel,"ryz_copyPNGData")?I36PNG:I36JPEG;
    if(fmt==I36JPEG && strcmp(sel,"ryz_copyJPEGDataWithQuality:"))return -1;
    *r=0;
    if(!ref || !ref->image || (fmt==I36JPEG && (a[0]<1 || a[0]>100)))return 1;
    data=m26_new(f,FData);
    if(!data)return 0;
    if(!i36_export(ref->q,ref->image,turns,fmt,fmt==I36PNG?0:(unsigned)a[0],data)){
        m26_drop(f,data);return 1;
    }
    *r=data->token;
    return 1;
}

static int
i36_image_msg(M20Graph *g,M26Value *o,const char *sel,Mac21Word *a,Mac21Word *r)
{
    I36Ref *ref=(I36Ref *)o->bytes;
    Mac27 *q=g->posix->graphics;
    Q27Value *v;
    Q27Surface *s;
    double size[2];
    *r=0;
    if(!strcmp(sel,"initWithData:") || !strcmp(sel,"initWithCGImage:size:")){
        if(ref->image || o->pinned || o->refs!=1)return 0;
        if(!strcmp(sel,"initWithData:")){
            M26Value *data=m26_get(g,a[0]);
            if(m26_as(data,FData))i36_load(q,ref,data);
        }else{
            v=q27_get(q,a[0],QImage);
            if(!v || !q27_numbers(g,0,size,2) || size[0]<0 || size[1]<0 ||
               size[0]>65536 || size[1]>65536)return 0;
            i36_attach(ref,q,v);
            ref->width=size[0];ref->height=size[1];
        }
        if(!ref->image){m26_drop(g->posix->foundation,o);return 1;}
        *r=o->token;
    }else if(!strcmp(sel,"isValid"))*r=ref->image!=NULL;
    else if(!strcmp(sel,"size")){
        if(!ref->image)return 0;
        s=ref->image->ptr;
        size[0]=ref->width?ref->width:s->w;size[1]=ref->height?ref->height:s->h;
        return a29_vectors(g,size,2);
    }else if(!strcmp(sel,"CGImageForProposedRect:context:hints:")){
        if(a[0] || a[1] || a[2])return 0;
        if(ref->image)*r=ref->image->id;
    }else return i36_copy_data(g,ref,0,sel,a,r)>0;
    return 1;
}

static void
i36_reset(I36View *t,unsigned scale)
{
    t->panx=t->pany=0;
    t->zoom=1;t->scale=scale;t->view.dirty=1;
}

static int
i36_action(I36View *t,const char *name)
{
    if(!strcmp(name,"rotateRight:"))t->turns=(t->turns+1)%4;
    else if(!strcmp(name,"rotateLeft:"))t->turns=(t->turns+3)%4;
    else if(!strcmp(name,"zoomIn:")){if(t->zoom<16)t->zoom*=2;}
    else if(!strcmp(name,"zoomOut:")){if(t->zoom>0.125)t->zoom*=0.5;}
    else if(!strcmp(name,"zoomToFit:"))i36_reset(t,3);
    else if(!strcmp(name,"actualSize:"))i36_reset(t,2);
    else return 0;
    t->view.dirty=1;
    return 1;
}

static int
i36_view_msg(M20Graph *g,I36View *t,const char *sel,Mac21Word *a,Mac21Word *r)
{
    M26Value *o=t->image;
    I36Ref *ref=o?(I36Ref *)o->bytes:NULL;
    *r=0;
    if(!strcmp(sel,"image"))*r=o?o->token:0;
    else if(!strcmp(sel,"setImage:")){
        o=m26_get(g,a[0]);
        if(a[0] && (!m26_as(o,F36Image) || !((I36Ref *)o->bytes)->image))return 0;
        u30_replace(g->posix->foundation,&t->image,o);
        t->turns=0;i36_reset(t,t->scale);
    }else if(!strcmp(sel,"imageScaling"))*r=t->scale;
    else if(!strcmp(sel,"setImageScaling:")){
        if(a[0]>3)return 0;
        i36_reset(t,(unsigned)a[0]);
    }else if(!strcmp(sel,"ryz_copyPixelSize")){
        Q27Surface *s;
        char text[32];
        unsigned w,h;
        if(!ref)return 1;
        s=ref->image->ptr;
        w=t->turns%2?s->h:s->w;h=t->turns%2?s->w:s->h;
#ifdef CW_PLAN9
        snprint(text,sizeof text,"%ud x %ud px",w,h);
#else
        snprintf(text,sizeof text,"%u x %u px",w,h);
#endif
        return m26_result(g->posix->foundation,m26_blob(g->posix->foundation,FString,
                          (const unsigned char *)text,strlen(text)),r,0);
    }else if(!strcmp(sel,"ryz_takeExportFormat")){
        *r=t->exportFormat;t->exportFormat=0;
    }else if(!strcmp(sel,"ryz_quarterTurns"))*r=t->turns;
    else if(!strcmp(sel,"ryz_zoom"))return t28_fp(g,t->zoom);
    else if(!strcmp(sel,"ryz_format"))*r=ref?ref->format:0;
    else if(!i36_action(t,sel))return i36_copy_data(g,ref,t->turns,sel,a,r);
    return 1;
}

static int
i36_mouse(I36View *t,U30Event *e)
{
    if(e->type!=U30Down){
        t->panx+=e->x-t->dragx;t->pany-=e->y-t->dragy;
        t->view.dirty=1;
    }
    t->dragx=e->x;t->dragy=e->y;
    return 1;
}

static double
i36_pan(double x,double room)
{
    if(room<0)return 0;
    return x< -room?-room:x>room?room:x;
}

static int
i36_paint(Mac30 *ui,I36View *t,A29Style *style,unsigned w,unsigned h)
{
    Mac27 *q=ui->ca->q;
    Q27Value *snapshot;
    Q27Surface *s,*dst;
    unsigned x,y,c[4],k,bg,sw,sh;
    unsigned char *d;
    double sx,sy,left,top,u,v;
    if(!t->image){a29_image(ui->ca,style,NULL);return 1;}
    s=((I36Ref *)t->image->bytes)->image->ptr;
    sw=t->turns%2?s->h:s->w;sh=t->turns%2?s->w:s->h;
    sx=(double)w/sw;sy=(double)h/sh;
    if(t->scale==2)sx=sy=1;
    else if(t->scale!=1){
        sx=sy=sx<sy?sx:sy;
        if(!t->scale && sx>1)sx=sy=1;
    }
    sx*=t->zoom;sy*=t->zoom;
    t->panx=i36_pan(t->panx,(sx*sw-w)/2);
    t->pany=i36_pan(t->pany,(sy*sh-h)/2);
    left=(w-sw*sx)/2+t->panx;
    top=(h-sh*sy)/2+t->pany;
    snapshot=i36_surface(q,w,h);
    if(!snapshot)return 0;
    dst=snapshot->ptr;
    d=dst->snapshot;
    for(y=0;y<h;y++)for(x=0;x<w;x++,d+=4){
        u=(x+0.5-left)/sx;v=(y+0.5-top)/sy;
        if(u<0 || u>=sw || v<0 || v>=sh)continue;
        i36_sample(s,t->turns,(unsigned)u,(unsigned)v,c);
        bg=((x/10+y/10)&1)?198:236;
        for(k=0;k<3;k++)d[k]=c[k]+q27_mul(255-c[3],bg);
        d[3]=255;
    }
    a29_image(ui->ca,style,snapshot);
    q27_drop(q,snapshot);
    return 1;
}
