/* SPDX-License-Identifier: GPL-3.0-only */
/* Scalar CGFloat arguments use D0..D5 or XMM0..XMM5. ARM64 passes a
 * homogeneous CGRect in four D registers, AMD64 passes it on the stack.
 * A six-double CGAffineTransform is indirect on ARM64. */
static int
q27_number(uint64_t bits,double *value)
{
    if(((bits>>52)&2047)==2047)return 0;
    memmove(value,&bits,8);
    return q27_valid(*value);
}

static int
q27_numbers(M20Graph *g,uint64_t ptr,double *values,unsigned count)
{
    unsigned char buf[48];
    unsigned i;
    if(count>6 || (ptr && !m22_copy(g,ptr,buf,count*8,PgR)))return 0;
    for(i=0;i<count;i++)
        if(!q27_number(ptr?dm64(buf+8*i):g->io.vector_args[i],values+i))return 0;
    return 1;
}

static int
q27_box(M20Graph *g,double *v)
{
    return q27_numbers(g,g->page==16384?0:g->io.sp+8,v,4);
}

static int
q27_matrix(M20Graph *g,uint64_t addr,Q27Matrix *m)
{
    double v[6];
    if(!addr || !q27_numbers(g,addr,v,6))return 0;
    m->a=v[0];m->b=v[1];m->c=v[2];m->d=v[3];m->tx=v[4];m->ty=v[5];
    return 1;
}

static int
q27_copy_path(Mac27 *q,Q27Path *path,int writable,Mac21Word *r)
{
    Q27Value *v=q27_new(q,QPath,sizeof *path);
    if(!v)return 0;
    if(path)memmove(v->ptr,path,sizeof *path);
    v->info=writable;
    *r=v->id;
    return 1;
}

static int
q27_transform_copy(Mac27 *q,Q27Path *path,const Q27Matrix *m,int writable,Mac21Word *r)
{
    q->temp.n=0;
    return q27_append(&q->temp,path,m) && q27_copy_path(q,&q->temp,writable,r);
}

static int
q27_many(M20Graph *g,Q27Path *p,const Q27Matrix *m,uint64_t addr,uint64_t count,int lines)
{
    double v[4];
    unsigned i,n=lines?2:4;
    if(count>(M27Vertices-p->n)/(lines?1:4) || (count && !addr) ||
       !m22_span(g,addr,count*8*n,PgR))return 0;
    for(i=0;i<count;i++){
        if(!q27_numbers(g,addr+8*i*n,v,n))return 0;
        if(lines){
            if(!q27_vertex(p,q27_map(m,v[0],v[1]),!i || (lines==2 && !(i&1))?QMove:0))return 0;
        }else if(!q27_rect(p,m,v))return 0;
    }
    return 1;
}

static int
q27_build(M20Graph *g,Q27Path *path,const char *op,const Q27Matrix *m,Mac21Word *args)
{
    Mac27 *q=g->posix->graphics;
    Q27Value *v;
    double a[6];
    int move=!strcmp(op,"MoveToPoint"),quad;
    if(move || !strcmp(op,"AddLineToPoint")){
        if(!q27_numbers(g,0,a,2) || (!move && !q27_resume(path)))return 0;
        return q27_vertex(path,q27_map(m,a[0],a[1]),move?QMove:0);
    }
    if(!strcmp(op,"ClosePath") || !strcmp(op,"CloseSubpath")){
        q27_close(path);
        return 1;
    }
    if(!strcmp(op,"AddPath")){
        v=q27_get(q,args[0],QPath);
        return v && q27_append(path,v->ptr,m);
    }
    if(!strcmp(op,"AddRects") || !strcmp(op,"AddLines"))
        return q27_many(g,path,m,args[0],args[1],op[3]=='L');
    if(!strcmp(op,"AddArc")){
        q->curves++;
        return q27_numbers(g,0,a,5) && q27_arc(path,m,a,(args[0]&255)!=0);
    }
    if(!strcmp(op,"AddRoundedRect")){
        unsigned first=g->page==16384?4:0;
        return q27_box(g,a) && q27_number(g->io.vector_args[first],a+4) &&
               q27_number(g->io.vector_args[first+1],a+5) && q27_rounded(path,m,a);
    }
    if(!strcmp(op,"AddRect"))return q27_box(g,a) && q27_rect(path,m,a);
    if(!strcmp(op,"AddEllipseInRect"))return q27_box(g,a) && q27_ellipse(path,m,a);
    quad=!strcmp(op,"AddQuadCurveToPoint");
    if(quad || !strcmp(op,"AddCurveToPoint")){
        q->curves++;
        return q27_numbers(g,0,a,quad?4:6) && q27_curve(path,m,a,quad);
    }
    return 0;
}

static int
q27_property(Q27Surface *s,const char *op,Mac21Word *r)
{
    if(!strcmp(op,"GetWidth"))*r=s->w;
    else if(!strcmp(op,"GetHeight"))*r=s->h;
    else if(!strcmp(op,"GetBytesPerRow"))*r=s->stride;
    else if(!strcmp(op,"GetBitsPerPixel"))*r=s->bpp*8;
    else if(!strcmp(op,"GetBitsPerComponent"))*r=8;
    else if(!strcmp(op,"GetBitmapInfo"))*r=s->info;
    else if(!strcmp(op,"GetAlphaInfo"))*r=s->info&31;
    else if(!strcmp(op,"GetColorSpace"))*r=s->space->id;
    else if(!strcmp(op,"GetData"))*r=s->address;
    else return 0;
    return 1;
}

static int
q27_state(M20Graph *g,Q27State *s,const char *op,uint64_t arg)
{
    Q27Matrix m=q27_identity;
    Q27Value *color;
    double a[4];
    unsigned *target=strstr(op,"StrokeColor")?&s->stroke:&s->fill;
    int gray;
    if(!strcmp(op,"SetShouldAntialias"))s->aa=(arg&255)!=0;
    else if(!strcmp(op,"SetInterpolationQuality") && (unsigned)arg<=4)s->interpolation=arg;
    else if(!strcmp(op,"SetBlendMode")){
        if((unsigned)arg>11 && ((unsigned)arg<16 || (unsigned)arg>27 || (unsigned)arg==26))return 0;
        s->blend=arg;
    }else if(!strcmp(op,"SetLineCap") && (unsigned)arg<=2)s->cap=arg;
    else if(!strcmp(op,"SetLineJoin") && (unsigned)arg<=2)s->join=arg;
    else if(!strcmp(op,"SetFillColorWithColor") || !strcmp(op,"SetStrokeColorWithColor")){
        color=q27_get(g->posix->graphics,arg,QColor);
        if(!color)return 0;
        *target=color->info;
    }else if(!strncmp(op,"SetRGB",6) || !strncmp(op,"SetGray",7)){
        gray=op[3]=='G';
        if(!q27_numbers(g,0,a,gray?2:4))return 0;
        *target=q27_color(a,gray);
    }else if(!strcmp(op,"ConcatCTM")){
        if(!q27_matrix(g,g->page==16384?arg:g->io.sp+8,&m))return 0;
        return q27_concat(&s->ctm,&m);
    }else if(!strcmp(op,"TranslateCTM") || !strcmp(op,"ScaleCTM")){
        if(!q27_numbers(g,0,a,2))return 0;
        if(op[0]=='T'){m.tx=a[0];m.ty=a[1];}
        else{m.a=a[0];m.d=a[1];}
        return q27_concat(&s->ctm,&m);
    }else{
        if(!q27_numbers(g,0,a,1))return 0;
        if(!strcmp(op,"RotateCTM")){
            q27_rotate(&m,a[0]);
            return q27_concat(&s->ctm,&m);
        }
        if(!strcmp(op,"SetLineWidth") && a[0]>=0)s->width=a[0];
        else if(!strcmp(op,"SetMiterLimit") && a[0]>=1)s->miter=a[0];
        else if(!strcmp(op,"SetAlpha"))s->alpha=q27_byte(a[0]);
        else return 0;
    }
    return 1;
}

static int
q27_make_gradient(M20Graph *g,Mac21Word *a,Mac21Word *r)
{
    Mac27 *q=g->posix->graphics;
    Q27Value *space=q27_get(q,a[0],QSpace),*v;
    Q27Gradient *grad;
    unsigned i,n;
    double values[4];
    if(!space || !a[1] || a[3]<2 || a[3]>M27Stops)return 0;
    n=space->info+1;
    if(!m22_span(g,a[1],8*n*a[3],PgR) || (a[2] && !m22_span(g,a[2],8*a[3],PgR)))return 0;
    v=q27_new(q,QGradient,sizeof *grad);
    if(!v)return 0;
    grad=v->ptr;
    grad->count=a[3];
    for(i=0;i<grad->count;i++){
        if(!q27_numbers(g,a[1]+8*n*i,values,n))return 0;
        grad->color[i]=q27_color(values,n==2);
        if(a[2]){
            if(!q27_numbers(g,a[2]+8*i,&grad->at[i],1) || grad->at[i]<0 || grad->at[i]>1 ||
               (i && grad->at[i]<grad->at[i-1]))return 0;
        }else grad->at[i]=(double)i/(grad->count-1);
    }
    *r=v->id;
    return 1;
}

static int
q27_paint(M20Graph *g,Q27Context *c,Mac21Word *a,unsigned mode)
{
    Mac27 *q=g->posix->graphics;
    Q27State *s=c->states+c->level;
    Q27Value *v=q27_get(q,a[1],mode==QBlit?QImage:QGradient);
    Q27Paint paint;
    double *r=paint.rect,box[4],norm,stops[6];
    if(!v)return 0;
    memset(&paint,0,sizeof paint);
    if(!q27_inverse(&s->ctm,&paint.inv))return 1;
    q->temp.n=0;
    if(mode==QBlit){
        paint.image=v->ptr;
        if(!q27_box(g,r) || !q27_rect(&q->temp,&s->ctm,r))return 0;
        if(q27_abs(r[2])<1e-10 || q27_abs(r[3])<1e-10)return 1;
        q->blits++;
    }else{
        paint.gradient=v->ptr;
        paint.flags=a[2];
        if(paint.flags&~3U)return 0;
        if(mode==QRadial){
            if(!q27_numbers(g,0,stops,6) || stops[2]<0 || stops[5]<0)return 0;
            r[0]=stops[0];r[1]=stops[1];r[2]=stops[3];r[3]=stops[4];
            paint.radius=stops[2];
            paint.dr=stops[5]-stops[2];
            paint.radial=1;
        }else if(!q27_numbers(g,0,r,4))return 0;
        r[2]-=r[0];r[3]-=r[1];
        norm=r[2]*r[2]+r[3]*r[3];
        if(mode==QRadial){
            if(!norm && !paint.dr)return 1;
            paint.quadratic=norm-paint.dr*paint.dr;
        }else{
            if(norm<1e-12)return 1;
            r[2]/=norm;r[3]/=norm;
        }
        box[0]=box[1]=0;box[2]=c->surface.w;box[3]=c->surface.h;
        if(!q27_rect(&q->temp,&q27_identity,box))return 0;
        q->gradients++;
    }
    return q27_render(g,c,&q->temp,mode,&paint);
}

static int
q27_draw(M20Graph *g,Q27Context *c,const char *op,Mac21Word *a,Mac21Word *r)
{
    Mac27 *q=g->posix->graphics;
    Q27State *s=c->states+c->level;
    Q27Path *p=&c->path;
    Q27Matrix inv;
    double rect[4],old=s->width;
    unsigned mode;
    int ok;
    if(!strcmp(op,"SaveGState") || !strcmp(op,"RestoreGState"))return q27_save(q,c,op[0]=='S');
    if(!strcmp(op,"Flush") || !strcmp(op,"Synchronize"))return 1;
    if(!strcmp(op,"BeginPath")){p->n=0;return 1;}
    if(!strcmp(op,"IsPathEmpty")){*r=p->n==0;return 1;}
    if(!strcmp(op,"CopyPath")){
        /* The context stores device coordinates, CGPath uses user space. */
        return !p->n || (q27_inverse(&s->ctm,&inv) && q27_transform_copy(q,p,&inv,0,r));
    }
    if(!strcmp(op,"ReplacePathWithStrokedPath")){
        if(!q27_stroke_path(q,p,s))return 0;
        memmove(p,&q->outline,sizeof *p);
        return 1;
    }
    if(!strcmp(op,"StrokeLineSegments")){
        q->temp.n=0;
        return !(a[2]&1) && q27_many(g,&q->temp,&s->ctm,a[1],a[2],2) &&
               q27_render(g,c,&q->temp,QStroke,NULL);
    }
    if(!strcmp(op,"DrawImage"))return q27_paint(g,c,a,QBlit);
    if(!strcmp(op,"DrawLinearGradient"))return q27_paint(g,c,a,QLinear);
    if(!strcmp(op,"DrawRadialGradient"))return q27_paint(g,c,a,QRadial);
    if(!strcmp(op,"ResetClip")){
        q27_free(q,s->clip,c->surface.w*c->surface.h*2);
        s->clip=NULL;
        return 1;
    }
    if(!strncmp(op,"Add",3) || !strcmp(op,"MoveToPoint") || !strcmp(op,"ClosePath"))
        return q27_build(g,p,op,&s->ctm,a+1);
    if(!strcmp(op,"SetLineDash")){
        unsigned i;
        if(a[2]>16 || (a[2] && !a[1]) || !m22_span(g,a[1],8*a[2],PgR) ||
           !q27_numbers(g,0,&s->phase,1))return 0;
        for(i=0;i<a[2];i++){
            if(!q27_numbers(g,a[1]+8*i,s->dash+i,1) || s->dash[i]<0.001)return 0;
        }
        s->dashes=a[2];
        return 1;
    }
    if(!strcmp(op,"FillRects") || !strcmp(op,"ClipToRects")){
        q->temp.n=0;
        return q27_many(g,&q->temp,&s->ctm,a[1],a[2],0) &&
               q27_render(g,c,&q->temp,op[0]=='C'?QClip:QFill,NULL);
    }
    if(strstr(op,"Rect")){
        if(!q27_box(g,rect))return 0;
        p=&q->temp;p->n=0;
        if(strstr(op,"Ellipse")){
            if(!q27_ellipse(p,&s->ctm,rect))return 0;
        }else if(!q27_rect(p,&s->ctm,rect))return 0;
        if(!strcmp(op,"StrokeRectWithWidth") &&
           (!q27_number(g->io.vector_args[g->page==16384?4:0],&s->width) || s->width<0))return 0;
        if(!strcmp(op,"ClipToRect"))mode=QClip;
        else if(!strcmp(op,"ClearRect"))mode=QClear;
        else mode=op[0]=='S'?QStroke:QFill;
        ok=q27_render(g,c,p,mode,NULL);
        s->width=old;
        return ok;
    }
    if(!strcmp(op,"FillPath"))mode=QFill;
    else if(!strcmp(op,"EOFillPath"))mode=QEven;
    else if(!strcmp(op,"StrokePath"))mode=QStroke;
    else if(!strcmp(op,"Clip"))mode=QClip;
    else if(!strcmp(op,"EOClip"))mode=QEOClip;
    else if(!strcmp(op,"DrawPath")){
        mode=(unsigned)a[1];
        if(mode>4)return 0;
        if(mode>=3){
            if(!q27_render(g,c,p,mode==3?QFill:QEven,NULL))return 0;
            mode=QStroke;
        }
    }else return q27_state(g,s,op,a[1]);
    ok=q27_render(g,c,p,mode,NULL);
    p->n=0;
    return ok;
}
