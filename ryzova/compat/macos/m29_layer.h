/* SPDX-License-Identifier: GPL-3.0-only */
static int
a29_return(M20Graph *g,M26Value *v,Mac21Word *r)
{
    Mac26 *f=g->posix->foundation;
    if(!v)return 0;
    if(m26_result(f,v,r,1))return 1;
    m26_drop(f,v);
    return 0;
}

static int
a29_rect_get(A29Style *s,const char *sel,double *v)
{
    Q27Matrix m=q27_identity;
    Q27Point p;
    unsigned i;
    double right=0,top=0;
    if(!strcmp(sel,"bounds")){
        v[0]=s->origin[0];v[1]=s->origin[1];
        v[2]=s->v[A29Width];v[3]=s->v[A29Height];
    }else if(!strcmp(sel,"frame")){
        if(!a29_transform(s,&m))return 0;
        for(i=0;i<4;i++){
            p=q27_map(&m,s->origin[0]+(i&1?s->v[A29Width]:0),s->origin[1]+(i&2?s->v[A29Height]:0));
            if(!i || p.x<v[0])v[0]=p.x;
            if(!i || p.y<v[1])v[1]=p.y;
            if(!i || p.x>right)right=p.x;
            if(!i || p.y>top)top=p.y;
        }
        v[2]=right-v[0];v[3]=top-v[1];
    }else return 0;
    return 1;
}

static int
a29_vectors(M20Graph *g,const double *v,unsigned n)
{
    unsigned i;
    if(n==4 && g->page!=16384)return 0;
    t28_fp(g,v[0]);
    for(i=1;i<n;i++)memmove(g->io.vector_args+i,v+i,8);
    g->io.fpresult=n;
    return 1;
}

static int
a29_children(M20Graph *g,M26Value *o,int keys,Mac21Word *r)
{
    Mac26 *f=g->posix->foundation;
    A29Layer *l=(A29Layer *)o->bytes;
    M26Value *arr,*v;
    const char *key;
    unsigned i,n;
    int ok;
    if(keys)a29_remove(l,NULL,a29_local(o,a29_now(g)));
    n=keys?l->tracks:o->count;
    if(!n)return 1;
    arr=m26_new(f,FArray);
    if(!arr)return 0;
    for(i=0;i<n;i++){
        if(keys){
            key=l->track[i].key;
            v=m26_blob(f,FString,(const unsigned char *)key,strlen(key));
        }else v=o->values[i];
        ok=m26_put(f,arr,NULL,v);
        if(keys)m26_drop(f,v);
        if(!ok){m26_drop(f,arr);return 0;}
    }
    return a29_return(g,arr,r);
}

static int
a29_edit(M20Graph *g,M26Value *o,const char *sel,Mac21Word *a)
{
    Mac26 *f=g->posix->foundation;
    Mac29 *ca=g->posix->animation;
    A29Layer *l=(A29Layer *)o->bytes;
    A29Style *s=&l->style;
    A29Spec spec;
    M26Value *v;
    Q27Value *color;
    const char *key;
    unsigned i,p;
    double d[4],x;
    if(l->frozen || (l->managed && !strcmp(sel,"removeFromSuperlayer")))return 0;
    if(!strcmp(sel,"addSublayer:") || !strcmp(sel,"insertSublayer:atIndex:"))
    {
        v=m26_get(g,a[0]);
        if(!m26_as(v,F29Layer) || ((A29Layer *)v->bytes)->managed)return 0;
        return a29_attach(g,o,v,sel[0]=='a'?o->count:(unsigned)a[1]);
    }
    if(!strcmp(sel,"removeFromSuperlayer")){
        a29_detach(f,o);
        return 1;
    }
    if(!strcmp(sel,"addAnimation:forKey:")){
        v=m26_get(g,a[0]);
        if(!v || (v->kind!=F29Basic && v->kind!=F29Keyframe))return 0;
        spec=*(A29Spec *)v->bytes;
        if(spec.prop>=A29Props)return 0;
        key=a[1]?a29_string(g,a[1]):a29_props[spec.prop];
        return a29_install(g,o,&spec,key,v->kind==F29Keyframe);
    }
    if(!strcmp(sel,"removeAllAnimations")){l->tracks=0;return 1;}
    if(!strcmp(sel,"removeAnimationForKey:")){
        key=a29_string(g,a[0]);
        if(!key)return 0;
        a29_remove(l,key,a29_local(o,a29_now(g)));
        return 1;
    }
    if(!strcmp(sel,"setValue:forKeyPath:")){
        p=a29_property(a29_string(g,a[1]));
        return p<A29Props && a29_number(m26_get(g,a[0]),&x) && a29_change(g,o,p,x);
    }
    if(!strcmp(sel,"setHidden:")){s->hidden=(a[0]&255)!=0;return 1;}
    if(!strcmp(sel,"setMasksToBounds:")){s->clip=(a[0]&255)!=0;return 1;}
    if(!strcmp(sel,"setBackgroundColor:") || !strcmp(sel,"setBorderColor:") ||
       !strcmp(sel,"setShadowColor:")){
        color=q27_get(ca->q,a[0],QColor);
        if(a[0] && !color)return 0;
        i=color?color->info:0;
        if(sel[3]=='S')s->shade=i;
        else if(sel[4]=='a')s->color=i;
        else s->border=i;
        return 1;
    }
    if(!strcmp(sel,"setContents:")){
        color=q27_get(ca->q,a[0],QImage);
        if(a[0] && !color)return 0;
        a29_image(ca,s,color);
        return 1;
    }
    if(!strcmp(sel,"setContentsGravity:")){
        key=a29_string(g,a[0]);
        if(key)for(i=11;i<M29Keys;i++)
            if(!strcmp(key,m29_strings[i])){s->gravity=i-11;return 1;}
        return 0;
    }
    if(!strcmp(sel,"setFrame:") || !strcmp(sel,"setBounds:")){
        if(!q27_box(g,d) || d[2]<0 || d[3]<0)return 0;
        if(!a29_change(g,o,A29Width,d[2]) || !a29_change(g,o,A29Height,d[3]))return 0;
        if(sel[3]=='F')return a29_change(g,o,A29X,d[0]+s->anchor[0]*d[2]) &&
                              a29_change(g,o,A29Y,d[1]+s->anchor[1]*d[3]);
        s->origin[0]=d[0];s->origin[1]=d[1];
        return 1;
    }
    if(!strcmp(sel,"setAnchorPoint:"))return q27_numbers(g,0,s->anchor,2);
    if(!strcmp(sel,"setShadowOffset:"))return q27_numbers(g,0,s->shadow,2);
    if(!strcmp(sel,"setPosition:"))
        return q27_numbers(g,0,d,2) && a29_change(g,o,A29X,d[0]) && a29_change(g,o,A29Y,d[1]);
    if(!strcmp(sel,"setAffineTransform:"))
        return q27_matrix(g,g->page==16384?a[0]:g->io.sp+8,&s->transform);
    if(!strcmp(sel,"setOpacity:") || !strcmp(sel,"setShadowOpacity:"))
        return a29_float(g,0,&x) && a29_change(g,o,sel[3]=='O'?A29Opacity:A29Shadow,x);
    if(!strcmp(sel,"setSpeed:")){
        if(!a29_float(g,0,&x) || x<0 || x>1024)return 0;
        l->speed=x;
        return 1;
    }
    if(!q27_numbers(g,0,&x,1))return 0;
    if(!strcmp(sel,"setZPosition:"))return a29_change(g,o,A29Z,x);
    if(!strcmp(sel,"setBorderWidth:"))return a29_change(g,o,A29Border,x);
    if(!strcmp(sel,"setCornerRadius:"))return a29_change(g,o,A29Radius,x);
    if(!strcmp(sel,"setShadowRadius:") && x>=0)s->blur=x;
    else if(!strcmp(sel,"setContentsScale:") && x>=0.01)s->scale=x;
    else if(!strcmp(sel,"setBeginTime:"))l->begin=x;
    else if(!strcmp(sel,"setTimeOffset:"))l->offset=x;
    else return 0;
    return 1;
}

static int
a29_layer(M20Graph *g,M26Value *o,const char *sel,Mac21Word *a,Mac21Word *r)
{
    Mac29 *ca=g->posix->animation;
    A29Layer *l=(A29Layer *)o->bytes;
    A29Style *s=&l->style;
    A29Spec *track;
    M26Value *v;
    const char *key;
    double d[4],parent;
    Q27Matrix m=q27_identity;
    unsigned i;
    if(!strcmp(sel,"renderInContext:"))return a29_render(g,o,a[0],r);
    if(!strcmp(sel,"presentationLayer")){
        if(ca->depth)return 0;
        parent=l->parent?a29_local(l->parent,a29_now(g)):a29_now(g);
        return a29_return(g,a29_snapshot(g,o,parent),r);
    }
    if(!strcmp(sel,"isHidden"))*r=s->hidden;
    else if(!strcmp(sel,"masksToBounds"))*r=s->clip;
    else if(!strcmp(sel,"contents"))*r=s->image?s->image->id:0;
    else if(!strcmp(sel,"opacity"))return a29_single(g,s->v[A29Opacity]);
    else if(!strcmp(sel,"shadowOpacity"))return a29_single(g,s->v[A29Shadow]);
    else if(!strcmp(sel,"speed"))return a29_single(g,l->speed);
    else if(!strcmp(sel,"position"))return a29_vectors(g,s->v,2);
    else if(!strcmp(sel,"anchorPoint"))return a29_vectors(g,s->anchor,2);
    else if(!strcmp(sel,"shadowOffset"))return a29_vectors(g,s->shadow,2);
    else if(!strcmp(sel,"bounds") || !strcmp(sel,"frame"))
        return a29_rect_get(s,sel,d) && a29_vectors(g,d,4);
    else if(!strcmp(sel,"cornerRadius"))return t28_fp(g,s->v[A29Radius]);
    else if(!strcmp(sel,"borderWidth"))return t28_fp(g,s->v[A29Border]);
    else if(!strcmp(sel,"shadowRadius"))return t28_fp(g,s->blur);
    else if(!strcmp(sel,"zPosition"))return t28_fp(g,s->v[A29Z]);
    else if(!strcmp(sel,"contentsScale"))return t28_fp(g,s->scale);
    else if(!strcmp(sel,"timeOffset"))return t28_fp(g,l->offset);
    else if(!strcmp(sel,"beginTime"))return t28_fp(g,l->begin);
    else if(!strcmp(sel,"superlayer"))*r=l->parent?l->parent->token:0;
    else if(!strcmp(sel,"sublayers"))return a29_children(g,o,0,r);
    else if(!strcmp(sel,"animationKeys"))return a29_children(g,o,1,r);
    else if(!strcmp(sel,"animationForKey:")){
        key=a29_string(g,a[0]);
        if(!key)return 0;
        a29_remove(l,NULL,a29_local(o,a29_now(g)));
        for(i=0;i<l->tracks;i++){
            track=l->track+i;
            if(strcmp(track->key,key))continue;
            v=a29_new(g,track->values?F29Keyframe:F29Basic);
            if(!v)return 0;
            memmove(v->bytes,track,sizeof *track);
            return a29_return(g,v,r);
        }
    }else if(!strcmp(sel,"containsPoint:")){
        if(!q27_numbers(g,0,d,2))return 0;
        *r=a29_inside(s,d[0]-s->origin[0],d[1]-s->origin[1]);
    }else if(!strcmp(sel,"hitTest:")){
        ca->count=0;
        if(!q27_numbers(g,0,d,2) || !a29_build(ca,o,&m,0,1,M27Side,M27Side,0,0))return 0;
        v=a29_hit(ca,0,d[0],d[1]);
        if(v){*r=v->token;ca->hits++;}
    }else return a29_edit(g,o,sel,a);
    return 1;
}
