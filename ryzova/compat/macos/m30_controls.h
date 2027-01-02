/* SPDX-License-Identifier: GPL-3.0-only */
static int
u30_list(M20Graph *g,M26Value **list,unsigned count,Mac21Word *r)
{
    Mac26 *f=g->posix->foundation;
    M26Value *arr=m26_new(f,FArray);
    unsigned i;
    if(!arr)return 0;
    for(i=0;i<count;i++){
        if(!m26_put(f,arr,NULL,list[i])){m26_drop(f,arr);return 0;}
    }
    return a29_return(g,arr,r);
}

static int
u30_color(M20Graph *g,const char *sel,Mac21Word *r)
{
    static const char *names[]={"clearColor","blackColor","whiteColor","redColor","greenColor",
        "blueColor","grayColor","labelColor","controlAccentColor","windowBackgroundColor"};
    static const unsigned colors[]={0,0xff000000U,0xffffffffU,0xff0000ffU,0xff00ff00U,
        0xffff0000U,0xff808080U,0xff382317U,0xffcf6324U,0xfff8f8f8U};
    Mac30 *ui=g->posix->ui;
    M26Value *o;
    Q27Value *c;
    unsigned i,color;
    double d[4];
    if(!strcmp(sel,"colorWithSRGBRed:green:blue:alpha:") ||
       !strcmp(sel,"colorWithCalibratedRed:green:blue:alpha:") ||
       !strcmp(sel,"colorWithDeviceRed:green:blue:alpha:")){
        if(!q27_numbers(g,0,d,4))return 0;
        color=q27_color(d,0);
    }else{
        for(i=0;i<sizeof names/sizeof names[0];i++)if(!strcmp(sel,names[i]))break;
        if(i==sizeof names/sizeof names[0])return 0;
        color=colors[i];
    }
    o=u30_value(ui,F30Color,sizeof c);
    if(!o)return 0;
    c=q27_new(ui->ca->q,QColor,0);
    if(!c){m26_drop(ui->f,o);return 0;}
    c->info=color;c->pins++;
    *(Q27Value **)o->bytes=c;
    return a29_return(g,o,r);
}

static int
u30_factory(M20Graph *g,unsigned cls,const char *sel,Mac21Word *a,Mac21Word *r)
{
    Mac30 *ui=g->posix->ui;
    M26Value *o;
    U30View *v;
    double size;
    if(cls==F30App && !strcmp(sel,"sharedApplication")){
        *r=ui->app->token;
        return m22_store(g,g->posix->base+M30Offset,*r,8);
    }
    if(cls==F30Color)return u30_color(g,sel,r);
    if(cls==F30Font && (!strcmp(sel,"systemFontOfSize:") || !strcmp(sel,"labelFontOfSize:"))){
        if(!q27_numbers(g,0,&size,1))return 0;
        return a29_return(g,t28_font(g,NULL,size?size:13,&q27_identity),r);
    }
    if(!strcmp(sel,"alloc") || !strcmp(sel,"new"))
        return m26_result(ui->f,u30_new(g,cls),r,0);
    if((cls!=F30Button || (strcmp(sel,"buttonWithTitle:target:action:") &&
       strcmp(sel,"checkboxWithTitle:target:action:"))) &&
       (cls!=F30Field || (strcmp(sel,"labelWithString:") && strcmp(sel,"textFieldWithString:"))))return 0;
    o=u30_new(g,cls);
    if(!o)return 0;
    v=u30_data(o);
    if(!u30_string(g,v,a[0])){m26_drop(ui->f,o);return 0;}
    if(cls==F30Button){
        v->target=a[1];v->action=a[2];v->button=sel[0]=='c';
        if(v->action && !mac26_selector(&g->io,v->action)){m26_drop(ui->f,o);return 0;}
    }else if(!strcmp(sel,"labelWithString:")){
        v->editable=v->selectable=0;
        u30_layer(o)->style.color=0;
        u30_layer(o)->style.v[A29Border]=0;
        u30_layer(o)->style.v[A29Radius]=0;
    }
    return a29_return(g,o,r);
}

static int
u30_control(M20Graph *g,M26Value *o,const char *sel,Mac21Word *a,Mac21Word *r)
{
    Mac30 *ui=g->posix->ui;
    U30View *v=u30_data(o);
    M26Value *p;
    double x;
    if(!strcmp(sel,"setTitle:") || !strcmp(sel,"setStringValue:"))return u30_string(g,v,a[0]);
    if(!strcmp(sel,"stringValue") || !strcmp(sel,"title"))*r=v->text->token;
    else if(!strcmp(sel,"isEnabled"))*r=v->enabled;
    else if(!strcmp(sel,"isEditable"))*r=v->editable;
    else if(!strcmp(sel,"isSelectable"))*r=v->selectable;
    else if(!strcmp(sel,"state"))*r=v->state;
    else if(!strcmp(sel,"isHighlighted"))*r=v->pressed;
    else if(!strcmp(sel,"target"))*r=v->target;
    else if(!strcmp(sel,"action"))*r=v->action;
    else if(!strcmp(sel,"font"))*r=v->font?v->font->token:0;
    else if(!strcmp(sel,"alignment"))*r=v->alignment;
    else if(!strcmp(sel,"doubleValue"))return t28_fp(g,v->value);
    else if(!strcmp(sel,"minValue"))return t28_fp(g,v->minimum);
    else if(!strcmp(sel,"maxValue"))return t28_fp(g,v->maximum);
    else if(!strcmp(sel,"performClick:"))return u30_activate(g,o);
    else if(!strcmp(sel,"setTarget:"))v->target=a[0];
    else if(!strcmp(sel,"setAction:")){
        if(a[0] && !mac26_selector(&g->io,a[0]))return 0;
        v->action=a[0];
    }else{
        if(!strcmp(sel,"setEnabled:")){
            v->enabled=(a[0]&255)!=0;
            if(!v->enabled)u30_forget(ui,o);
        }else if(!strcmp(sel,"setEditable:"))v->editable=(a[0]&255)!=0;
        else if(!strcmp(sel,"setSelectable:"))v->selectable=(a[0]&255)!=0;
        else if(!strcmp(sel,"setState:"))v->state=a[0]!=0;
        else if(!strcmp(sel,"setButtonType:"))v->button=a[0]!=0;
        else if(!strcmp(sel,"setAlignment:") && a[0]<=2)v->alignment=(unsigned)a[0];
        else if(!strcmp(sel,"setBordered:"))u30_layer(o)->style.v[A29Border]=(a[0]&255)?1:0;
        else if(!strcmp(sel,"setDrawsBackground:")){
            if(a[0]&255)u30_layer(o)->style.color=v->background?v->background:0xffffffffU;
            else u30_layer(o)->style.color=0;
        }else if(!strcmp(sel,"setFont:")){
            p=m26_get(g,a[0]);
            if(a[0] && !m26_as(p,F28Font))return 0;
            u30_replace(ui->f,&v->font,p);
        }else if(o->kind==F30Slider && q27_numbers(g,0,&x,1)){
            if(!strcmp(sel,"setMinValue:") && x<v->maximum)v->minimum=x;
            else if(!strcmp(sel,"setMaxValue:") && x>v->minimum)v->maximum=x;
            else if(!strcmp(sel,"setDoubleValue:"))v->value=x;
            else return 0;
            u30_slider(v,v->value);
        }else return 0;
        v->dirty=1;
    }
    return 1;
}

static int
u30_view_msg(M20Graph *g,M26Value *o,const char *sel,Mac21Word *a,Mac21Word *r)
{
    Mac30 *ui=g->posix->ui;
    U30View *v=u30_data(o);
    A29Style *s=&u30_layer(o)->style;
    M26Value *p;
    double d[4],pt[2];
    int bounds;
    if(!strcmp(sel,"initWithFrame:") || !strcmp(sel,"setFrame:") || !strcmp(sel,"setBounds:")){
        if(!q27_box(g,d) || !u30_frame(ui,o,d,!strcmp(sel,"setBounds:")))return 0;
        if(sel[0]=='i')*r=o->token;
    }else if(!strcmp(sel,"setFrameOrigin:") || !strcmp(sel,"setFrameSize:") ||
             !strcmp(sel,"setBoundsOrigin:") || !strcmp(sel,"setBoundsSize:")){
        bounds=sel[3]=='B';
        memmove(d,bounds?v->bounds:v->frame,sizeof d);
        if(!q27_numbers(g,0,pt,2))return 0;
        if(strstr(sel,"Size:")){d[2]=pt[0];d[3]=pt[1];}
        else{d[0]=pt[0];d[1]=pt[1];}
        if(bounds && !strcmp(sel,"setBoundsOrigin:")){
            unsigned explicitSize=v->explicitSize;
            if(!u30_frame(ui,o,d,1))return 0;
            v->explicitSize=explicitSize;
        }else return u30_frame(ui,o,d,bounds);
    }else if(!strcmp(sel,"frame"))return a29_vectors(g,v->frame,4);
    else if(!strcmp(sel,"bounds"))return a29_vectors(g,v->bounds,4);
    else if(!strcmp(sel,"addSubview:"))return u30_attach(g,o,m26_get(g,a[0]));
    else if(!strcmp(sel,"removeFromSuperview")){
        if(m26_as(v->parent,F30Window))return 0;
        u30_detach(ui,o);
    }else if(!strcmp(sel,"subviews"))return u30_list(g,o->values,o->count,r);
    else if(!strcmp(sel,"superview"))*r=u30_view(v->parent)?v->parent->token:0;
    else if(!strcmp(sel,"nextResponder"))*r=v->parent?v->parent->token:0;
    else if(!strcmp(sel,"window")){p=u30_window(o);*r=p?p->token:0;}
    else if(!strcmp(sel,"isDescendantOf:")){
        for(p=o;u30_view(p);p=u30_data(p)->parent)if(p->token==a[0]){*r=1;break;}
    }else if(!strcmp(sel,"setTag:"))v->tag=a[0];
    else if(!strcmp(sel,"tag"))*r=v->tag;
    else if(!strcmp(sel,"viewWithTag:")){p=u30_tag(o,a[0]);*r=p?p->token:0;}
    else if(!strcmp(sel,"hitTest:")){
        if(!q27_numbers(g,0,pt,2))return 0;
        p=u30_hit(o,pt[0],pt[1]);*r=p?p->token:0;
    }else if(!strcmp(sel,"convertPoint:fromView:") || !strcmp(sel,"convertPoint:toView:")){
        p=m26_get(g,a[0]);
        if((a[0] && !u30_view(p)) || !q27_numbers(g,0,pt,2))return 0;
        if(sel[13]=='f'?!u30_convert(p,o,pt):!u30_convert(o,p,pt))return 0;
        return a29_vectors(g,pt,2);
    }else if(!strcmp(sel,"setAutoresizesSubviews:"))v->resize=(a[0]&255)!=0;
    else if(!strcmp(sel,"autoresizesSubviews"))*r=v->resize;
    else if(!strcmp(sel,"setAutoresizingMask:"))v->mask=(unsigned)a[0]&63;
    else if(!strcmp(sel,"autoresizingMask"))*r=v->mask;
    else if(!strcmp(sel,"setWantsLayer:"))v->wants=(a[0]&255)!=0;
    else if(!strcmp(sel,"wantsLayer"))*r=v->wants;
    else if(!strcmp(sel,"layer"))*r=v->layer->token;
    else if(!strcmp(sel,"setNeedsDisplay:"))v->dirty=(a[0]&255)!=0;
    else if(!strcmp(sel,"setNeedsDisplayInRect:")){
        if(!q27_box(g,d) || !u30_valid(d))return 0;
        if(d[2] && d[3])v->dirty=1;
    }else if(!strcmp(sel,"needsDisplay"))*r=v->dirty;
    else if(!strcmp(sel,"isHidden"))*r=s->hidden;
    else if(!strcmp(sel,"isFlipped"))*r=0;
    else if(!strcmp(sel,"isHiddenOrHasHiddenAncestor")){
        for(p=o;u30_view(p);p=u30_data(p)->parent)if(u30_layer(p)->style.hidden){*r=1;break;}
    }else if(!strcmp(sel,"setHidden:")){
        s->hidden=(a[0]&255)!=0;
        if(s->hidden)u30_forget(ui,o);
    }else if(!strcmp(sel,"acceptsFirstResponder"))*r=o->kind!=F30View && v->enabled;
    else if(o->kind!=F30View)return u30_control(g,o,sel,a,r);
    else return 0;
    return 1;
}

static int
u30_message(M20Graph *g,M26Value *o,const char *sel,Mac21Word *a,Mac21Word *r)
{
    U30View *v=u30_data(o);
    A29Layer *l=u30_layer(o);
    M26Value *p;
    unsigned color;
    double x;
    if(o->kind==F36View){
        int result=i36_view_msg(g,(I36View *)v,sel,a,r);
        if(result>=0)return result;
    }
    if(o->kind==F35Text){
        int result=t35_message(g,(T35View *)v,sel,a,r);
        if(result>=0)return result;
    }
    if(!strcmp(sel,"display") || !strcmp(sel,"displayIfNeeded")){
        if(!strcmp(sel,"display"))v->dirty=1;
        return u30_display(g,o);
    }
    if(!strcmp(sel,"setAlphaValue:"))
        return q27_numbers(g,0,&x,1) && a29_change(g,v->layer,A29Opacity,x);
    if(!strcmp(sel,"alphaValue"))return t28_fp(g,l->style.v[A29Opacity]);
    if(!strcmp(sel,"setBackgroundColor:") || !strcmp(sel,"setTextColor:") ||
       !strcmp(sel,"setContentTintColor:")){
        p=m26_get(g,a[0]);
        if(!m26_as(p,F30Color))return 0;
        color=(*(Q27Value **)p->bytes)->info;
        if(!strcmp(sel,"setBackgroundColor:"))l->style.color=v->background=color;
        else if(!strcmp(sel,"setTextColor:"))v->ink=color;
        else v->tint=color;
        v->dirty=1;
        return 1;
    }
    if(o->kind==F30Window){
        if(!strcmp(sel,"sendEvent:"))return u30_send(g,m26_get(g,a[0]),o);
        return u30_window_msg(g,o,sel,a,r);
    }
    return u30_view_msg(g,o,sel,a,r);
}
