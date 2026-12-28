/* SPDX-License-Identifier: GPL-3.0-only */
/* Immutable one-style attributed text. Runs retain their own font and
 * attributes so an explicitly retained run can outlive the line. */
static M26Value *
t28_attr(M26Value *dict,M26Value *key)
{
    unsigned i=m26_index(dict,key);
    return i<dict->count?dict->values[i]:NULL;
}

static int
t28_attributed(M20Graph *g,const char *op,Mac21Word *a,Mac21Word *r)
{
    Mac26 *f=g->posix->foundation;
    Mac28 *t=g->posix->text;
    M26Value *o,*str,*dict,*v;
    unsigned i;
    uint64_t range[2],at;
    if(!strcmp(op,"Create")){
        str=m26_get(g,a[1]);
        dict=m26_get(g,a[2]);
        if(a[0] || !m26_as(str,FString) || (a[2] && !m26_as(dict,FDict)))return 0;
        if(dict)for(i=0;i<dict->count;i++){
            v=dict->values[i];
            if(m26_text(dict->keys[i],t->keys[0])){
                if(v->kind!=F28Font)return 0;
            }else if(v->kind!=FNumber && v->kind!=FBoolean)return 0;
        }
        o=t28_new(g,F28Text,0);
        if(!o)return 0;
        v=m26_snapshot(f,str,0);
        if(!v){m26_drop(f,o);return 0;}
        t28_pin(o,v);m26_drop(f,v);
        v=dict?m26_snapshot(f,dict,0):m26_new(f,FDict);
        if(!v){m26_drop(f,o);return 0;}
        t28_pin(o,v);m26_drop(f,v);
        return m26_result(f,o,r,0);
    }
    o=m26_get(g,a[0]);
    if(!m26_as(o,F28Text))return 0;
    str=o->values[0];
    dict=o->values[1];
    if(!strcmp(op,"GetString"))*r=str->token;
    else if(!strcmp(op,"GetLength"))*r=str->units;
    else{
        if(a[1]>=str->units)return 0;
        v=dict;at=a[2];
        if(!strcmp(op,"GetAttribute")){
            v=m26_get(g,a[2]);
            if(!m26_as(v,FString))return 0;
            v=t28_attr(dict,v);
            at=a[3];
        }
        range[0]=0;range[1]=str->units;
        if(at && !t28_copy(g,at,(unsigned char *)range,16,PgW))return 0;
        if(v)*r=v->token;
    }
    return 1;
}

static int
t28_range(unsigned n,uint64_t loc,uint64_t len,unsigned *start,unsigned *count)
{
    if(loc>n || len>n-loc)return 0;
    *start=(unsigned)loc;
    *count=len?(unsigned)len:n-*start;
    return 1;
}

static int
t28_layout(Mac28 *t,T28Run *run,T28Font *font,M26Value *str,M26Value *dict,
           unsigned first,unsigned count,double limit,int wrap,Mac21Word *result)
{
    const unsigned char *p=str->bytes,*end=p+str->count;
    M26Value *kern=t28_attr(dict,t->keys[1]);
    T28Face *f=font->face;
    T28Item *item,*prev=NULL;
    unsigned i=0,at,word=first,gid;
    double unit=t28_unit(font),adjust,advance,track=0;
    int code,mark;
    if(!t28_charge(t,str->units+1) || font->matrix.b!=0 || font->matrix.a<=0)return 0;
    if(kern){
        if(kern->kind!=FNumber)return 0;
        if(kern->number<=4096)track=(double)kern->number;
        else if(kern->number>=UINT64_MAX-4095)track=-(double)(UINT64_MAX-kern->number+1);
        else return 0;
    }
    run->first=first;
    run->end=first+count;
    run->n=0;run->width=0;
    run->ascent=unit*(f?f->ascent:800);
    run->descent=unit*(f?f->descent:200);
    run->leading=unit*(f?f->gap:0);
    while(p<end && i<run->end){
        at=i;
        code=compact_utf8_next(&p,end);
        if(code<0)return 0;
        i+=code>65535?2:1;
        if(i<=first)continue;
        if(at<first || i>run->end)return 0;
        if(wrap && (code==10 || code==13)){
            if(code==13 && p<end && *p==10)i++;
            *result=i-first;
            return 1;
        }
        if(run->n>=M28Chars)return 0;
        gid=t28_map(f,code);
        t->mapped++;
        if(!gid)t->missing++;
        mark=prev && code>=0x300 && code<=0x36f;
        adjust=0;
        if(prev && !mark)adjust=kern?track:t28_kern(f,prev->gid,gid)*unit*font->matrix.a;
        advance=mark?0:t28_advance(font,gid)*font->matrix.a;
        if(wrap && !mark && run->width+adjust+advance>limit){
            *result=(wrap==1 && word>first?word:at)-first;
            return 1;
        }
        if(prev)prev->advance+=adjust;
        run->width+=adjust;
        item=run->item+run->n++;
        item->index=at;item->end=i;item->gid=gid;
        item->x=run->width;item->y=0;item->advance=advance;
        run->width+=advance;
        if(!q27_valid(run->width))return 0;
        if(code==32 || code==9 || code=='-')word=i;
        prev=item;
    }
    if(wrap)*result=count;
    return 1;
}

static int
t28_typeset(M20Graph *g,const char *op,M26Value *text,Mac21Word *a,Mac21Word *r)
{
    Mac28 *t=g->posix->text;
    Mac26 *f=g->posix->foundation;
    M26Value *str,*dict,*font,*line=NULL,*list=NULL,*run=NULL;
    T28Run *layout;
    unsigned first=0,count;
    int ok=0,wrap=0;
    double limit=0;
    if(m26_as(text,F28Setter)){
        text=text->values[0];
        if(!strncmp(op,"Suggest",7)){
            wrap=!strcmp(op,"SuggestLineBreak")?1:2;
            if(!q27_numbers(g,0,&limit,1) || limit<0)return 0;
        }
        if(!t28_range(text->values[0]->units,a[1],wrap?0:a[2],&first,&count))return 0;
    }else{
        if(!m26_as(text,F28Text))return 0;
        count=text->values[0]->units;
    }
    str=text->values[0];dict=text->values[1];
    font=t28_attr(dict,t->keys[0]);
    if(font)m26_hold(font);
    else font=t28_font(g,NULL,12,&q27_identity);
    if(!font)return 0;
    layout=&t->scratch;
    if(!t28_layout(t,layout,(T28Font *)font->bytes,str,dict,first,count,limit,wrap,r))goto done;
    if(wrap){ok=1;goto done;}
    run=t28_new(g,F28Run,sizeof *layout);
    list=m26_new(f,FArray);
    line=t28_new(g,F28Line,0);
    if(!run || !list || !line)goto done;
    memmove(run->bytes,layout,sizeof *layout);
    t28_pin(run,font);t28_pin(run,dict);
    if(layout->n && !m26_put(f,list,NULL,run))goto done;
    t28_pin(line,list);
    t28_pin(line,run);
    t->lines++;
    *r=line->token;
    ok=1;
done:
    if(!ok)m26_drop(f,line);
    m26_drop(f,list);m26_drop(f,run);m26_drop(f,font);
    return ok;
}

static int
t28_bounds(M20Graph *g,T28Run *run,unsigned start,unsigned count,Mac21Word *dest)
{
    double metrics[3],width=0;
    unsigned i;
    metrics[0]=run->ascent;metrics[1]=run->descent;metrics[2]=run->leading;
    for(i=0;i<3;i++){
        if(dest[i] && !t28_copy(g,dest[i],(unsigned char *)(metrics+i),8,PgW))return 0;
    }
    for(i=start;i<start+count;i++)width+=run->item[i].advance;
    return t28_fp(g,width);
}

static int
t28_run(M20Graph *g,const char *op,M26Value *o,Mac21Word *a,Mac21Word *r)
{
    T28Run *run;
    unsigned start,count,i,size;
    unsigned char *b=g->posix->text->buffer;
    T28Item *item;
    double pair[2];
    uint64_t index;
    if(!m26_as(o,F28Run))return 0;
    run=(T28Run *)o->bytes;
    if(!strcmp(op,"GetGlyphCount")){*r=run->n;return 1;}
    if(!strcmp(op,"GetAttributes")){*r=o->values[1]->token;return 1;}
    if(!strcmp(op,"GetStatus"))return 1;
    if(!strcmp(op,"Draw")){
        if(!t28_range(run->n,a[2],a[3],&start,&count))return 0;
        return t28_draw(g,a[1],(T28Font *)o->values[0]->bytes,run,start,count,1);
    }
    if(!t28_range(run->n,a[1],a[2],&start,&count) || !t28_charge(g->posix->text,count))return 0;
    if(!strcmp(op,"GetTypographicBounds"))return t28_bounds(g,run,start,count,a+3);
    size=!strcmp(op,"GetGlyphs")?2:!strcmp(op,"GetStringIndices")?8:16;
    for(i=0;i<count;i++){
        item=run->item+start+i;
        if(size==2){b[2*i]=item->gid&255;b[2*i+1]=item->gid>>8;}
        else if(size==8){
            index=item->index;
            memmove(b+8*i,&index,8);
        }else{
            if(!strcmp(op,"GetAdvances")){pair[0]=item->advance;pair[1]=0;}
            else{pair[0]=item->x;pair[1]=item->y;}
            memmove(b+16*i,pair,16);
        }
    }
    return t28_copy(g,a[3],b,size*count,PgW);
}

static int
t28_lines(M20Graph *g,const char *op,Mac21Word *a,Mac21Word *r)
{
    M26Value *o=m26_get(g,a[0]),*v;
    T28Run *run;
    unsigned i;
    double pos,offset;
    if(!strncmp(op,"Run",3))return t28_run(g,op+3,o,a,r);
    if(!strncmp(op,"Typesetter",10)){
        if(!strcmp(op+10,"CreateWithAttributedString")){
            if(!m26_as(o,F28Text))return 0;
            v=t28_new(g,F28Setter,0);
            if(!v)return 0;
            t28_pin(v,o);
            *r=v->token;
            return 1;
        }
        return m26_as(o,F28Setter) && t28_typeset(g,op+10,o,a,r);
    }
    op+=4;
    if(!strcmp(op,"CreateWithAttributedString"))
        return m26_as(o,F28Text) && t28_typeset(g,op,o,a,r);
    if(!m26_as(o,F28Line))return 0;
    v=o->values[1];
    run=(T28Run *)v->bytes;
    if(!strcmp(op,"GetGlyphRuns"))*r=o->values[0]->token;
    else if(!strcmp(op,"GetGlyphCount"))*r=run->n;
    else if(!strcmp(op,"Draw"))return t28_draw(g,a[1],(T28Font *)v->values[0]->bytes,run,0,run->n,1);
    else if(!strcmp(op,"GetTypographicBounds"))return t28_bounds(g,run,0,run->n,a+1);
    else if(!strcmp(op,"GetStringIndexForPosition")){
        if(!q27_numbers(g,0,&pos,1))return 0;
        *r=run->end;
        for(i=0;i<run->n;i++){
            if(pos<run->item[i].x+run->item[i].advance/2){*r=run->item[i].index;break;}
        }
    }else if(!strcmp(op,"GetOffsetForStringIndex")){
        offset=run->width;
        for(i=0;i<run->n;i++)if(a[1]<run->item[i].end){offset=run->item[i].x;break;}
        if(a[2] && !t28_copy(g,a[2],(unsigned char *)&offset,8,PgW))return 0;
        return t28_fp(g,offset);
    }else return 0;
    return 1;
}
