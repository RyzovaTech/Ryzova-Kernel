/* SPDX-License-Identifier: GPL-3.0-only */
/* Pager transfers are capped at one page. Check the full range
 * once before moving large font snapshots or 512-element arrays. */
static int
t28_copy(M20Graph *g,uint64_t at,unsigned char *buf,unsigned n,unsigned rights)
{
    unsigned part;
    if(!m22_span(g,at,n,rights)){g->error="memory";return 0;}
    while(n){
        part=n>PgSize?PgSize:n;
        if(!m22_copy(g,at,buf,part,rights))return 0;
        at+=part;buf+=part;n-=part;
    }
    return 1;
}

static int
t28_fp(M20Graph *g,double value)
{
    memmove(&g->io.fp0,&value,8);
    g->io.fpresult=1;
    return 1;
}

static double
t28_unit(T28Font *font)
{
    return font->size/(font->face?font->face->em:1000);
}

static double
t28_advance(T28Font *font,unsigned gid)
{
    T28Face *f=font->face;
    unsigned units=600;
    if(f){
        if(gid>=f->glyphs)return -1;
        units=t28_u16(f->hmtx.p+4*(gid<f->metrics?gid:f->metrics-1));
    }else if(gid && (gid<32 || gid>126))return -1;
    return units*t28_unit(font);
}

static int
t28_provider(M20Graph *g,const char *op,Mac21Word *a,Mac21Word *r)
{
    Mac26 *f=g->posix->foundation;
    Mac28 *t=g->posix->text;
    M26Value *o,*data=NULL;
    unsigned n;
    if(!strcmp(op,"CreateWithData")){
        if(a[3] || !a[2] || a[2]>M28File)return 0;
        n=(unsigned)a[2];
    }else if(!strcmp(op,"CreateWithCFData")){
        data=m26_get(g,a[0]);
        if(!m26_as(data,FData) || !data->count)return 0;
        n=data->count;
    }else return 0;
    if(!t28_charge(t,n))return 0;
    o=t28_new(g,F28Provider,n);
    if(!o)return 0;
    if(data)memmove(o->bytes,data->bytes,n);
    else if(!t28_copy(g,a[1],o->bytes,n,PgR)){m26_drop(f,o);return 0;}
    return m26_result(f,o,r,0);
}

static M26Value *
t28_font(M20Graph *g,M26Value *face,double size,const Q27Matrix *matrix)
{
    M26Value *o;
    T28Font *font;
    if(size<=0 || size>4096)return NULL;
    o=t28_new(g,F28Font,sizeof *font);
    if(!o)return NULL;
    font=(T28Font *)o->bytes;
    font->size=size;
    font->matrix=*matrix;
    if(face){
        font->face=(T28Face *)face->bytes;
        t28_pin(o,face);
    }
    g->posix->text->fonts++;
    return o;
}

static int
t28_create(M20Graph *g,const char *op,M26Value *o,Mac21Word *a,Mac21Word *r)
{
    M26Value *face=NULL;
    T28Font *old;
    Q27Matrix m=q27_identity;
    double size;
    if(!q27_numbers(g,0,&size,1))return 0;
    if(!strcmp(op,"CreateWithGraphicsFont")){
        if(!m26_as(o,F28Face) || a[2])return 0;
        face=o;
    }else if(!strcmp(op,"CreateWithName")){
        if(!m26_as(o,FString))return 0;
    }else if(!strcmp(op,"CreateCopyWithAttributes")){
        if(!m26_as(o,F28Font) || a[2])return 0;
        old=(T28Font *)o->bytes;
        if(old->face)face=o->values[0];
        if(!size)size=old->size;
        m=old->matrix;
    }else return 0;
    if(a[1] && !q27_matrix(g,a[1],&m))return 0;
    return m26_result(g->posix->foundation,t28_font(g,face,size?size:12,&m),r,0);
}

/* Stage inputs before writing: a guest can overlap the two arrays.
 * A surrogate pair consumes two UTF-16 slots, but maps only once. */
static int
t28_map_array(M20Graph *g,T28Font *font,Mac21Word *a,Mac21Word *r)
{
    Mac28 *t=g->posix->text;
    unsigned i,c,next,gid,n;
    unsigned char *b=t->buffer;
    if(a[3]>M28Chars || !t28_charge(t,(unsigned)a[3]))return 0;
    n=(unsigned)a[3];
    if(!t28_copy(g,a[1],b,2*n,PgR))return 0;
    *r=1;
    for(i=0;i<n;i++){
        c=b[2*i]+256*b[2*i+1];
        if(c>=0xd800 && c<0xdc00 && i+1<n){
            next=b[2*i+2]+256*b[2*i+3];
            if(next>=0xdc00 && next<0xe000)c=65536+1024*(c-0xd800)+(next-0xdc00);
        }
        gid=c>=0xd800 && c<0xe000?0:t28_map(font->face,c);
        t->mapped++;
        if(!gid){*r=0;t->missing++;}
        b[2*i]=gid&255;b[2*i+1]=gid>>8;
        if(c>65535){i++;b[2*i]=b[2*i+1]=0;}
    }
    return t28_copy(g,a[2],b,2*n,PgW);
}

static int
t28_advances(M20Graph *g,T28Font *font,Mac21Word *a)
{
    Mac28 *t=g->posix->text;
    unsigned i,n;
    unsigned char *b=t->buffer;
    double step[2],sum=0,w;
    if((unsigned)a[1]>1 || a[4]>M28Chars)return 0;
    n=(unsigned)a[4];
    if(!t28_charge(t,n) || !t28_copy(g,a[2],b,2*n,PgR))return 0;
    for(i=n;i;){
        i--;
        w=t28_advance(font,b[2*i]+256*b[2*i+1]);
        if(w<0)return 0;
        step[0]=w*font->matrix.a;
        step[1]=w*font->matrix.b;
        memmove(b+16*i,step,16);
        sum+=step[0];
    }
    return (!a[3] || t28_copy(g,a[3],b,16*n,PgW)) && t28_fp(g,sum);
}

static int
t28_context(M20Graph *g,const char *op,Mac21Word *a)
{
    Q27Value *v=q27_get(g->posix->graphics,a[0],QContext);
    Q27Context *c;
    Q27State *s;
    double p[2];
    if(!v)return 0;
    c=v->ptr;
    s=c->states+c->level;
    if(!strcmp(op,"TextPosition")){
        if(!q27_numbers(g,0,p,2))return 0;
        s->textx=p[0];s->texty=p[1];
    }else if(!strcmp(op,"TextMatrix")){
        if(!q27_matrix(g,g->page==16384?a[1]:g->io.sp+8,&s->textmatrix))return 0;
        s->textx=s->textmatrix.tx;s->texty=s->textmatrix.ty;
        s->textmatrix.tx=s->textmatrix.ty=0;
    }else if(!strcmp(op,"CharacterSpacing"))return q27_numbers(g,0,&s->spacing,1);
    else if(!strcmp(op,"TextDrawingMode") && (unsigned)a[1]<=3)s->textmode=(unsigned)a[1];
    else return 0;
    return 1;
}

static int
t28_draw(M20Graph *g,uint64_t context,T28Font *font,T28Run *run,unsigned start,unsigned n,int line)
{
    Mac27 *q=g->posix->graphics;
    Mac28 *t=g->posix->text;
    Q27Value *v=q27_get(q,context,QContext);
    Q27Context *c;
    Q27State *s;
    Q27Matrix base,m,pen;
    Q27Point finish;
    T28Item *item;
    unsigned i;
    if(!v || !t28_charge(t,n))return 0;
    c=v->ptr;
    s=c->states+c->level;
    base=s->ctm;
    pen=q27_identity;
    if(line){
        pen=s->textmatrix;
        pen.tx=s->textx;pen.ty=s->texty;
        if(!q27_concat(&base,&pen))return 0;
    }
    pen=q27_identity;
    for(i=start;i<start+n;i++){
        item=run->item+i;
        pen.tx=item->x+(line?i*s->spacing:0);
        pen.ty=item->y;
        m=base;
        if(!q27_concat(&m,&pen) || !t28_outline(t,font,item->gid,&q->temp,&m,s->textmode==0))return 0;
        if(t->vertices){
            if(!q27_raster(g,c,t->ink,t->vertices,QFill,NULL))return 0;
        }else if(q->temp.n){
            if((s->textmode==0 || s->textmode==2) && !q27_render(g,c,&q->temp,QFill,NULL))return 0;
            if((s->textmode==1 || s->textmode==2) && !q27_render(g,c,&q->temp,QStroke,NULL))return 0;
        }
        t->drawn++;
    }
    if(line && n){
        item=run->item+start+n-1;
        finish=q27_map(&s->textmatrix,item->x+item->advance+(start+n)*s->spacing,0);
        s->textx+=finish.x;s->texty+=finish.y;
        if(!q27_valid(s->textx) || !q27_valid(s->texty))return 0;
    }
    return 1;
}

static int
t28_placed(M20Graph *g,T28Font *font,Mac21Word *a)
{
    Mac28 *t=g->posix->text;
    T28Run *run=&t->scratch;
    unsigned i,n;
    unsigned char *b=t->buffer;
    if(a[3]>M28Chars)return 0;
    n=(unsigned)a[3];
    if(!t28_copy(g,a[1],b,2*n,PgR))return 0;
    for(i=0;i<n;i++)run->item[i].gid=b[2*i]+256*b[2*i+1];
    if(!t28_copy(g,a[2],b,16*n,PgR))return 0;
    for(i=0;i<n;i++){
        if(!q27_number(dm64(b+16*i),&run->item[i].x) ||
           !q27_number(dm64(b+16*i+8),&run->item[i].y))return 0;
    }
    return t28_draw(g,a[4],font,run,0,n,0);
}

static int
t28_fonts(M20Graph *g,const char *op,Mac21Word *a,Mac21Word *r)
{
    Mac26 *f=g->posix->foundation;
    Mac27 *q=g->posix->graphics;
    Mac28 *t=g->posix->text;
    M26Value *o,*v;
    T28Font *font;
    T28Face *face;
    Q27Matrix m=q27_identity;
    const char *name;
    double units;
    if(!strncmp(op,"CGContextSet",12))return t28_context(g,op+12,a);
    if(!strncmp(op,"CGDataProviderCreate",20))return t28_provider(g,op+14,a,r);
    o=m26_get(g,a[0]);
    if(!strcmp(op,"CGFontCreateWithDataProvider")){
        if(!m26_as(o,F28Provider) || !t28_charge(t,(unsigned)o->number))return 0;
        v=t28_new(g,F28Face,sizeof *face);
        if(!v)return 0;
        if(!t28_parse((T28Face *)v->bytes,o->bytes,(unsigned)o->number)){
            m26_drop(f,v);
            return 1;
        }
        t28_pin(v,o);
        t->files++;
        return m26_result(f,v,r,0);
    }
    if(!strncmp(op,"CG",2)){
        if(!o || o->kind!=(op[2]=='F'?F28Face:F28Provider))return 0;
        if(strstr(op,"Retain")){m26_hold(o);*r=o->token;return 1;}
        if(o->refs<=o->pinned)return 0;
        m26_drop(f,o);
        return 1;
    }
    op+=6;
    if(!strncmp(op,"Create",6) && strcmp(op,"CreatePathForGlyph"))return t28_create(g,op,o,a,r);
    if(!m26_as(o,F28Font))return 0;
    font=(T28Font *)o->bytes;
    face=font->face;
    if(!strcmp(op,"GetGlyphsForCharacters"))return t28_map_array(g,font,a,r);
    if(!strcmp(op,"GetAdvancesForGlyphs"))return t28_advances(g,font,a);
    if(!strcmp(op,"DrawGlyphs"))return t28_placed(g,font,a);
    if(!strcmp(op,"CreatePathForGlyph")){
        if(a[2] && !q27_matrix(g,a[2],&m))return 0;
        if(!t28_outline(t,font,(unsigned)a[1]&65535,&q->temp,&m,0))return 0;
        return !q->temp.n || q27_copy_path(q,&q->temp,0,r);
    }
    if(!strncmp(op,"Copy",4)){
        name=op[4]=='F'?(face?face->family:"Ryzova Grid"):(face?face->name:"RyzovaGrid-Regular");
        if(!*name)return 1;
        return m26_result(f,m26_blob(f,FString,(const unsigned char *)name,strlen(name)),r,0);
    }
    if(!strcmp(op,"GetUnitsPerEm")){*r=face?face->em:1000;return 1;}
    if(!strcmp(op,"GetGlyphCount")){*r=face?face->glyphs:127;return 1;}
    if(!strcmp(op,"GetSize"))return t28_fp(g,font->size);
    if(!strcmp(op,"GetAscent"))units=face?face->ascent:800;
    else if(!strcmp(op,"GetDescent"))units=face?face->descent:200;
    else if(!strcmp(op,"GetLeading"))units=face?face->gap:0;
    else if(!strcmp(op,"GetCapHeight"))units=face?face->cap:700;
    else if(!strcmp(op,"GetXHeight"))units=face?face->xheight:500;
    else if(!strcmp(op,"GetUnderlinePosition"))units=face?face->underline:-100;
    else if(!strcmp(op,"GetUnderlineThickness"))units=face?face->thick:60;
    else return 0;
    return t28_fp(g,units*t28_unit(font));
}
