/* SPDX-License-Identifier: GPL-3.0-only */
/* Painting, click placement and line navigation use the same wrapped
 * rows. A trailing newline has a caret position on its own empty row. */
static T28Font
t35_font(T35View *v,unsigned style)
{
    T28Font font;
    font.matrix=q27_identity;
    font.face=v->view.font?((T28Font *)v->view.font->bytes)->face:NULL;
    font.size=(style&T35Heading)?24:16;
    if(style&T35Italic)font.matrix.c=0.21;
    return font;
}

static void
t35_layout(T35View *v)
{
    T35Text *t=t35_now(v);
    unsigned i,row=0,c,style,word=0;
    double x=12,right=v->view.bounds[2]-12,advance;
    T28Font f;
    for(i=0;i<t->n;i++){
        c=t->value[i]&T35Code;
        style=t->value[i]>>T35Shift;
        f=t35_font(v,style);
        advance=c==9?32:t28_advance(&f,t28_map(f.face,c))+(style&T35Bold?0.6:0);
        if(c!=10 && x>12 && x+advance>right){
            if(word && word<=i && v->x[word-1]>12 && c!=32)i=word-1;
            else i--;
            word=0;x=12;row++;
            continue;
        }
        v->row[i]=row;v->x[i]=x;
        if(c==10){x=12;word=0;row++;}
        else{
            x+=advance;
            if(c==32 || c==9)word=i+1;
        }
    }
    v->x[i]=x;v->row[i]=row;
    v->rows=row+1;
    v->visible=v->view.bounds[3]>=48?(unsigned)((v->view.bounds[3]-14)/34):1;
    row=v->row[t->caret];
    if(v->top>row)v->top=row;
    if(row>=v->top+v->visible)v->top=row+1-v->visible;
    if(v->top+v->visible>v->rows)v->top=v->rows>v->visible?v->rows-v->visible:0;
}

static unsigned
t35_hit(T35View *v,unsigned row,double x)
{
    unsigned i,n=t35_now(v)->n;
    for(i=0;i<n;i++){
        if(v->row[i]<row)continue;
        if(v->row[i+1]!=row || x<(v->x[i]+v->x[i+1])/2)break;
    }
    return i;
}

static int
t35_mouse(T35View *v,double *p,U30Event *e)
{
    T35Text *t=t35_now(v);
    double y=v->view.bounds[3]-p[1]+v->view.bounds[1]-7;
    unsigned row,at;
    if(!v->view.selectable || e->type==U30Up)return 1;
    t35_layout(v);
    row=y<0?(v->top?v->top-1:0):v->top+(unsigned)(y/34);
    at=t35_hit(v,row,p[0]-v->view.bounds[0]);
    t35_cursor(t,e->type==U30Down && !(e->flags&M31Shift)?at:t->anchor,at);
    v->view.dirty=1;
    return 1;
}

static int
t35_paint(M20Graph *g,T35View *v,Q27Value *bitmap,int focused)
{
    Q27Context *ctx=bitmap->ptr;
    T35Text *t=t35_now(v);
    T28Run *run=&g->posix->text->scratch;
    T28Item *item=run->item;
    T28Font font;
    unsigned i,ch,style,row,lo=t35_start(t),hi=t35_end(t);
    double x,y,w,height=ctx->surface.h;
    t35_layout(v);
    for(i=0;i<=t->n;i++){
        row=v->row[i];
        if(row<v->top || row>=v->top+v->visible)continue;
        x=v->x[i];y=height-33-34*(row-v->top);
        if(focused && lo==hi && i==lo && v->view.editable &&
           !u30_shape(g,ctx,v->view.tint,0,x,y-5,1.5,26))return 0;
        if(i==t->n)break;
        ch=t->value[i]&T35Code;
        style=t->value[i]>>T35Shift;
        font=t35_font(v,style);
        item->x=x;item->y=y;item->gid=t28_map(font.face,ch);
        w=v->row[i+1]==row?v->x[i+1]-x:ch==10?7:t28_advance(&font,item->gid);
        if(lo<=i && i<hi && !u30_shape(g,ctx,focused?0xfff8e3bdU:0xffebe6e3U,0,x,y-6,w,30))return 0;
        if(ch==10 || ch==9)continue;
        ctx->states[0].fill=v->view.ink;
        if(!t28_draw(g,bitmap->id,&font,run,0,1,0))return 0;
        if(style&T35Bold){
            item->x+=0.85;
            if(!t28_draw(g,bitmap->id,&font,run,0,1,0))return 0;
        }
        if((style&T35Underline) && !u30_shape(g,ctx,v->view.ink,0,x,y-2,w,1))return 0;
        if((style&T35Strike) && !u30_shape(g,ctx,v->view.ink,0,x,y+font.size*0.28,w,1.4))return 0;
    }
    if(v->rows>v->visible){
        double track=height-12;
        if(!u30_shape(g,ctx,0xffc5b4aaU,0,ctx->surface.w-5,
              6+track*(v->rows-v->visible-v->top)/v->rows,3,track*v->visible/v->rows))return 0;
    }
    return 1;
}
