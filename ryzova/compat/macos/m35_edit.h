/* SPDX-License-Identifier: GPL-3.0-only */
/* A view owns its undo history, saved baseline and layout scratch. Copy a
 * candidate only after validating the complete replacement. */
typedef struct T35View T35View;
struct T35View {
    U30View view;
    M26Value *document;
    unsigned at,last,top,rows,visible,error;
    T35Text history[T35Undo],saved,part;
    T35Output output;
    double x[T35Max+1];
    unsigned row[T35Max+1];
};

static T35Text *
t35_now(T35View *v)
{
    return v->history+v->at;
}

static unsigned
t35_start(T35Text *t)
{
    return t->anchor<t->caret?t->anchor:t->caret;
}

static unsigned
t35_end(T35Text *t)
{
    return t->anchor>t->caret?t->anchor:t->caret;
}

static void
t35_cursor(T35Text *t,unsigned anchor,unsigned point)
{
    t->anchor=anchor;t->caret=point;
    t->typing=t->n?t->value[point?point-1:0]>>T35Shift:0;
}

static int
t35_dirty(T35View *v)
{
    T35Text *t=t35_now(v);
    return t->n!=v->saved.n || memcmp(t->value,v->saved.value,t->n*sizeof(unsigned));
}

static unsigned
t35_units(T35Text *t,unsigned end)
{
    unsigned i,n=end;
    for(i=0;i<end;i++)if((t->value[i]&T35Code)>65535)n++;
    return n;
}

static int
t35_range(T35Text *t,uint64_t start,uint64_t length,unsigned *lo,unsigned *hi)
{
    unsigned i,j,u=0;
    if(start>2*t->n || length>2*t->n)return 0;
    for(i=0;i<t->n && u<start;i++)u+=1+((t->value[i]&T35Code)>65535);
    if(u!=start)return 0;
    for(j=i;j<t->n && u<start+length;j++)u+=1+((t->value[j]&T35Code)>65535);
    if(u!=start+length)return 0;
    *lo=i;*hi=j;
    return 1;
}

static T35Text *
t35_change(T35View *v)
{
    if(v->at+1==T35Undo){
        memmove(v->history,v->history+1,(T35Undo-1)*sizeof(T35Text));
        v->at--;
    }
    v->history[v->at+1]=v->history[v->at];
    v->last=++v->at;
    v->view.dirty=1;v->error=0;
    return t35_now(v);
}

static int
t35_step(T35View *v,int redo)
{
    if(!v->view.editable)return 0;
    if(redo){
        if(v->at==v->last)return 0;
        v->at++;
    }else{
        if(!v->at)return 0;
        v->at--;
    }
    v->view.dirty=1;v->error=0;
    return 1;
}

static int
t35_replace(T35View *v,unsigned lo,unsigned hi,int user)
{
    T35Text *t=t35_now(v),*a=&v->part;
    unsigned i,bytes=0,c;
    if((user && !v->view.editable) || t->n-hi+lo+a->n>T35Max)return 0;
    /* Keep the complete UTF-8 string representable as an NSString. */
    if(t->n-hi+lo+a->n==T35Max){
        for(i=0;i<T35Max;i++){
            c=(i<lo?t->value[i]:i<lo+a->n?a->value[i-lo]:t->value[i-lo-a->n+hi])&T35Code;
            bytes+=1+(c>=128)+(c>=2048)+(c>=65536);
        }
        if(bytes>B32Bytes)return 0;
    }
    if(hi-lo!=a->n || memcmp(t->value+lo,a->value,a->n*sizeof(unsigned))){
        t=t35_change(v);
        memmove(t->value+lo+a->n,t->value+hi,(t->n-hi)*sizeof(unsigned));
        memmove(t->value+lo,a->value,a->n*sizeof(unsigned));
        t->n=t->n-hi+lo+a->n;
    }
    t35_cursor(t,lo+a->n,lo+a->n);
    v->view.dirty=1;
    return 1;
}

static int
t35_toggle(T35View *v,unsigned bit)
{
    T35Text *t=t35_now(v);
    unsigned i,lo=t35_start(t),hi=t35_end(t),all=T35Mask;
    if(!v->view.editable || !bit || bit>T35Mask)return 0;
    if(lo==hi)t->typing^=bit;
    else{
        for(i=lo;i<hi;i++)all&=t->value[i]>>T35Shift;
        t=t35_change(v);
        for(i=lo;i<hi;i++){
            if((all&bit)==bit)t->value[i]&=~(bit<<T35Shift);
            else t->value[i]|=bit<<T35Shift;
        }
        t->typing=t->value[hi-1]>>T35Shift;
    }
    v->view.dirty=1;
    return 1;
}

#ifdef M33_SHELL
static int t35_file(M20Graph *,T35View *,const char *,Mac21Word,Mac21Word *);
#endif
