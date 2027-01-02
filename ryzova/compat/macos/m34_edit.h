/* SPDX-License-Identifier: GPL-3.0-only */
/* Shared buffer for NSDocument instances and the Finder text panel.
 * The last successful save is independent of the bounded undo ring. */
enum {
    D34History=12, D34Path=128,
    D34Read=S33Pin+1,D34List,D34Create,D34Save,D34Copy,D34Move,D34Trash,D34Restore,
    D34New,D34Rename,D34Editor,D34Menu,D34Confirm
};
typedef struct D34Buffer D34Buffer;
typedef struct D34Edit D34Edit;
struct D34Buffer {
    unsigned length,cursor;
    unsigned char data[B32Bytes+1];
};
struct D34Edit {
    unsigned id,revision,at,top;
    char name[D34Path];
    D34Buffer saved,history[D34History];
};

static D34Buffer *
d34_current(D34Edit *e)
{
    return e->history+e->at;
}

static int
d34_dirty(D34Edit *e)
{
    D34Buffer *b=d34_current(e);
    return b->length!=e->saved.length || memcmp(b->data,e->saved.data,b->length)!=0;
}

static void
d34_set(D34Buffer *b,const unsigned char *data,unsigned n)
{
    if(n)memmove(b->data,data,n);
    b->length=b->cursor=n;
    b->data[n]=0;
}

static void
d34_load(D34Edit *e,unsigned id,unsigned rev,const char *name,const unsigned char *data,unsigned n)
{
    e->id=id;e->revision=rev;e->at=e->top=0;
    memmove(e->name,name,strlen(name)+1);
    d34_set(&e->saved,data,n);
    e->history[0]=e->saved;
}

static D34Buffer *
d34_change(D34Edit *e)
{
    if(e->at+1==D34History){
        memmove(e->history,e->history+1,(D34History-1)*sizeof(D34Buffer));
        e->at--;
    }
    e->history[e->at+1]=e->history[e->at];
    e->top=++e->at;
    return d34_current(e);
}

static int
d34_step(D34Edit *e,int redo)
{
    if(redo){
        if(e->at==e->top)return 0;
        e->at++;
    }else{
        if(!e->at)return 0;
        e->at--;
    }
    return 1;
}

static int
d34_utf8(const unsigned char *p,unsigned n)
{
    const unsigned char *end=p+n;
    while(p<end)if(compact_utf8_next(&p,end)<=0)return 0;
    return 1;
}
