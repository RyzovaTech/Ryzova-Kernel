/* SPDX-License-Identifier: GPL-3.0-only */
/* Only this process mutates the workspace. Per-client FIFO state, snapshots
 * and service names end with the session. No global name service is used. */
typedef struct B32Blob B32Blob;
typedef struct B32Peer B32Peer;
typedef struct B32Server B32Server;
struct B32Blob {
    B32Record h;
    unsigned char data[B32Bytes];
};
struct B32Peer {
    int pid,rx,tx,reaped;
    unsigned *plane;
    unsigned head,used,frames,cursor,edited,document;
    B32Blob fifo[B32Queue];
    char service[64];
};
#ifdef M33_SHELL
#include "m33_types.h"
#endif
struct B32Server {
#ifdef M33_SHELL
    S33Shell *shell;
#endif
    unsigned closing;
    B32Peer peer[B32Max+1];
    B32Blob board[3];
    T35Text decoded;
    T35Output plain;
    unsigned count,live,hidden,order[B32Max],front,capture,x,y;
    unsigned sequence,received,published,revision,reads,writes,raises;
    unsigned requests,traffic,background,closed,routed;
    unsigned char buf[B32Bytes+129];
    Mac31 screen;
};

static unsigned
b32_bit(unsigned id)
{
    return 1U<<(id-1);
}

static void
b32_focus(B32Server *s)
{
    unsigned i,id;
    s->front=0;
    for(i=s->count;i>0;i--){
        id=s->order[i-1];
        if((s->live&~s->hidden)&b32_bit(id)){s->front=id;break;}
    }
}

static unsigned
b32_raise(B32Server *s,unsigned id)
{
    unsigned i;
    if(!id || id>s->count || !(s->live&b32_bit(id)))return 0;
    for(i=0;i<s->count && s->order[i]!=id;i++)
        ;
    if(i==s->count)return 0;
    if(s->front!=id)s->raises++;
    for(;i+1<s->count;i++)s->order[i]=s->order[i+1];
    s->order[i]=id;
    s->hidden&=~b32_bit(id);
    s->front=id;
    return 1;
}

static unsigned
b32_name(B32Server *s,unsigned id,unsigned n,int publish)
{
    unsigned i,ch;
    if(!n || n>=64)return 0;
    for(i=0;i<n;i++){
        ch=s->buf[i];
        if(!(ch>='A' && ch<='Z') && !(ch>='a' && ch<='z') &&
           !(ch>='0' && ch<='9') && ch!='.' && ch!='_' && ch!='-')return 0;
    }
    s->buf[n]=0;
    for(i=1;i<=s->count;i++)
        if((s->live&b32_bit(i)) && !strcmp(s->peer[i].service,(char *)s->buf))
            return publish?i==id:i;
    if(!publish || s->peer[id].service[0])return 0;
    memmove(s->peer[id].service,s->buf,n+1);
    s->published++;
    return 1;
}

static int
b32_reply(B32Peer *c,unsigned value,unsigned a,unsigned b,unsigned char *data,unsigned n)
{
    B32Record v;
    v.op=value;v.a=a;v.b=b;v.n=n;
    return b32_io(c->tx,&v,sizeof v,1) && b32_io(c->tx,data,n,1);
}

#ifdef M33_SHELL
#include "m33_catalog.h"
#include "m33_services.h"
#include "m34_files.h"
#endif
static int
b32_service(B32Server *s,unsigned id,B32Record *q)
{
    B32Peer *c=s->peer+id,*dest;
    B32Blob *slot;
    unsigned key=q->a,n=q->n,v=0;
#ifdef M33_SHELL
    if(q->op>=D34Read && s->shell){
        if(n>=sizeof s->buf || !b32_io(c->rx,s->buf,n,0))return 0;
        s->buf[n]=0;
        return d34_service(s,id,q);
    }
#endif
    if(n>B32Bytes || !b32_io(c->rx,s->buf,n,0))return 0;
#ifdef M33_SHELL
    if(q->op>=S33Resolve)return s->shell && s33_service(s,id,q);
#endif
    switch(q->op){
    case B32List:v=s->live;break;
    case B32Hidden:v=s->hidden;break;
    case B32Front:v=s->front;break;
    case B32Raise:v=b32_raise(s,key);break;
    case B32Hide:
        if(!key || key>s->count || !(s->live&b32_bit(key)) || s->capture==key)break;
        s->hidden|=b32_bit(key);
        b32_focus(s);v=1;break;
    case B32Name:case B32Find:v=b32_name(s,id,n,q->op==B32Name);break;
    case B32Send:
        if(!key || key==id || key>s->count || !(s->live&b32_bit(key)) || !n || !q->b)break;
        dest=s->peer+key;
        if(dest->used==B32Queue)break;
        slot=&dest->fifo[(dest->head+dest->used)%B32Queue];
        slot->h.op=id;slot->h.a=q->b;slot->h.b=++s->sequence;slot->h.n=n;
        memmove(slot->data,s->buf,n);
        dest->used++;v=1;break;
    case B32Receive:
        if(!c->used)break;
        slot=&c->fifo[c->head];
        if(key<slot->h.n){v=slot->h.n;break;}
        c->head=(c->head+1)%B32Queue;
        c->used--;s->received++;
        return b32_reply(c,slot->h.op,slot->h.a,slot->h.b,slot->data,slot->h.n);
    case B32Clear:
        memset(s->board,0,sizeof s->board);
        v=++s->revision;break;
    case B32Change:v=s->revision;break;
    case B32Write:case B32Read:
        if(key==T35Best && q->op==B32Read)key=s->board[2].h.op?T35Rich:FString;
        if(key!=FString && key!=FData && key!=T35Rich)return 0;
        slot=&s->board[key==T35Rich?2:key==FData];
        if(q->op==B32Read){
            if(!slot->h.op)break;
            s->reads++;
            return b32_reply(c,1,key,0,slot->data,slot->h.n);
        }
        if(key==T35Rich){
            /* Publish both representations in a single broker turn. */
            if(!t35_decode(&s->decoded,s->buf,n) ||
               !t35_encode(&s->plain,&s->decoded,0,s->decoded.n,0))break;
            memset(s->board,0,sizeof s->board);
            s->board[0].h.op=id;s->board[0].h.n=s->plain.n;
            memmove(s->board[0].data,s->plain.bytes,s->plain.n);
        }else if(key==FString)s->board[2].h.op=0;
        memmove(slot->data,s->buf,n);
        slot->h.op=id;slot->h.n=n;
        s->revision++;s->writes++;v=1;break;
    default:return 0;
    }
    return b32_reply(c,v,0,0,NULL,0);
}

#ifdef M33_SHELL
#include "m33_render.h"
#endif
/* Clients submit a transparent premultiplied app layer. Keep local AppKit
 * window order inside each layer and compose in workspace stacking order.
 * Reuse the WS31 damage encoder for the one outer display connection. */
static int
b32_compose(B32Server *s,int *event)
{
    Mac31 *d=&s->screen;
    unsigned x,y,i,id,p,changed=0,w=d->width,h=d->height;
    unsigned char *dst=d->pixels;
    if(d->frames==WsFrames)return 0;
#ifdef M33_SHELL
    if(s->shell)s33_paint(s);
#endif
    d->left=w;d->top=h;d->right=d->bottom=0;
    for(y=0;y<h;y++)for(x=0;x<w;x++,dst+=3){
#ifdef M33_SHELL
        if(s->shell)p=s->shell->canvas[y*w+x];
        else
#endif
        {
            p=s->background;
            for(i=0;i<s->count;i++){
                id=s->order[i];
                if((s->live&~s->hidden)&b32_bit(id))p=a29_over(s->peer[id].plane[y*w+x],p);
            }
            if(s->front && s->peer[s->front].cursor)
                p=d31_cursor((int)x-(int)s->x,(int)y-(int)s->y,p);
        }
        if(d->frames && (p&255)==dst[0] && ((p>>8)&255)==dst[1] && ((p>>16)&255)==dst[2])continue;
        dst[0]=p;dst[1]=p>>8;dst[2]=p>>16;
        if(x<d->left)d->left=x;
        if(y<d->top)d->top=y;
        if(x>=d->right)d->right=x+1;
        d->bottom=y+1;changed++;
    }
    if(!changed){d->left=d->top=0;d->skips++;}
    d->frames++;d->changed+=changed;
    return d31_flush(d,event);
}

static int
b32_route(B32Server *s,unsigned event)
{
    unsigned i,id,target=0,kind=event>>24,x=event&4095,y=(event>>12)&4095;
    if(!event)s->closed=1;
    else if(kind==1)target=s->front;
    else if(kind>=2 && kind<=5){
        if(x>=s->screen.width || y>=s->screen.height)return 0;
        s->x=x;s->y=y;
        target=s->capture;
        if(!target){
            for(i=s->count;i>0;i--){
                id=s->order[i-1];
                if(!((s->live&~s->hidden)&b32_bit(id)))continue;
                /* Do not let a faint window shadow steal an adjacent click. */
                if((s->peer[id].plane[y*s->screen.width+x]>>24)>=64){target=id;break;}
            }
        }
        if(target && (kind==2 || kind==3)){
            if(!b32_raise(s,target))return 0;
            s->capture=target;
        }
        if(kind==5)s->capture=0;
    }else if(kind!=6 || !x || !y)return 0;
    if(target)s->routed++;
    for(i=1;i<=s->count;i++){
        if(!(s->live&b32_bit(i)))continue;
        if(!b32_reply(s->peer+i,(s->closing&b32_bit(i))?0:(!event || i==target)?event:B32Idle,0,0,NULL,0))return 0;
    }
    return 1;
}

/* One turn per live client per presentation, in launch order. Only the
 * broker waits for input. No worker blocks waiting for a peer's message. */
static int
b32_turn(B32Server *s,unsigned id)
{
    B32Peer *c=s->peer+id;
    B32Record q;
    B32Rect b;
    unsigned w=s->screen.width,h=s->screen.height;
    for(;;){
        if(!b32_io(c->rx,&q,sizeof q,0))return 0;
        if(q.op==B32Exit){
            if(q.a || !c->frames || q.n)return 0;
            s->live&=~b32_bit(id);
            s->hidden&=~b32_bit(id);
            if(s->capture==id)s->capture=0;
            b32_focus(s);
            return 1;
        }
        if(s->requests>=B32Limit)return 0;
        s->requests++;
        if(q.op!=B32Frame){
            if(!b32_service(s,id,&q))return 0;
            continue;
        }
        if(s->closed || q.b!=c->frames+1 || q.n>B32Traffic-s->traffic ||
           !b32_io(c->rx,&b,sizeof b,0))return 0;
        if(b.x>w || b.y>h || b.w>w-b.x || b.h>h-b.y || q.n!=4*b.w*b.h)return 0;
        if(!q.n && (b.x || b.y || b.w || b.h))return 0;
        if(!c->frames && (b.w!=w || b.h!=h))return 0;
        /* No partially received rectangle is displayed. An interrupted
         * transfer aborts the turn before b32_compose can see it. */
        if(!b32_rows(c->rx,c->plane,w,&b,0))return 0;
        if(!s->screen.frames && id==1)s->background=q.a|0xff000000U;
        c->cursor=(q.a>>24)&1;
        c->edited=(q.a>>25)&1;c->document=q.a>>26;
        c->frames++;s->traffic+=q.n;
        return 1;
    }
}
