/* SPDX-License-Identifier: GPL-3.0-only */
/* Private parent/worker channel, used only between copies of this launcher.
 * These fixed-width native words and copied bytes never contain handles or
 * virtual addresses. Only the parent has the ryzgui endpoint. */
#include "m32_workspace.h"
#ifndef CW_PLAN9
#include <signal.h>
#include <sys/wait.h>
#include <errno.h>
#endif
enum {
    B32Frame=1,B32Exit,B32List,B32Front,B32Raise,B32Hide,B32Name,B32Find,
    B32Send,B32Receive,B32Clear,B32Change,B32Write,B32Read,B32Hidden,
    S33Resolve,S33Launch,S33Open,S33Next,S33Read,S33Identity,S33Pin,
    B32Max=RYZ_WS_CLIENTS,B32Queue=RYZ_WS_INBOX,B32Bytes=RYZ_WS_PAYLOAD,
    B32Limit=16384,B32Traffic=256*1024*1024,B32Idle=0x06001001
};
typedef struct B32Record B32Record;
typedef struct B32Link B32Link;
struct B32Record { unsigned op,a,b,n; };
struct B32Link {
    int rx,tx;
    unsigned id,count,w,h,shell,edited,document;
};
static B32Link b32_link;

static int
b32_io(int fd,void *data,unsigned n,int send)
{
    unsigned char *p=data;
    unsigned part;
    long k;
    while(n){
        part=n>4096?4096:n;
        k=send?write(fd,p,part):read(fd,p,part);
#ifndef CW_PLAN9
        if(k<0 && errno==EINTR)continue;
#endif
        if(k<=0)return 0;
        p+=k;n-=k;
    }
    return 1;
}

static int
b32_request(B32Record *reply,unsigned op,unsigned a,unsigned b,void *data,unsigned n,
            unsigned char *out,unsigned capacity)
{
    B32Record req;
    req.op=op;req.a=a;req.b=b;req.n=n;
    return b32_io(b32_link.tx,&req,sizeof req,1) && b32_io(b32_link.tx,data,n,1) &&
           b32_io(b32_link.rx,reply,sizeof *reply,0) && reply->n<=capacity &&
           b32_io(b32_link.rx,out,reply->n,0);
}

typedef struct B32Rect B32Rect;
struct B32Rect { unsigned x,y,w,h; };

static int
b32_rows(int fd,unsigned *pixels,unsigned stride,B32Rect *b,int send)
{
    unsigned i;
    if(!b->w)return 1;
    pixels+=b->y*stride+b->x;
    if(stride==b->w)return b32_io(fd,pixels,4*stride*b->h,send);
    for(i=0;i<b->h;i++)
        if(!b32_io(fd,pixels+i*stride,4*b->w,send))return 0;
    return 1;
}

static int
b32_frame(Mac31 *d,int *event)
{
    B32Record q,r;
    B32Rect b;
    memset(&b,0,sizeof b);
    if(d->pr){
        b.x=d->px;b.y=d->py;
        b.w=d->pr-d->px;b.h=d->pb-d->py;
    }
    q.op=B32Frame;q.a=d->background&0xffffff;
    if(d->cursor && !d->hide && !d->suspended)q.a|=0x1000000U;
    /* Frame flags carry a dirty bit and an optional volume slot (1..32).
     * The parent rechecks the slot before using it for restoration. */
    if(b32_link.shell)q.a|=(b32_link.edited<<25)|(b32_link.document<<26);
    q.b=d->frames;q.n=4*b.w*b.h;
    if(!b32_io(b32_link.tx,&q,sizeof q,1) || !b32_io(b32_link.tx,&b,sizeof b,1) ||
       !b32_rows(b32_link.tx,d->plane,d->width,&b,1) ||
       !b32_io(b32_link.rx,&r,sizeof r,0) || r.n || r.op>0x06ffffffU)return 0;
    *event=(int)r.op;
    return 1;
}
