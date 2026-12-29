/* SPDX-License-Identifier: GPL-3.0-only */
/* Private to the paged macOS display mode. Stage the entire damage region
 * before touching the visible frame. An interrupted transfer cannot publish. */
#ifdef RYZ_PLAN9
#include <ryzws.h>
#else
#include "../../../include/ryzws.h"
#include <string.h>
#endif
typedef struct WsFrame WsFrame;
struct WsFrame {
    unsigned char *data;
    unsigned used,capacity,x,y,w,h;
};

static unsigned
wsword(const unsigned char *p)
{
    return p[0]|(unsigned)p[1]<<8|(unsigned)p[2]<<16|(unsigned)p[3]<<24;
}

/* -1 invalid, 0 more packets, 1 complete */
static int
wsreceive(Surface *s,WsFrame *f,const unsigned char *p,unsigned n)
{
    unsigned w,h,x,y,rw,rh,at,total,i,off;
    unsigned char *next;
    if(n<WsHeader || n>WsPacket || wsword(p)!=WsMagic || s->frames>=WsFrames)return -1;
    w=wsword(p+4);h=wsword(p+8);
    if(!w || !h || w>WsWidth || h>WsHeight || wsword(p+12)!=s->frames+1)return -1;
    x=wsword(p+16);y=wsword(p+20);rw=wsword(p+24);rh=wsword(p+28);at=wsword(p+32);
    if(x>w || y>h || rw>w-x || rh>h-y || at!=f->used)return -1;
    if(!s->frames){
        if(x || y || rw!=w || rh!=h)return -1;
    }else if(w!=(unsigned)s->width || h!=(unsigned)s->height)return -1;
    n-=WsHeader;
    total=3*rw*rh;
    if(at>total || n>total-at)return -1;
    if(!total){
        if(x || y || rw || rh || n)return -1;
        s->frames++;
        return 1;
    }
    if(!n || (n<total-at && n!=WsPacket-WsHeader))return -1;
    if(at){
        if(f->x!=x || f->y!=y || f->w!=rw || f->h!=rh)return -1;
    }else{
        if(total>f->capacity){
            next=malloc(total);
            if(!next)return -1;
            free(f->data);
            f->data=next;
            f->capacity=total;
        }
        f->x=x;f->y=y;f->w=rw;f->h=rh;
    }
    memmove(f->data+at,p+WsHeader,n);
    f->used+=n;
    if(f->used!=total)return 0;
    if(!s->frames){
        s->rgb=malloc(total);
        if(!s->rgb)return -1;
        s->width=w;s->height=h;
    }
    for(i=0;i<rh;i++){
        off=3*((y+i)*w+x);
        memmove(s->rgb+off,f->data+3*i*rw,3*rw);
    }
    f->used=0;
    s->frames++;
    return 1;
}
