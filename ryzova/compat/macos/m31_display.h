/* SPDX-License-Identifier: GPL-3.0-only */
static int
d31_open(Mac30 *ui,Mac21Word *a)
{
    Mac31 *d=ui->desktop;
    if(d->opened || !a[0] || a[0]>WsWidth || !a[1] || a[1]>WsHeight || a[2]>0xffffff)return 0;
    d->width=(unsigned)a[0];d->height=(unsigned)a[1];
    d->background=0xff000000U | ((a[2]&255)<<16) | (a[2]&0xff00) | ((a[2]>>16)&255);
    d->pixels=malloc(3*d->width*d->height);
    if(!d->pixels)return 0;
    if(b32_link.id){
        if(d->width!=b32_link.w || d->height!=b32_link.h)return 0;
        d->plane=malloc(d->width*d->height*sizeof(unsigned));
        if(!d->plane)return 0;
    }else if(d->connected){
        d->packet=malloc(WsPacket);
        if(!d->packet)return 0;
    }
    ui->screen[0]=d->width;ui->screen[1]=d->height;
    d->x=d->width/2;d->y=d->height/2;
    d->opened=1;
    return 1;
}

static void
d31_word(unsigned char *p,unsigned v)
{
    p[0]=v;p[1]=v>>8;p[2]=v>>16;p[3]=v>>24;
}

/* Keep exactly one RGB24 scanout buffer. Delta packets run across rows,
 * including the case where a packet ends partway through a pixel. */
static int
d31_flush(Mac31 *d,int *event)
{
    unsigned char *p=d->packet;
    unsigned at=0,rw=d->right-d->left,rh=d->bottom-d->top,row=3*rw;
    unsigned total=row*rh,n,off,take;
    int reply;
    d31_word(p,WsMagic);d31_word(p+4,d->width);d31_word(p+8,d->height);
    d31_word(p+12,d->frames);d31_word(p+16,d->left);d31_word(p+20,d->top);
    d31_word(p+24,rw);d31_word(p+28,rh);
    do{
        n=WsHeader;
        d31_word(p+32,at);
        while(n<WsPacket && at<total){
            off=at%row;
            take=row-off;
            if(take>WsPacket-n)take=WsPacket-n;
            memmove(p+n,d->pixels+3*((d->top+at/row)*d->width+d->left)+off,take);
            at+=take;n+=take;
        }
        if(n>WsTraffic-d->bytes)return 0;
        reply=cw_present(p,n);
        if(reply<0 || (at<total && reply!=WsAck))return 0;
        d->bytes+=n;d->packets++;
    }while(at<total);
    *event=reply;
    return 1;
}

static unsigned
d31_cursor(int x,int y,unsigned p)
{
    static const unsigned short arrow[16]={
        1,3,7,15,31,63,127,255,511,1023,63,55,99,97,192,64
    };
    if(x<0 || x>=10 || y<0 || y>=16 || !(arrow[y]&(1U<<x)))return p;
    if(!x || !y || y==15 || !(arrow[y]&(1U<<(x-1))) || !(arrow[y]&(2U<<x)) ||
       !(arrow[y+1]&(1U<<x)))return 0xffffffffU;
    return 0xff241609U;
}

/* Sample presentation geometry at one virtual instant. M29 holds premultiplied
 * rows in bottom-left space. The display owns opaque top-down scanlines. */
static int
d31_present(M20Graph *g,int *event)
{
    Mac31 *d=g->posix->desktop;
    Mac29 *ca=g->posix->animation;
    A29Window *order[M29Windows];
    Q27Matrix matrix=q27_identity;
    unsigned i,n,w=d->width,h=d->height,x,y,p,changed=0;
    unsigned char *dst;
    if(!d->opened || d->closed || d->frames>=WsFrames || !a29_clock(g) || !a29_charge(ca,w*h))return 0;
    ca->count=0;
    if(!d->suspended){
        if(!u30_update(g))return 0;
        n=a29_windows(ca,order);
        for(i=0;i<n;i++)
            if(!a29_build(ca,order[i]->root,&matrix,a29_now(g),1,w,h,0,1))return 0;
    }
    d->left=w;d->top=h;d->right=d->bottom=0;
    d->px=w;d->py=h;d->pr=d->pb=0;
    for(y=0;y<h;y++){
        memset(ca->row[0],0,w*sizeof(unsigned));
        for(i=0;i<ca->count;i=ca->nodes[i].next)
            if(!a29_row(ca,i,h-1-y,0,w,1))return 0;
        dst=d->pixels+3*y*w;
        for(x=0;x<w;x++,dst+=3){
            p=d->suspended?0xff201610U:a29_over(ca->row[0][x],d->background);
            if(!d->suspended && d->cursor && !d->hide)
                p=d31_cursor((int)x-(int)d->x,(int)y-(int)(h-1)+(int)d->y,p);
            if(d->plane){
                /* Compare the original alpha, before private backdrop and
                 * cursor blending. White over white may still hide a peer. */
                unsigned next=d->suspended?0:ca->row[0][x];
                if(!d->frames || d->plane[y*w+x]!=next){
                    d->plane[y*w+x]=next;
                    if(x<d->px)d->px=x;
                    if(x>=d->pr)d->pr=x+1;
                    if(y<d->py)d->py=y;
                    d->pb=y+1;
                }
            }
            if(d->frames && (p&255)==dst[0] && ((p>>8)&255)==dst[1] && ((p>>16)&255)==dst[2])continue;
            dst[0]=p;dst[1]=p>>8;dst[2]=p>>16;
            if(x<d->left)d->left=x;
            if(y<d->top)d->top=y;
            if(x>=d->right)d->right=x+1;
            d->bottom=y+1;
            changed++;
        }
    }
    if(!changed){d->left=d->top=0;d->skips++;}
    d->frames++;d->changed+=changed;
#ifdef M33_SHELL
    if(b32_link.shell)t35_status(g);
#endif
    if(d->plane)return b32_frame(d,event);
    return !d->connected || d31_flush(d,event);
}

static int
d31_read(M20Graph *g,Mac21Word *a,Mac21Word *r)
{
    Mac31 *d=g->posix->desktop;
    unsigned x,y,w=d->width,h=d->height;
    unsigned char *src,*row=g->posix->buf;
    uint64_t span;
    if(!d->frames || a[1]<4*w || a[1]>M22WorkLimit)return 0;
    span=(h-1)*a[1]+4*w;
    if(span>a[2] || !m22_span(g,a[0],span,PgW))return 0;
    for(y=0;y<h;y++){
        src=d->pixels+y*w*3;
        for(x=0;x<w;x++){
            row[4*x]=src[3*x];row[4*x+1]=src[3*x+1];row[4*x+2]=src[3*x+2];row[4*x+3]=255;
        }
        if(!m22_copy(g,a[0]+y*a[1],row,4*w,PgW))return 0;
    }
    *r=4*w*h;
    return 1;
}
