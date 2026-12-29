/* SPDX-License-Identifier: GPL-3.0-only */
/* Translate only reports supplied to this session. No host input device is
 * opened. AppKit's origin is lower left and USB positive Y points down. */
static double
d31_clip(double v,unsigned span)
{
    return v<0?0:v>=span?span-1:v;
}

static int
d31_post(Mac30 *ui,U30Event *e)
{
    Mac31 *d=ui->desktop;
    unsigned i=ui->count;
    M26Value *o,*last=i?ui->queue[i-1]:NULL;
    int merge=e->type==U30Move && last && ((U30Event *)last->bytes)->type==U30Move;
    if(!d->opened || d->closed || d->suspended || (!merge && i==M30Queue))return 0;
    o=u30_value(ui,F30Event,sizeof *e);
    if(!o)return 0;
    *(U30Event *)o->bytes=*e;
    if(merge){
        /* Keep previously peeked events immutable. */
        u30_replace(ui->f,&ui->queue[i-1],o);
        d->merged++;
    }else if(!u30_post(ui,o,0)){m26_drop(ui->f,o);return 0;}
    m26_drop(ui->f,o);
    d->events++;
    return 1;
}

static int
d31_move(Mac30 *ui,double x,double y,unsigned buttons,int wheel)
{
    Mac31 *d=ui->desktop;
    U30Event e;
    unsigned old=d->buttons;
    memset(&e,0,sizeof e);
    e.x=d31_clip(x,d->width);e.y=d31_clip(y,d->height);
    e.time=d->tick/1000000.0;
    e.dx=e.x-d->x;e.dy=d->y-e.y;e.flags=d->modifiers;
    d->x=e.x;d->y=e.y;d->buttons=buttons;
    if((old^buttons)&1){
        e.type=buttons&1?U30Down:U30Up;
        if(!d31_post(ui,&e))return 0;
    }
    if((old^buttons)&2){
        e.type=buttons&2?3:4;e.button=1;
        if(!d31_post(ui,&e))return 0;
    }
    if((e.dx || e.dy) && old==buttons){
        e.type=buttons&1?U30Drag:buttons&2?7:U30Move;
        e.button=e.type==7;
        if(!d31_post(ui,&e))return 0;
    }
    if(wheel){
        e.type=22;e.wheel=wheel;e.button=0;
        if(!d31_post(ui,&e))return 0;
    }
    d->moves++;
    return 1;
}

/* Boot usages 4..56 plus navigation, mapped to Darwin virtual key numbers. */
static unsigned
d31_keycode(unsigned k)
{
    static const unsigned char keys[]={
        0,11,8,2,14,3,5,4,34,38,40,37,46,45,31,35,12,15,1,17,32,9,13,7,16,6,
        18,19,20,21,23,22,26,28,25,29,36,53,51,48,49,27,24,33,30,42,42,41,39,
        50,43,47,44,57
    };
    if(k>=4 && k<4+sizeof keys)return keys[k-4];
    if(k==76)return 117;
    if(k==79)return 124;
    if(k==80)return 123;
    if(k==81)return 125;
    if(k==82)return 126;
    return 255;
}

static unsigned
d31_scalar(unsigned k,unsigned mods)
{
    static const char plain[]="1234567890\r\033\b\t -=[]\\#;'\x60,./";
    static const char shift[]="!@#$%^&*()\r\033\b\t _+{}|~:\"~<>?";
    unsigned upper=(mods&M31Shift)!=0;
    if(k>=4 && k<=29)return ((upper!=((mods&0x10000)!=0))?'A':'a')+k-4;
    if(k==53)return upper?'~':'\x60';
    if(k>=30 && k<=56)return (unsigned char)(upper?shift:plain)[k-30];
    if(k==76)return 0xf728;
    if(k==79)return 0xf703;
    if(k==80)return 0xf702;
    if(k==81)return 0xf701;
    if(k==82)return 0xf700;
    return 0;
}

static int
d31_has(unsigned char *keys,unsigned k)
{
    unsigned i;
    for(i=2;i<8;i++)if(keys[i]==k)return 1;
    return 0;
}

static int
d31_keyboard(Mac30 *ui,unsigned char *keys)
{
    Mac31 *d=ui->desktop;
    U30Event e;
    unsigned i,j,k,pass,m=keys[0],mods=0;
    unsigned char *before,*after;
    if(keys[1])return 0;
    for(i=2;i<8;i++){
        k=keys[i];
        if(!k)continue;
        if(d31_keycode(k)==255)return 0;
        for(j=2;j<i;j++)if(keys[j]==k)return 0;
    }
    if(m&0x11)mods|=M31Control;
    if(m&0x22)mods|=M31Shift;
    if(m&0x44)mods|=M31Option;
    if(m&0x88)mods|=M31Command;
    if(d31_has(keys,57) && !d31_has(d->keys,57))d->caps=!d->caps;
    if(d->caps)mods|=0x10000;
    memset(&e,0,sizeof e);
    e.time=d->tick/1000000.0;e.flags=mods;
    if(mods!=d->modifiers){
        e.type=12;
        if(!d31_post(ui,&e))return 0;
    }
    /* Releases precede new presses. Held usages do not auto-repeat. */
    for(pass=0;pass<2;pass++){
        before=pass?d->keys:keys;
        after=pass?keys:d->keys;
        for(i=2;i<8;i++){
            k=after[i];
            if(!k || k==57 || d31_has(before,k))continue;
            e.type=pass?U30Key:U30KeyUp;
            e.key=d31_keycode(k);e.scalar=d31_scalar(k,mods);
            if(!d31_post(ui,&e))return 0;
        }
    }
    d->modifiers=mods;
    memmove(d->keys,keys,8);
    return 1;
}

static int
d31_hid(M20Graph *g,Mac21Word *a)
{
    Mac30 *ui=g->posix->ui;
    Mac31 *d=ui->desktop;
    unsigned char b[8];
    int x,y,wheel;
    if(a[3]<d->tick || (a[0]==1?a[2]!=8:a[0]!=2 || (a[2]!=3 && a[2]!=4)))return 0;
    if(!m22_copy(g,a[1],b,(unsigned)a[2],PgR))return 0;
    d->tick=a[3];d->hid++;
    if(a[0]==1)return d31_keyboard(ui,b);
    if(b[0]&~3U)return 0;
    x=b[1]<128?b[1]:b[1]-256;
    y=b[2]<128?b[2]:b[2]-256;
    wheel=a[2]==4?(b[3]<128?b[3]:b[3]-256):0;
    return d31_move(ui,d->x+x,d->y-y,b[0],wheel);
}

static int
d31_native(Mac30 *ui,unsigned event)
{
    Mac31 *d=ui->desktop;
    U30Event e;
    unsigned kind=event>>24,ch=event&0xffffff,x=event&4095,y=event>>12&4095;
    if(kind==6)return x && y;
    if(kind==1){
        if(!ch || ch>0x10ffff || (ch>=0xd800 && ch<=0xdfff))return 0;
        memset(&e,0,sizeof e);
        e.type=U30Key;e.scalar=ch;e.flags=d->modifiers;
        e.time=d->tick/1000000.0;
        return d31_post(ui,&e);
    }
    if(x>=d->width || y>=d->height || kind<2 || kind>5)return 0;
    if(kind==4)return 1;
    return d31_move(ui,x,d->height-y-1,kind==2?1:kind==3?2:0,0);
}
