/* SPDX-License-Identifier: GPL-3.0-only */
/* Build the two ASCII atlases once using the M28 outline parser and
 * M27 four-by-four coverage scanner. Ryzova Grid needs no external file. */
static int
s33_font(S33Shell *d,char *path)
{
    unsigned char *bytes=malloc(M28File);
    Mac27 *q=malloc(sizeof *q);
    Mac28 *t=malloc(sizeof *t);
    T28Face face;
    T28Font font;
    Q27Matrix m;
    S33Glyph *a;
    unsigned i,j,gid,x,y;
    int len,ok=0;
    d->font=malloc(2*95*sizeof *a);
    if(!d->font || !bytes || !q || !t)goto end;
    memset(q,0,sizeof *q);memset(t,0,sizeof *t);
    len=s33_loadfd(s33_fd(path),bytes,M28File);
    if(len<=0 || !t28_parse(&face,bytes,len))goto end;
    font.face=&face;font.matrix=q27_identity;
    for(j=0;j<2;j++)for(i=32;i<=126;i++){
        font.size=j?20:14;
        a=&d->font[j*95+i-32];
        gid=t28_map(&face,i);
        m=q27_identity;m.d=-1;m.ty=j?21:17;m.tx=2;
        if(!gid || !t28_outline(t,&font,gid,&q->temp,&m,1))goto end;
        a->advance=(unsigned)(t28_advance(&font,gid)+0.5);
        if(!a->advance || a->advance>28)goto end;
        for(y=0;y<28;y++){
            if(!q27_scan(q,t->ink,t->vertices,0,28,y,0,1))goto end;
            for(x=0;x<28;x++)a->mask[y][x]=(q27_bits(q->coverage[x])*255+8)/16;
        }
    }
    ok=1;
end:
    free(bytes);free(q);free(t);
    return ok;
}

static unsigned
s33_rgb(unsigned c)
{
    return 0xff000000U|((c&255)<<16)|(c&0xff00)|((c>>16)&255);
}

static unsigned
s33_mix(unsigned a,unsigned b,unsigned k)
{
    unsigned v=256-k;
    return 0xff000000U | ((((a&0xff00ff)*v+(b&0xff00ff)*k)>>8)&0xff00ff) |
        ((((a&0xff00)*v+(b&0xff00)*k)>>8)&0xff00);
}

static void
s33_dot(S33Shell *d,int x,int y,unsigned c,unsigned alpha)
{
    unsigned *p;
    if((unsigned)x>=d->w || (unsigned)y>=d->h)return;
    p=d->canvas+y*d->w+x;
    *p=alpha>=255?c:s33_mix(*p,c,alpha);
}

static void
s33_box(S33Shell *d,int x,int y,int w,int h,int radius,unsigned color,unsigned opacity)
{
    int i,j,dx,dy,r,dist;
    unsigned c=s33_rgb(color),a;
    if(radius>w/2)radius=w/2;
    if(radius>h/2)radius=h/2;
    r=2*radius;
    for(j=0;j<h;j++){
        dy=r-1-2*(j<h/2?j:h-1-j);
        for(i=0;i<w;i++){
            dx=r-1-2*(i<w/2?i:w-1-i);
            a=opacity;
            if(dx>0 && dy>0){
                dist=dx*dx+dy*dy-r*r;
                if(dist>=2*r)continue;
                if(dist> -2*r)a=(a*(2*r-dist))/(4*r);
            }
            s33_dot(d,x+i,y+j,c,a);
        }
    }
}

static int
s33_text(S33Shell *d,int x,int y,int width,char *s,unsigned color,int big)
{
    unsigned c=s33_rgb(color),i,j,k,step,scale=big?2:1;
    S33Glyph *a;
    int end=x+width;
    while(*s){
        k=(unsigned char)*s++;
        if(k<32 || k>126){
            k='?';
            while(((unsigned char)*s&192)==128)s++;
        }
        a=d->font?d->font+big*95+k-32:NULL;
        step=a?a->advance:scale*6;
        if(x+(int)step>end)break;
        if(a){
            for(j=0;j<28;j++)for(i=0;i<28;i++)
                if(a->mask[j][i])s33_dot(d,x+(int)i-2,y+(int)j-(big?14:12),c,a->mask[j][i]);
        }else for(j=0;j<7*scale;j++)for(i=0;i<5*scale;i++)
            if(t28_grid[k-31][i/scale]&(1U<<(j/scale)))s33_dot(d,x+i,y+(int)j-(big?7:4),c,255);
        x+=step;
    }
    return x;
}

/* A layered ridgeline with an evening sky. Fixed-point coordinates keep
 * the display deterministic across the hosted and pc64 builds. */
static void
s33_wallpaper(S33Shell *d)
{
    unsigned x,y,t,u,k,bg,c,a,b,p;
    int dx,dy,z,dist;
    for(y=0;y<d->h;y++){
        t=y*1024/d->h;
        a=s33_rgb(d->theme?0x081331:0x263982);
        b=s33_rgb(d->theme?0x5964ab:0xff9994);
        bg=s33_mix(a,b,t<615?t*256/615:256);
        for(x=0;x<d->w;x++){
            u=1024*x/d->w;
            dx=(int)u-807;dy=((int)y-(int)d->h*31/100)*1024/(int)d->w;
            dist=dx*dx+dy*dy;
            k=dist<230400?(230400-dist)/900:0;
            c=s33_mix(bg,s33_rgb(d->theme?0x6170c7:0xffc78b),k*k/256);
            if(dist<2704)c=s33_mix(c,s33_rgb(d->theme?0xd6fcff:0xfff1b7),dist<2600?256:2*(2704-dist));
            z=(int)u-740;
            if((int)t>525-z*z/1250+(int)u/9)c=s33_mix(s33_rgb(0x553c90),c,95);
            z=(int)u-415;
            if((int)t>632-z*z/1200+(int)u/13)c=s33_mix(s33_rgb(0x4745a2),c,65);
            z=(int)u-690;
            if((int)t>815-z*z/940)c=s33_mix(s33_rgb(0x293d81),c,42);
            z=(int)u-275;
            if((int)t>947-z*z/1020)c=s33_mix(s33_rgb(0x152653),c,42);
            if(d->theme && dist>4000 && t<340 && ((x*7927U+y*31643U+x*y*253U)%3253<2))c=0xffefe5ef;
            p=y*d->w+x;
            d->paper[p]=c;
        }
    }
}

static void
s33_icon(S33Shell *d,int x,int y,unsigned id)
{
    static const unsigned colors[]={0x3499ef,0xee7c37,0x7562e5,0x129f93,0xd75080};
    int i;
    s33_box(d,x,y+2,42,42,12,0x132038,44);
    s33_box(d,x,y,42,42,12,colors[id],255);
    s33_box(d,x+2,y+1,38,20,10,0xffffff,26);
    if(!id){
        s33_box(d,x+7,y+10,14,12,3,0xb5efff,255);
        s33_box(d,x+7,y+13,28,18,4,0xb5efff,255);
        s33_box(d,x+7,y+17,28,15,3,0xffffff,255);
    }else if(id==1){
        s33_box(d,x+10,y+7,22,28,4,0xfff8e0,255);
        for(i=0;i<3;i++)s33_box(d,x+14,y+14+5*i,i==2?10:14,2,1,colors[id],255);
    }else if(id==2){
        s33_box(d,x+6,y+9,30,24,5,0xffffff,255);
        s33_box(d,x+10,y+13,22,16,2,0xada5ff,255);
        s33_box(d,x+22,y+15,6,6,3,0xffefac,255);
        for(i=0;i<15;i++)s33_box(d,x+10+i,y+28-(i>7?14-i:i),1,1+(i>7?14-i:i),0,0x5544ad,255);
    }else if(id==3){
        s33_box(d,x+8,y+8,26,26,13,0xffffff,255);
        s33_box(d,x+11,y+11,20,20,10,colors[id],255);
        s33_box(d,x+20,y+13,2,10,1,0xffffff,255);
        s33_box(d,x+20,y+21,7,2,1,0xffffff,255);
    }else for(i=0;i<5;i++)s33_box(d,x+9+5*i,y+8+(i-2)*(i-2)*2,4,26-(i-2)*(i-2)*4,2,0xffffff,255);
}
