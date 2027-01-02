/* SPDX-License-Identifier: GPL-3.0-only */
#include "m33_draw.h"

static int
s33_contains(char *s,char *q)
{
    char *a,*b;
    if(!*q)return 1;
    for(;*s;s++){
        for(a=s,b=q;*a && *b && s33_lower(*a)==s33_lower(*b);a++,b++)
            ;
        if(!*b)return 1;
    }
    return 0;
}

static char *
s33_tab(S33Shell *d,unsigned tab)
{
    static char *names[]={"Documents","Recents","Favorites","Applications"};
    return tab<=S33Apps?names[tab]:d->folder[tab-S33Apps];
}

static unsigned
s33_left(S33Shell *d)
{
    return d->fw>=570?160:116;
}

static unsigned
s33_tabs(S33Shell *d)
{
    return (d->fh-58)/(4+d->folders)<34?(d->fh-58)/(4+d->folders):34;
}

static void
s33_layout(B32Server *s)
{
    S33Shell *d=s->shell;
    unsigned i,key;
    d->fw=d->w>730?690:d->w-40;
    d->fh=d->h>524?394:d->h-120;
    d->rows=(d->fh-112)/32;
    if(d->fx>d->w-d->fw)d->fx=d->w-d->fw;
    if(d->fy<36)d->fy=36;
    if(d->fy>d->h-74-d->fh)d->fy=d->h-74-d->fh;
    d->shown=0;
    if(d->tab==S33Apps){
        for(i=1;i<=s->count;i++)if(s33_contains(d->app[i].title,d->query))d->row[d->shown++]=i;
    }else for(i=1;i<=(d->tab==S33Recent?S33Slots:d->count);i++){
        key=d->tab==S33Recent?d->recent[i-1]:i;
        if(!key || (d->tab==S33Stars && !(d->stars&b32_bit(key))))continue;
        if(d->file[key].trashed){
            if(d->tab!=S33Apps+d->folders)continue;
        }else if(d->tab>S33Apps && d->file[key].folder!=d->tab-S33Apps)continue;
        if(s33_contains(d->file[key].name,d->query))d->row[d->shown++]=key;
    }
    if(d->selection>=d->shown)d->selection=d->shown?d->shown-1:0;
    if(d->offset>d->selection)d->offset=d->selection;
    if(d->selection>=d->offset+d->rows)d->offset=d->selection+1-d->rows;
}

/* Dock position zero always belongs to Finder. Unpinned applications
 * remain visible while running. Input and paint use the same ordering. */
static unsigned
s33_dock(B32Server *s,unsigned *ids)
{
    unsigned i,n=1;
    ids[0]=0;
    for(i=1;i<=s->count;i++)
        if(s->shell->pinned&b32_bit(i))ids[n++]=i;
    for(i=1;i<=s->count;i++)
        if((s->live&~s->shell->pinned)&b32_bit(i))ids[n++]=i;
    return n;
}

static char *
s33_size(unsigned bytes,char *out)
{
    char *p=out+10;
    *p=0;*--p='B';*--p=' ';
    do{*--p='0'+bytes%10;bytes/=10;}while(bytes);
    return p;
}

static void
s33_finder(B32Server *s)
{
    S33Shell *d=s->shell;
    int x=d->fx,y=d->fy,w=d->fw,h=d->fh,left=s33_left(d),r=x+w,u=x+left,t,tabs=s33_tabs(d);
    unsigned i,k,sel,key,id=0,isapp=d->tab==S33Apps,accent=0x4055c9,ink=0x202b51;
    char *name,*kind,buf[12];
    for(i=0;i<10;i++)s33_box(d,x-(int)i,y+6-(int)i,w+2*i,h+2*i,14+i,0x12122c,7);
    s33_box(d,x,y,w,h,15,0xfafaff,255);
    s33_box(d,x,y,left,h,15,0xe9ebfa,255);
    s33_box(d,u-15,y,15,h,0,0xe9ebfa,255);
    s33_box(d,u,y,1,h,0,0xd7dbee,255);
    s33_box(d,x+16,y+18,12,12,6,0xf36d6b,255);
    s33_box(d,x+35,y+18,12,12,6,0xf3b84e,255);
    s33_box(d,x+54,y+18,12,12,6,0x4dbe90,255);
    for(i=0;i<=S33Apps+d->folders;i++){
        t=y+48+i*tabs;
        if(i==d->tab)s33_box(d,x+8,t,left-16,tabs-2,7,accent,255);
        if(left>120){
            s33_box(d,x+19,t+tabs/2-6,13,11,3,i==d->tab?0xffffff:0x7187df,255);
            s33_box(d,x+19,t+tabs/2-8,7,6,2,i==d->tab?0xffffff:0x7187df,255);
        }
        s33_text(d,x+(left>120?41:15),t+tabs/2-1,left-(left>120?51:24),s33_tab(d,i),i==d->tab?0xffffff:ink,0);
    }
    s33_text(d,u+18,y+27,w-left-154,s33_tab(d,d->tab),ink,1);
    s33_box(d,r-142,y+13,126,28,8,0xebedf8,255);
    s33_box(d,r-132,y+21,10,10,5,0x667499,255);
    s33_box(d,r-130,y+23,6,6,3,0xebedf8,255);
    s33_box(d,r-124,y+29,4,3,1,0x667499,255);
    s33_text(d,r-113,y+27,90,*d->query?d->query:"Search",*d->query?ink:0x68769d,0);
    s33_box(d,u+1,y+51,w-left-2,1,0,0xe4e7f4,255);
    if(!d->shown)s33_text(d,u+24,y+80,240,"No matching items",0x606888,0);
    for(i=0;i<d->rows && i+d->offset<d->shown;i++){
        k=d->row[i+d->offset];sel=i+d->offset==d->selection;t=y+59+32*i;
        if(sel || i%2)s33_box(d,u+9,t,w-left-18,30,6,sel?0xdce5ff:0xf1f3fb,255);
        name=isapp?d->app[k].title:d->file[k].name;
        if(isapp){
            kind=(s->live&b32_bit(k))?((s->hidden&b32_bit(k))?"Hidden":"Running"):"Ready";
            id=k;
        }else{
            id=s33_handler(s,k,0);
            kind=id?d->app[id].title:"No handler";
        }
        s33_box(d,u+20,t+6,15,18,3,isapp?0x776be4:id==2?0xa26bda:0x5591e6,255);
        s33_box(d,u+23,t+11,9,2,1,0xffffff,220);
        s33_box(d,u+23,t+15,7,2,1,0xffffff,220);
        s33_text(d,u+46,t+15,w-left-(w>=570?260:190),name,ink,0);
        s33_text(d,r-(w>=570?204:136),t+15,92,kind,0x566287,0);
        if(!isapp && w>=570)s33_text(d,r-107,t+15,58,s33_size(d->file[k].picture?d->file[k].pictureBytes:d->file[k].bytes,buf),0x667499,0);
        if((isapp?d->pinned:d->stars)&b32_bit(k))
            s33_box(d,r-33,t+10,10,10,5,isapp?accent:0xef9f2d,255);
    }
    if(d->shown>d->rows)s33_box(d,r-7,y+59+(32*d->rows*d->offset)/d->shown,3,32*d->rows*d->rows/d->shown,1,0x95a3c8,255);
    t=y+h-47;
    s33_box(d,u+1,t-6,w-left-2,1,0,0xe4e7f4,255);
    if(!d->shown)return;
    key=d->row[d->selection];
    id=isapp?key:s33_handler(s,key,0);
    if(isapp)name=d->pinned&b32_bit(key)?"Unpin":"Pin";
    else name=d->stars&b32_bit(key)?"Unstar":"Star";
    s33_box(d,u+15,t+3,72,30,8,0xe8ecfc,255);
    s33_text(d,u+29,t+18,56,name,accent,0);
    if(isapp){
        s33_text(d,u+105,t+18,w-left-225,d->app[key].key,0x667499,0);
    }else{
        s33_text(d,u+103,t+18,w-left-220,"Open with",0x667499,0);
        if(w>=570)s33_text(d,u+183,t+18,w-left-300,id?d->app[id].title:"None",accent,0);
    }
    s33_box(d,r-108,t+3,90,30,8,id?accent:0x8790ab,255);
    s33_text(d,r-83,t+18,59,isapp?"Launch":"Open",0xffffff,0);
}

static unsigned d34_next(D34Buffer *,unsigned);
#include "m34_draw.h"

static void
s33_paint(B32Server *s)
{
    S33Shell *d=s->shell;
    unsigned i,id,j,p,n,ids[B32Max+1],w=d->w,h=d->h;
    int x,y;
    memmove(d->canvas,d->paper,w*h*sizeof(unsigned));
    for(i=0;i<s->count;i++){
        id=s->order[i];
        if(!((s->live&~s->hidden)&b32_bit(id)))continue;
        for(j=0;j<w*h;j++){
            p=s->peer[id].plane[j];
            if(p)d->canvas[j]=a29_over(p,d->canvas[j]);
        }
    }
    if(d->finder){
        s33_finder(s);
        if(d->volume)d34_panel(d);
    }
    s33_box(d,0,0,w,32,0,0x111b40,215);
    for(i=0;i<3;i++)s33_box(d,18+6*i,9+3*i,4,15-3*i,1,0xffdb8e,255);
    s33_text(d,46,16,76,"RYZOVA",0xffffff,0);
    s33_text(d,131,16,116,d->finder||!s->front?"Finder":d->app[s->front].title,0xffffff,0);
    if(w>=650)s33_text(d,256,16,145,d->fd<0?"Guest desktop":"Local desktop",0xd4dcff,0);
    if(s->front){
        s33_text(d,w-210,16,55,"Hide",0xffffff,0);
        s33_text(d,w-151,16,55,"Quit",0xffffff,0);
    }
    s33_text(d,w-83,16,76,d->theme?"Sunset":"Night",0xffe3ab,0);
    n=s33_dock(s,ids);x=(w-54*n)/2;y=h-59;
    s33_box(d,x-9,y-8,n*54+18,60,20,0xffffff,124);
    s33_box(d,x-8,y-7,n*54+16,58,19,0x0f1b42,178);
    for(i=0;i<n;i++,x+=54){
        id=ids[i];
        s33_icon(d,x+6,y,id);
        if(!id || (s->live&b32_bit(id)))
            s33_box(d,x+19,y+45,16,3,1,(!id?d->finder:!d->finder && id==s->front)?0x8ff9ed:0xc6cce3,255);
    }
    if(d->notice){
        s33_box(d,w-229,40,215,34,9,0x222c54,248);
        s33_text(d,w-214,57,194,d->notice,0xffffff,0);
    }
    for(i=0;i<16 && s->y+i<h;i++)for(j=0;j<10 && s->x+j<w;j++){
        p=(s->y+i)*w+s->x+j;
        d->canvas[p]=d31_cursor(j,i,d->canvas[p]);
    }
}
