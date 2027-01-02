/* SPDX-License-Identifier: GPL-3.0-only */
static void
s33_open_item(B32Server *s)
{
    S33Shell *d=s->shell;
    unsigned id,k;
    if(!d->shown)return;
    k=d->row[d->selection];
    if(d->tab!=S33Apps && d->file[k].trashed){d->notice="Restore this file first";return;}
    if(d->tab==S33Apps)id=s33_request(s,k,0,NULL);
    else id=s33_request(s,s33_handler(s,k,0),k,d->file[k].name);
    if(!id)d->notice="Cannot open this item";
}

static void
s33_mark(S33Shell *d)
{
    if(!d->shown)return;
    if(d->tab==S33Apps)d->pinned^=b32_bit(d->row[d->selection]);
    else d->stars^=b32_bit(d->row[d->selection]);
}

static void
s33_choose(B32Server *s)
{
    S33Shell *d=s->shell;
    unsigned i,k,id;
    char *ext;
    if(!d->shown || d->tab==S33Apps)return;
    k=d->row[d->selection];
    id=s33_handler(s,k,s33_handler(s,k,0));
    if(!id){d->notice="No registered application";return;}
    ext=s33_suffix(d->file[k].name);
    for(i=1;i<=d->count;i++)if(s33_eq(ext,s33_suffix(d->file[i].name)))d->preferred[i]=id;
}

static void
s33_tabset(S33Shell *d,unsigned tab)
{
    d->tab=tab;d->selection=0;d->offset=0;d->query[0]=0;d->finder=1;
}

#include "m34_actions.h"

static void
s33_hide(B32Server *s)
{
    if(!s->front || s->capture)return;
    s->hidden|=b32_bit(s->front);
    b32_focus(s);
}

static void
s33_quit(B32Server *s)
{
    S33Shell *d=s->shell;
    if(s->peer[s->front].edited && d->confirm!=s->front){
        d->confirm=s->front;
        d->notice="Quit again to discard";
        return;
    }
    d->confirm=0;
    s->closing|=b32_bit(s->front);
}

static unsigned
s33_keyboard(B32Server *s,unsigned event)
{
    S33Shell *d=s->shell;
    unsigned code=event&0xffffff,n=strlen(d->query);
    if(s->capture)return event;
    d->notice=NULL;
    if(code!=23)d->confirm=0;
    if(d34_key(s,code))return B32Idle;
    if(code==6)d->finder=!d->finder;
    else if(code==12){d->theme^=1;s33_wallpaper(d);}
    else if(code==23 && s->front)s33_quit(s);
    else if(code==7)s33_hide(s);
    else if(!d->finder)return event;
    else if(code==13 || code==10)s33_open_item(s);
    else if(code==9)s33_tabset(d,(d->tab+1)%(4+d->folders));
    else if(code==16)s33_mark(d);
    else if(code==15)s33_choose(s);
    else if(code==27){
        if(n)d->query[0]=0;
        else d->finder=0;
    }else if(code==0xf700 || code==11){
        if(d->selection)d->selection--;
    }else if(code==0xf701 || code==14){
        if(d->selection+1<d->shown)d->selection++;
    }else if(code==8 || code==127){
        if(n)d->query[n-1]=0;
        d->selection=0;
    }else if(code>=32 && code<=126 && n+1<sizeof d->query){
        d->query[n]=code;d->query[n+1]=0;d->selection=0;
    }
    return B32Idle;
}

static void
s33_click(B32Server *s,unsigned x,unsigned y,int right)
{
    S33Shell *d=s->shell;
    unsigned n,id,pos,ids[B32Max+1],u,row;
    d->notice=NULL;
    if(d34_click(s,x,y))return;
    if(y<32){
        if(x>=d->w-95){d->theme^=1;s33_wallpaper(d);}
        else if(x>=d->w-164 && s->front)s33_quit(s);
        else if(x>=d->w-225 && s->front)s33_hide(s);
        else d->finder=!d->finder;
        return;
    }
    if(y>=d->h-67){
        n=s33_dock(s,ids);pos=(d->w-54*n)/2;
        if(x<pos || x>=pos+n*54)return;
        id=ids[(x-pos)/54];
        if(!id)d->finder=!d->finder;
        else if(right)d->pinned^=b32_bit(id);
        else if(!d->finder && s->front==id)s33_hide(s);
        else if(!s33_request(s,id,0,NULL))d->notice="Launch unavailable";
        return;
    }
    if(!d->finder)return;
    if(x<d->fx || x>=d->fx+d->fw || y<d->fy || y>=d->fy+d->fh){
        d->finder=0;
        return;
    }
    x-=d->fx;y-=d->fy;u=s33_left(d);
    if(y<44){
        if(x<53)d->finder=0;
        else if(x>=d->fw-142)d->query[0]=0;
        else{d->drag=1;d->dx=x;d->dy=y;}
    }else if(x<u){
        if(y<48)return;
        row=(y-48)/s33_tabs(d);
        if(row<4+d->folders)s33_tabset(d,row);
    }else if(y>=d->fh-49){
        if(x>=d->fw-113)s33_open_item(s);
        else if(x<u+96)s33_mark(d);
        else s33_choose(s);
    }else if(y>=59 && (y-59)/32<d->rows){
        row=(y-59)/32+d->offset;
        if(row>=d->shown)return;
        if(right || x>=d->fw-45){d->selection=row;s33_mark(d);}
        else if(d->selection==row)s33_open_item(s);
        else d->selection=row;
    }
}

static unsigned
s33_input(B32Server *s,unsigned event)
{
    S33Shell *d=s->shell;
    unsigned kind=event>>24,x=event&4095,y=(event>>12)&4095;
    if(kind==1)return s33_keyboard(s,event);
    if(kind<2 || kind>5 || x>=d->w || y>=d->h)return event;
    s->x=x;s->y=y;
    if((kind==2 || kind==3) && !(y<32 && x>=d->w-164 && x<d->w-95)){
        d->confirm=0;d->notice=NULL;
    }
    if(s->capture)return event;
    if(d->press){
        if(d->drag){
            d->fx=x>d->dx?x-d->dx:0;
            d->fy=y>d->dy?y-d->dy:0;
        }
        if(kind==5)d->press=d->drag=0;
        return B32Idle;
    }
    if(!d->finder && y>=32 && y<d->h-67)return event;
    if(kind==2 || kind==3){
        d->press=1;
        s33_click(s,x,y,kind==3);
    }
    return B32Idle;
}
