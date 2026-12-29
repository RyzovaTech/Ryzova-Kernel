/* SPDX-License-Identifier: GPL-3.0-only */
#include "input.h"

int
pointerevent(int kind,int x,int y)
{
    if(x<0 || x>4095 || y<0 || y>4095 || kind<2 || kind>7 || kind==6)return -1;
    return (kind<<24)|(y<<12)|x;
}

/* Xterm SGR mouse coordinates start at 1. Bound every numeric field and
 * discard unsupported escape sequences without feeding them to the shell. */
static int
vtevent(int (*next)(void),int w,int h,int c,int desktop)
{
    static int arrows[]={DesktopUp,DesktopDown,DesktopRight,DesktopLeft};
    int i,j,fields[3],kind;
    if(c<0 || c==3 || c==4 || c==17)return 0;
    if(c!=27)return c>0 && c<128?(KeyEvent|c):-1;
    if(next()!='[')return -1;
    c=next();
    if(c>='A' && c<='D'){
        if(desktop)return KeyEvent|arrows[c-'A'];
        return KeyEvent|"wsda"[c-'A'];
    }
    if(c!='<')return -1;
    for(i=0;i<3;i++){
        fields[i]=0;
        for(j=0;j<6;j++){
            c=next();
            if(c<'0' || c>'9')break;
            fields[i]=fields[i]*10+c-'0';
        }
        if(j==0 || j==6 || (i<2 && c!=';'))return -1;
    }
    if((c!='M' && c!='m') || fields[0]>63 || fields[1]<1 || fields[1]>Columns ||
       fields[2]<1 || fields[2]>Rows)return -1;
    kind=fields[0]&3;
    if(c=='m')kind=5;
    else if(kind==3)return -1;
    else kind=kind==0?2:kind==1?4:3;
    return pointerevent(kind,((2*fields[1]-1)*w)/(2*Columns),((2*fields[2]-1)*h)/(2*Rows));
}

int
vtinput(int (*next)(void),int w,int h)
{
    if(w<1 || w>1280 || h<1 || h>800)return -1;
    return vtevent(next,w,h,next(),0);
}

/* K22. The desktop accepts one Unicode scalar per reply. A broken prefix
 * must not consume the next key or swallow the terminal close signal. */
int
desktopinput(int (*next)(void),int w,int h)
{
    int c,n,scalar,minimum;
    if(w<1 || w>1024 || h<1 || h>800)return -1;
    c=next();
    while(c>=128){
        if(c<0xc2 || c>0xf4)return -1;
        if(c<0xe0){n=1;scalar=c&31;minimum=0x80;}
        else if(c<0xf0){n=2;scalar=c&15;minimum=0x800;}
        else{n=3;scalar=c&7;minimum=0x10000;}
        while(n){
            c=next();
            if(c<0x80 || c>0xbf)break;
            scalar=(scalar<<6)|(c&63);
            n--;
        }
        if(n)continue;
        if(scalar<minimum || scalar>0x10ffff || (scalar>=0xd800 && scalar<=0xdfff))return -1;
        return KeyEvent|scalar;
    }
    return vtevent(next,w,h,c,1);
}
