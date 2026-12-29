/* SPDX-License-Identifier: GPL-3.0-only */
/* One foreground application. The interpreter has a private framed pipe,
 * never a draw descriptor, console input, shell command, or native entry. */
#include <u.h>
#include <libc.h>
#include <draw.h>
#include <event.h>
#include <keyboard.h>
#include "surface.h"
#include "input.h"
#include "wsframe.h"

static WsFrame staged;
static int desktop;

enum { Auto, Terminal, Capture, Draw, MaxFrames=4096, MaxTraffic=64*1024*1024 };
static Surface surface;
static uchar packet[MaxFrame];
static int mode,ctl=-1,active,child=-1,channel=-1;
static Image *plane;
static Rectangle viewport;
static int changed;

static int
writeall(int fd,void *buf,int n)
{
    int k;
    uchar *p=buf;
    while(n>0){
        k=write(fd,p,n>4096?4096:n);
        if(k<=0)return 0;
        p+=k;
        n-=k;
    }
    return 1;
}

static void
cleanup(void)
{
    if(channel>=0){close(channel);channel=-1;}
    if(child>0){
        postnote(PNPROC,child,"kill");
        child=-1;
    }
    if(active){
        print("\033[0m\033[?1006l\033[?1002l\033[?25h\033[?1049l");
        active=0;
    }
    if(ctl>=0){
        write(ctl,"rawoff",6);
        close(ctl);
        ctl=-1;
    }
}

static int
inputbyte(void)
{
    uchar b;
    return read(0,&b,1)==1?b:-1;
}

static int
terminalevent(void)
{
    int ev;
    do{
        if(desktop)ev=desktopinput(inputbyte,surface.width,surface.height);
        else ev=vtinput(inputbyte,surface.width,surface.height);
    }while(ev<0);
    return ev;
}

static int
terminal(void)
{
    char row[4096],*p,*end=row+sizeof row;
    uchar *a,*b;
    int i,j,x,y,z;

    if(!active){
        ctl=open("/dev/consctl",OWRITE);
        if(ctl<0 || write(ctl,"rawon",5)!=5)sysfatal("GUI console mode: %r");
        active=1;
        print("\033[?1049h\033[?25l\033[?1002h\033[?1006h\033[2J");
    }
    for(j=0;j<Rows;j++){
        p=seprint(row,end,"\033[%d;1H",j+1);
        y=(4*j+1)*surface.height/(4*Rows);
        z=(4*j+3)*surface.height/(4*Rows);
        for(i=0;i<Columns;i++){
            x=(2*i+1)*surface.width/(2*Columns);
            a=surface.rgb+3*(surface.width*y+x);
            b=surface.rgb+3*(surface.width*z+x);
            p=seprint(p,end,"\033[38;2;%d;%d;%d;48;2;%d;%d;%dm▀",a[0],a[1],a[2],b[0],b[1],b[2]);
        }
        if(!writeall(1,row,p-row))sysfatal("terminal write: %r");
    }
    print("\033[0m\033[21;1H Ryzova  |  %d x %d  |  Ctrl-Q closes this app\033[K",surface.width,surface.height);
    return terminalevent();
}

void
eresized(int reload)
{
    if(reload && getwindow(display,Refnone)<0)sysfatal("window resize: %r");
    changed=1;
}

static void
paint(void)
{
    int x,y,w,h,sw=surface.width,sh=surface.height;
    uchar *row;
    Rectangle r;

    w=Dx(screen->r);
    h=Dy(screen->r);
    if(w>MaxWidth)w=MaxWidth;
    if(h>MaxHeight)h=MaxHeight;
    if(w*sh>h*sw)w=h*sw/sh;
    else h=w*sh/sw;
    if(w<1 || h<1)sysfatal("display too small");
    viewport=rectaddpt(Rect(0,0,w,h),addpt(screen->r.min,Pt((Dx(screen->r)-w)/2,(Dy(screen->r)-h)/2)));
    if(!plane || Dx(plane->r)!=w || Dy(plane->r)!=h){
        if(plane)freeimage(plane);
        plane=allocimage(display,Rect(0,0,w,h),BGR24,0,DNofill);
        if(!plane)sysfatal("display allocation: %r");
    }
    row=malloc(w*h*3);
    if(!row)sysfatal("display buffer: %r");
    for(y=0;y<h;y++){
        for(x=0;x<w;x++)
            memmove(row+3*(y*w+x),surface.rgb+3*((y*sh/h)*sw+x*sw/w),3);
    }
    r=plane->r;
    if(loadimage(plane,r,row,w*h*3)<0)sysfatal("upload draw surface: %r");
    free(row);
    draw(screen,screen->r,display->black,nil,ZP);
    draw(screen,viewport,plane,nil,ZP);
    flushimage(display,1);
}

static int
windowevent(void)
{
    Event e;
    int kind,x,y;
    static int buttons;
    ulong type;

    paint();
    for(;;){
        type=event(&e);
        if(changed){
            changed=0;
            return ResizeEvent|(Dy(screen->r)>4095?4095:Dy(screen->r))<<12|
                   (Dx(screen->r)>4095?4095:Dx(screen->r));
        }
        if(type==Ekeyboard){
            if(e.kbdc==Kesc || e.kbdc==Kdel || e.kbdc==17 || e.kbdc==3)return 0;
            if(desktop){
                if(e.kbdc==Kleft)return KeyEvent|DesktopLeft;
                if(e.kbdc==Kright)return KeyEvent|DesktopRight;
                if(e.kbdc==Kup)return KeyEvent|DesktopUp;
                if(e.kbdc==Kdown)return KeyEvent|DesktopDown;
            }
            return KeyEvent|(e.kbdc&0x1fffff);
        }
        if(type!=Emouse)continue;
        if(!(e.mouse.buttons&7) && !buttons)continue;
        buttons=e.mouse.buttons&7;
        if(!ptinrect(e.mouse.xy,viewport)){
            if(!desktop || buttons)continue;
            /* A release in the letterbox must end guest pointer capture. */
            if(e.mouse.xy.x<viewport.min.x)e.mouse.xy.x=viewport.min.x;
            if(e.mouse.xy.y<viewport.min.y)e.mouse.xy.y=viewport.min.y;
            if(e.mouse.xy.x>=viewport.max.x)e.mouse.xy.x=viewport.max.x-1;
            if(e.mouse.xy.y>=viewport.max.y)e.mouse.xy.y=viewport.max.y-1;
        }
        x=(e.mouse.xy.x-viewport.min.x)*surface.width/Dx(viewport);
        y=(e.mouse.xy.y-viewport.min.y)*surface.height/Dy(viewport);
        kind=(buttons&1)?2:(buttons&4)?3:(buttons&2)?4:5;
        return pointerevent(kind,x,y);
    }
}

static int
nextinput(void)
{
    if(mode==Auto){
        mode=Terminal;
        if(access("/dev/draw/new",AEXIST)==0 && access("/dev/mouse",AEXIST)==0 &&
           access("/dev/cursor",AEXIST)==0 && initdraw(nil,nil,"Ryzova app")>=0){
            mode=Draw;
            einit(Emouse|Ekeyboard);
        }
    }
    if(mode==Draw)return windowevent();
    if(mode==Terminal)return terminal();
    return terminalevent();
}

/* Execute only a built-in interpreter. An rc argument is never evaluated. */
static void
launch(char **argv)
{
    int pair[2],fd;

    if(strcmp(argv[0],"/amd64/bin/compact-linux") &&
       strcmp(argv[0],"/amd64/bin/compact-windows") &&
       strcmp(argv[0],"/amd64/bin/compact-macos-m8"))sysfatal("expected Compact interpreter");
    if(strcmp(argv[1],"-G"))sysfatal("missing display grant");
    if(pipe(pair)<0)sysfatal("display pipe: %r");
    child=rfork(RFPROC|RFFDG|RFENVG|RFNAMEG);
    if(child<0)sysfatal("start GUI app: %r");
    if(child==0){
        close(pair[0]);
        if(pair[1]!=3){
            if(dup(pair[1],3)<0)_exits("display");
            close(pair[1]);
        }
        fd=open("/dev/null",ORDWR);
        if(fd<0 || dup(fd,0)<0 || dup(fd,1)<0 || dup(fd,2)<0)_exits("stdio");
        if(fd>3)close(fd);
        exec(argv[0],argv);
        _exits("exec");
    }
    close(pair[1]);
    channel=pair[0];
    atexit(cleanup);
}

void
main(int argc,char **argv)
{
    int n,closed=0;
    char reason[100];
    uint len,ev,total=0;
    Waitmsg *msg;

    if(argc<5)sysfatal("usage: ryzgui auto|tty|capture INTERPRETER -G ARGS...");
    if(!strcmp(argv[1],"auto"))mode=Auto;
    else if(!strcmp(argv[1],"tty"))mode=Terminal;
    else if(!strcmp(argv[1],"capture"))mode=Capture;
    else sysfatal("invalid display mode");
    desktop=argc>4 && !strcmp(argv[2],"/amd64/bin/compact-macos-m8") && !strcmp(argv[4],"--demand");
    launch(argv+2);
    for(;;){
        n=readn(channel,&len,4);
        if(n==0)break;
        if(n!=4 || closed || len<16 || len>MaxFrame || len>MaxTraffic-total ||
           surface.frames>=MaxFrames || readn(channel,packet,len)!=len)
            sysfatal("invalid frame or GUI budget exceeded");
        total+=len;
        if(desktop){
            n=wsreceive(&surface,&staged,packet,len);
            if(n<0)sysfatal("invalid desktop frame");
            ev=n?nextinput():WsAck;
        }else{
            if(!render(&surface,packet,len))sysfatal("invalid display list");
            ev=nextinput();
        }
        closed=!ev;
        if(write(channel,&ev,4)!=4)sysfatal("GUI response: %r");
    }
    for(;;){
        msg=wait();
        if(!msg)sysfatal("waiting for interpreter: %r");
        if(msg->pid==child)break;
        free(msg);
    }
    child=-1;
    /* Only printable status text reaches the terminal. */
    for(n=0;n<sizeof reason-1 && msg->msg[n];n++)
        reason[n]=msg->msg[n]>=32 && msg->msg[n]<127?msg->msg[n]:'?';
    reason[n]=0;
    free(msg);
    cleanup();
    if(reason[0])sysfatal("GUI application stopped after %ud frames: %s",surface.frames,reason);
    if(staged.used)sysfatal("incomplete desktop frame");
    free(staged.data);
    if(!surface.frames)sysfatal("application sent no display frames");
    if(mode==Capture){
        print("P6\n%d %d\n255\n",surface.width,surface.height);
        if(!writeall(1,surface.rgb,surface.width*surface.height*3))sysfatal("capture: %r");
        fprint(2,"W10_CAPTURE frames=%ud size=%dx%d\n",surface.frames,surface.width,surface.height);
    }
    free(surface.rgb);
    exits(nil);
}
