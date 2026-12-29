/* SPDX-License-Identifier: GPL-3.0-only */
/* Host the same private display consumer as ryzgui. In stream mode the
 * peer supplies one little-endian W10 response per complete RGB frame. */
#define _POSIX_C_SOURCE 200809L
#define _FILE_OFFSET_BITS 64
#include "../../ryzova/compat/macos/m20_demand.h"
#include "../../sys/src/cmd/ryzgui/surface.h"
#include "../../sys/src/cmd/ryzgui/wsframe.h"
#include "../../sys/src/cmd/ryzgui/input.h"

static Surface screen;
static WsFrame stage;
static int stream,closed;

static int
nextbyte(void)
{
    return getchar();
}

static int
emit(void)
{
    unsigned n=3*screen.width*screen.height;
    printf("P6\n%d %d\n255\n",screen.width,screen.height);
    return fwrite(screen.rgb,1,n,stdout)==n && !fflush(stdout);
}

static int
exchange(const unsigned char *p,unsigned n)
{
    unsigned char b[4];
    int ev;
    if(closed)return -1;
    ev=wsreceive(&screen,&stage,p,n);
    if(ev<0)return -1;
    if(!ev)return WsAck;
    if(stream){
        if(!emit() || fread(b,1,4,stdin)!=4)return -1;
        ev=(int)wsword(b);
        if(ev<0 || ev>0x07ffffff)return -1;
    }else do ev=desktopinput(nextbyte,screen.width,screen.height);while(ev<0);
    closed=!ev;
    return ev;
}

int
main(int argc,char **argv)
{
    int rc;
    if(argc<5 || strcmp(argv[2],"--demand"))return 64;
    stream=!strcmp(argv[1],"--stream");
    if(!stream && strcmp(argv[1],"--capture"))return 64;
    cw_present=exchange;
    rc=m20_run(argc-3,argv+3);
    if(!rc && (!screen.frames || stage.used || (!stream && !emit())))rc=65;
    free(screen.rgb);free(stage.data);
    return rc;
}
