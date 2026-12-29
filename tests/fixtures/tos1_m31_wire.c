/* SPDX-License-Identifier: GPL-3.0-only */
#include <stdlib.h>
#include <assert.h>
#include "../../sys/src/cmd/ryzgui/surface.h"
#include "../../sys/src/cmd/ryzgui/wsframe.h"

static unsigned char packet[WsPacket];
static void
set(unsigned off,unsigned v)
{
    unsigned i;
    for(i=0;i<4;i++)packet[off+i]=v>>(8*i);
}

int
main(void)
{
    Surface s={0};
    WsFrame f={0};
    unsigned tail=192*128*3-(WsPacket-WsHeader);
    set(0,WsMagic);set(4,192);set(8,128);set(12,1);set(24,192);set(28,128);
    assert(wsreceive(&s,&f,packet,WsPacket-1)==-1);
    assert(wsreceive(&s,&f,packet,WsPacket)==0);
    assert(!s.rgb && !s.frames);
    assert(wsreceive(&s,&f,packet,WsPacket)==-1);
    set(32,WsPacket-WsHeader);
    assert(wsreceive(&s,&f,packet,WsHeader+tail+1)==-1);
    assert(wsreceive(&s,&f,packet,WsHeader+tail)==1);
    assert(s.frames==1 && s.rgb && !s.rgb[0]);
    set(12,2);set(32,0);
    memset(packet+WsHeader,97,WsPacket-WsHeader);
    assert(wsreceive(&s,&f,packet,WsPacket)==0);
    assert(!s.rgb[0] && s.frames==1);
    set(32,WsPacket-WsHeader);set(24,191);
    assert(wsreceive(&s,&f,packet,WsHeader+tail-384)==-1);
    set(24,192);set(12,3);
    assert(wsreceive(&s,&f,packet,WsHeader+tail)==-1);
    set(12,2);
    assert(wsreceive(&s,&f,packet,WsHeader+tail)==1);
    assert(s.rgb[0]==97 && s.rgb[192*128*3-1]==97);
    set(12,3);set(32,0);set(24,1);set(28,1);set(16,191);set(20,127);
    packet[WsHeader]=31;
    assert(wsreceive(&s,&f,packet,WsHeader+3)==1);
    assert(s.rgb[192*128*3-3]==31 && s.rgb[0]==97);
    set(12,4);set(16,192);
    assert(wsreceive(&s,&f,packet,WsHeader+3)==-1);
    set(16,0);set(20,0);set(24,0);set(28,0);
    assert(wsreceive(&s,&f,packet,WsHeader)==1 && s.frames==4);
    free(f.data);
    free(s.rgb);
    return 0;
}
