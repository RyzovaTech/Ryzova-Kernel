/* SPDX-License-Identifier: GPL-3.0-only */
/* Verify both private desktops and the child reply before touching a volume. */
#include "tos1_proof_io.h"

enum { Frame=8*4*4, Offset=1024*1024*1024-Frame/2 };
static unsigned char spaces[2*Frame], reply[Frame], saved[Frame];

static int
matches(unsigned char *p, int which)
{
    static const unsigned char colors[3][4]={
        {0x12,0x34,0x56,255}, {0,0,255,255}, {255,0,0,255}
    };
    for(int i=0;i<Frame;i++){
        int side=((i/4)%8)/4+1;
        if(p[i]!=colors[which==side?which:0][i%4])return 0;
    }
    return 1;
}

long
app_main(long argc,char **argv)
{
    int which;
    if((argc!=2 && argc!=3) || (argv[1][0]!='1' && argv[1][0]!='2') || argv[1][1])return 3;
    which=argv[1][0]-'0';
    if(!exact("/home/share/spaces",spaces,sizeof spaces,0) ||
       !exact("/home/share/reply",reply,Frame,0))return 1;
    if(!matches(spaces,1) || !matches(spaces+Frame,2) || !matches(reply,which))return 2;
    if(argc==2)return 0;
    if(!argv[2][0] || argv[2][1])return 3;
    if(argv[2][0]=='s'){
        long fd=call(SYS_open,(long)"/data/desktop",O_CREAT|O_EXCL|O_WRONLY,0600);
        if(fd<0 || call(SYS_lseek,fd,Offset,0)!=Offset ||
           call(SYS_write,fd,(long)reply,Frame)!=Frame ||
           call(SYS_fdatasync,fd,0,0) || call(SYS_close,fd,0,0))return 4;
    }else if(argv[2][0]!='v')return 3;
    for(int i=0;i<2;i++){
        if(!exact("/data/desktop",saved,Frame,Offset))return 5;
        if(!matches(saved,which))return 6;
    }
    return 0;
}
