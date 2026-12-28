/* SPDX-License-Identifier: GPL-3.0-only */
/* Check three virtual times and the PE selection before opening any output. */
#include "tos1_proof_io.h"

enum { Width=32, Height=16, Frame=4*Width*Height, Offset=512*1024*1024-1024 };
static const unsigned char label[]={0xb8,0x0d,0xbd,0x0d,0x3d,0xd8,0x80,0xde};
enum { Tag=sizeof label, Record=Tag+Frame };
static unsigned char timeline[3*Frame], selection[Record], saved[Record];

static int
same(const unsigned char *a, const unsigned char *b, int n)
{
    for(int i=0;i<n;i++)if(a[i]!=b[i])return 0;
    return 1;
}

static int
valid(int which)
{
    for(int t=0;t<3;t++)
        for(int y=0;y<Height;y++)
            for(int x=0;x<Width;x++){
                int tile=y>=4 && y<12 && x>=12*t && x<12*t+8;
                unsigned char *p=timeline+t*Frame+4*(Width*y+x);
                if(p[0] || p[1]!=(tile?255:0) || p[2]!=(tile?0:255) || p[3]!=255)
                    return 0;
            }
    return same(selection,label,Tag) && same(selection+Tag,timeline+which*Frame,Frame);
}

long
app_main(long argc,char **argv)
{
    if((argc!=2 && argc!=3) || argv[1][0]<'0' || argv[1][0]>'2' || argv[1][1])return 3;
    if(!exact("/home/share/frames",timeline,3*Frame,0) ||
       !exact("/home/share/pick",selection,Record,0))return 1;
    if(!valid(argv[1][0]-'0'))return 2;
    if(argc==2)return 0;
    if(!argv[2][0] || argv[2][1])return 3;
    if(argv[2][0]=='s'){
        long fd=call(SYS_open,(long)"/data/frame",O_CREAT|O_EXCL|O_WRONLY,0600);
        if(fd<0 || call(SYS_lseek,fd,Offset,0)!=Offset ||
           call(SYS_write,fd,(long)selection,Record)!=Record ||
           call(SYS_fdatasync,fd,0,0) || call(SYS_close,fd,0,0))return 4;
    }else if(argv[2][0]!='v')return 3;
    /* Second pass should hit the cache without fetching either page again. */
    for(int pass=0;pass<2;pass++){
        if(!exact("/data/frame",saved,Record,Offset))return 5;
        if(!same(saved,selection,Record))return 6;
    }
    return 0;
}
