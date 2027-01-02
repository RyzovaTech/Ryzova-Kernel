/* SPDX-License-Identifier: GPL-3.0-only */
/* Owned, top-down straight RGBA. Conversion to the CoreGraphics layout
 * happens only at the runtime boundary. No host codec or filesystem calls. */
enum { I36Side=1024, I36Limit=2*1024*1024, I36PNG=1, I36JPEG=2 };
typedef struct I36Pixels I36Pixels;
struct I36Pixels { unsigned w,h,format; unsigned char *rgba; };

static unsigned
i36_be(const unsigned char *p,unsigned n)
{
    unsigned v=0;
    while(n--)v=v*256+*p++;
    return v;
}

static void
i36_store(unsigned char *p,unsigned v,unsigned n)
{
    while(n--){p[n]=v;v>>=8;}
}

static int
i36_size(unsigned w,unsigned h)
{
    return w && h && w<=I36Side && h<=I36Side;
}

#include "m36_deflate.h"
#include "m36_png.h"
#include "m36_jpeg.h"

static int
i36_decode(I36Pixels *im,const unsigned char *p,unsigned n)
{
    memset(im,0,sizeof *im);
    if(!p || n<8 || n>I36Limit)return 0;
    im->format=p[0]==0xff?I36JPEG:I36PNG;
    if(im->format==I36JPEG?i36_read_jpeg(im,p,n):i36_read_png(im,p,n))return 1;
    free(im->rgba);
    memset(im,0,sizeof *im);
    return 0;
}

static unsigned
i36_encode(I36Pixels *im,unsigned format,unsigned quality,unsigned char *out,unsigned cap)
{
    if(!out || !im->rgba || !i36_size(im->w,im->h) || cap>I36Limit)return 0;
    if(format==I36PNG)return i36_write_png(im,out,cap);
    if(format==I36JPEG && quality>=1 && quality<=100)return i36_write_jpeg(im,quality,out,cap);
    return 0;
}
