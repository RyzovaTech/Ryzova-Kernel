/* SPDX-License-Identifier: GPL-3.0-only */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "surface.h"
#include "input.h"
static unsigned capture(const unsigned *,unsigned);
#define RZ_HOST_PRESENT capture
#define main sketch
#include "../../examples/w10/sketch.c"
#undef main

static Surface s;
static int nextbyte(void){return getchar();}
static unsigned
capture(const unsigned *p,unsigned n)
{
    int input;
    assert(render(&s,(const unsigned char *)p,n));
    assert(s.frames<128);
    do input=vtinput(nextbyte,s.width,s.height);while(input<0);
    return (unsigned)input;
}

static void
test_bounds(void)
{
    RzFrame f;
    unsigned data[128]={0},n,i;
    unsigned char *p=(unsigned char *)data,*old;
    rz_begin(&f,data,128,8,8,0xff000000);
    rz_box(&f,-1,-1,4,4,0,0x80ff0000);
    rz_line(&f,-32768,6,32767,6,0xff00ff00);
    assert(render(&s,p,f.used*4));
    assert(s.rgb[0]==128 && s.rgb[1]==0 && s.rgb[2]==0);
    assert(s.rgb[3*(6*8+7)+1]==255);
    old=s.rgb;
    n=f.used*4;
    for(i=0;i<n;i++)if(i!=16 && i!=36)assert(!render(&s,p,i));
    assert(!render(&s,p,MaxFrame+4));
    data[2]=MaxHeight+1;
    assert(!render(&s,p,n));
    data[2]=8;
    data[4]=99;
    assert(!render(&s,p,n));
    assert(s.frames==1 && old==s.rgb && old[0]==128);
    rz_begin(&f,data,128,8,8,0xff000000);
    rz_text(&f,0,0,1,0xffffffff,"bad\033");
    assert(!render(&s,p,f.used*4));
    rz_begin(&f,data,128,8,8,0xff000000);
    assert(rz_pixels(&f,0,0,3,3,1));
    assert(!render(&s,p,4*f.used-4));
    data[6]=0xffffffff;
    assert(!render(&s,p,4*f.used));
    rz_begin(&f,data,128,8,8,0xff000000);
    for(i=0;i<9;i++)rz_box(&f,0,0,1280,800,0,0xff888888);
    assert(!render(&s,p,f.used*4));
    rz_begin(&f,data,4,8,8,0xff000000);
    rz_box(&f,0,0,2,2,0,0xffffffff);
    assert(f.error && !rz_present(&f));
    assert(pointerevent(2,-1,0)<0 && pointerevent(3,4096,0)<0);
    assert(s.frames==1 && s.rgb==old && old[0]==128);
}

int main(int argc,char **argv)
{
    if(argc>1 && !strcmp(argv[1],"bounds"))test_bounds();
    else if(argc>1 && !strcmp(argv[1],"desktop")){
        int val;
        do{val=desktopinput(nextbyte,384,240);printf("%d\n",val);}while(val);
    }else if(argc>1 && !strcmp(argv[1],"events")){
        int val;
        do{val=vtinput(nextbyte,384,240);printf("%d\n",val);}while(val);
    }else{
        assert(!sketch());
        fprintf(stderr,"frames=%u\n",s.frames);
        printf("P6\n%d %d\n255\n",s.width,s.height);
        assert(fwrite(s.rgb,3,s.width*s.height,stdout)==(size_t)(s.width*s.height));
    }
    free(s.rgb);
    return 0;
}
