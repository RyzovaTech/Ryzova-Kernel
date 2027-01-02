/* SPDX-License-Identifier: GPL-3.0-only */
/* Pipe probe for independent file readers and malformed streams. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../../ryzova/compat/macos/m36_pixels.h"

static unsigned char input[I36Limit+1],output[I36Limit];

int
main(int argc,char **argv)
{
    I36Pixels im;
    unsigned n=fread(input,1,sizeof input,stdin),size;
    if(argc<2 || !i36_decode(&im,input,n))return 2;
    if(!strcmp(argv[1],"raw")){
        size=im.w*im.h*4;
        printf("%u %u\n",im.w,im.h);
        if(fwrite(im.rgba,1,size,stdout)!=size)return 3;
    }else{
        size=i36_encode(&im,!strcmp(argv[1],"png")?I36PNG:I36JPEG,
            argc>2?(unsigned)atoi(argv[2]):85,output,argc>3?(unsigned)atoi(argv[3]):I36Limit);
        if(!size){free(im.rgba);return 4;}
        if(fwrite(output,1,size,stdout)!=size)return 3;
    }
    free(im.rgba);
    return 0;
}
