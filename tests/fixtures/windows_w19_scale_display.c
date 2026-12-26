/* SPDX-License-Identifier: GPL-3.0-only */
/* Render the runtime's real display packet using the same parser as ryzgui. */
#include "runtime.h"
#include "surface.h"
#include <stdio.h>
#include <stdlib.h>

int cw_scale(int,char **);
static Surface output;

static int capture(const unsigned char *packet,unsigned n)
{
    return render(&output,packet,n)?0:-1;
}

int main(int argc,char **argv)
{
    int rc;
    if(argc>1 && !strcmp(argv[1],"-G")){
        cw_present=capture;
        argc--;argv++;
    }
    rc=cw_scale(argc-1,argv+1);
    if(!rc && cw_present){
        if(output.frames!=1)rc=65;
        else{
            printf("P6\n%d %d\n255\n",output.width,output.height);
            fwrite(output.rgb,3,(size_t)output.width*output.height,stdout);
        }
    }
    free(output.rgb);
    return rc;
}
