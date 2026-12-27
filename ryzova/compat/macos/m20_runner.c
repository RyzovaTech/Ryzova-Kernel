/* SPDX-License-Identifier: GPL-3.0-only */
#define _POSIX_C_SOURCE 200809L
#define _FILE_OFFSET_BITS 64
#include "m20_demand.h"

int
main(int argc,char **argv)
{
    if(argc<4 || strcmp(argv[1],"--demand"))return 64;
    return m20_run(argc-2,argv+2);
}
