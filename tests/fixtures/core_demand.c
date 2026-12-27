/* SPDX-License-Identifier: GPL-3.0-only */
#define _POSIX_C_SOURCE 200809L
#define _FILE_OFFSET_BITS 64
#define K13_MACH
#define MAC_NATIVE_XML
#include "../../ryzova/compat/macos/bundle.c"
#include "../../ryzova/compat/macos/universal.h"
#include "../../ryzova/compat/windows/demand.h"

int main(int argc,char **argv)
{
    if(argc<4 || (strcmp(argv[1],"pe") && strcmp(argv[1],"mach")))return 64;
    return dm_run(!strcmp(argv[1],"mach"),argc-2,argv+2);
}
