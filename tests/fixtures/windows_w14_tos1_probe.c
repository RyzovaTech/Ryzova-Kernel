/* SPDX-License-Identifier: GPL-3.0-only */
/* Hosted driver for the same descriptor, plan, attach and CPU paths as rc.
 * Only the loader and guest interpreter consume PE bytes. */
#include "api.h"
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static int read_pe(const char *path,int mode,CwInput *in) {
    int fd=open(path,O_RDONLY),status;
    if(fd<0)return -1;
    status=cw_read_image(fd,mode,in);
    close(fd);
    if(status)fprintf(stderr,"%s\n",in->error);
    return status;
}
int main(int argc,char **argv) {
    CwInput exe={0},library={0};
    CwMachine m={0};
    CwDll d={0};
    CwServices s={0};
    CwPlan p;
    CwLaunch launch={0};
    unsigned char *arena=NULL,*image=NULL,byte=0;
    int status,bindings=0,mode=CW_INPUT_PREFIX;
    if(argc!=4)return 64;
    if(!strcmp(argv[1],"cert")){
        mode=CW_INPUT_CERTIFICATE;
        bindings=CW_BIND_CERTIFICATE;
    }
    if(strcmp(argv[3],"-"))bindings|=CW_BIND_DLL;
    launch.api_mask=15;
    launch.api_mask_high[1]=0x60;
    launch.api_mask_high[3]=!strcmp(argv[1],"deny")?0x6ff:0x7e0;
    launch.console_mask=3;
    launch.command_line[0]='x';
    status=read_pe(argv[2],mode,&exe);
    if(!status)status=cw_plan_app(&exe,0,&p,0,bindings);
    if(!status && !cw_launch_allows_plan(&launch,&p))status=CW_API;
    if(!status && (bindings&CW_BIND_DLL)){
        status=read_pe(argv[3],CW_INPUT_LEGACY,&library);
        if(!status)status=cw_plan_dll(&library,&p,&d);
    }
    if(!status){
        arena=malloc(p.image_bytes+CW_STACK);
        status=cw_load_app(&exe,0,arena,p.image_bytes+CW_STACK,&m,0,bindings);
    }
    if(!status)status=cw_attach_services(&m,&s,&launch,NULL,0);
    if(!status && (bindings&CW_BIND_DLL)){
        size_t n=d.plan.image_bytes;
        image=malloc(n);
        status=cw_attach_dll(&m,&library,&d,!strcmp(argv[1],"alias")?arena:image,
                             !strcmp(argv[1],"short")?n-1:n);
        if(!status && (cw_memory(&m,d.plan.base,1,CW_R) ||
           cw_memory(&m,d.plan.base+d.targets[0],1,CW_X)))return 65;
    }
    free(library.bytes);
    free(exe.bytes);
    if(!status)status=cw_run(&m,10000);
    if(!status && (!m.exited || s.output_bytes[1]))return 66;
    if(s.dll){
        uint64_t at=d.plan.base+d.targets[0];
        if(cw_write(&m,at,&byte,1)!=CW_MEMORY ||
           cw_memory(&m,d.plan.base,1,CW_X) ||
           cw_memory(&m,d.plan.base+0x2000,1,CW_X) ||
           !!cw_memory(&m,at,1,CW_X)!=!!d.refs)return 67;
    }
    fwrite(s.output[0],1,s.output_bytes[0],stdout);
    fprintf(stderr,"%s steps=%u code=%u error=%u refs=%u packed=%zu\n",
            cw_status_name(status),m.instructions,m.exit_code,s.last_error,d.refs,exe.size);
    free(image);
    free(arena);
    return status?1:0;
}
