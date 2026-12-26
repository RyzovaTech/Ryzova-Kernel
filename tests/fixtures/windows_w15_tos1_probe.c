/* SPDX-License-Identifier: GPL-3.0-only */
/* Exercise the production strict linker, including rejection before entry. */
#include "api.h"
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static int snapshot(const char *path,int mode,CwInput *in) {
    int fd=open(path,O_RDONLY),status;
    if(fd<0)return -1;
    status=cw_read_image(fd,mode,in);
    close(fd);
    return status;
}
static int protected_links(CwMachine *m,CwLinks *links) {
    unsigned char value=0;
    uint32_t i,j;
    for(i=0;i<links->count;i++){
        CwDll *d=&links->modules[i];
        if(!d->pinned || d->refs<1 || cw_memory(m,d->plan.base,1,CW_X) ||
           cw_memory(m,d->plan.base+d->plan.image_bytes-1,2,CW_R))return 0;
        for(j=0;j<d->count;j++){
            uint64_t at=d->plan.base+d->targets[j];
            if(!cw_memory(m,at,1,CW_X) || cw_write(m,at,&value,1)!=CW_MEMORY)return 0;
        }
    }
    for(i=0;i<m->plan.import_count;i++){
        CwImport *entry=&m->plan.imports[i];
        uint64_t addr=0;
        unsigned char bytes[8];
        if(cw_write(m,m->plan.base+entry->iat,&value,1)!=CW_MEMORY ||
           cw_read(m,m->plan.base+entry->iat,bytes,8,CW_R))return 0;
        for(j=0;j<8;j++)addr|=(uint64_t)bytes[j]<<(8*j);
        if(entry->api==CW_DLL_IMPORT){
            if(addr!=links->targets[i] || !cw_memory(m,addr,1,CW_X))return 0;
        }else if(addr!=cw_api_token(entry->api))return 0;
    }
    return 1;
}
int main(int argc,char **argv) {
    CwInput exe={0};
    CwLinks links={0};
    CwMachine m={0};
    CwPlan plan;
    CwServices s={0};
    CwLaunch launch={0};
    unsigned char *arena=NULL;
    size_t needed=0;
    int bindings=0,status,mode=CW_INPUT_PREFIX;
    uint32_t i;
    if(argc<3 || argc>3+(int)CW_LINK_LIMIT)return 64;
    links.count=(uint32_t)argc-3;
    if(!strcmp(argv[1],"cert")){mode=CW_INPUT_CERTIFICATE;bindings=CW_BIND_CERTIFICATE;}
    if(!strcmp(argv[1],"sections"))mode=CW_INPUT_SECTIONS;
    launch.api_mask=7;
    launch.api_mask_high[1]=0x60;
    launch.api_mask_high[3]=0x220;
    launch.console_mask=3;
    launch.command_line[0]='x';
    if(!strcmp(argv[1],"deny"))launch.api_mask=5;
    status=snapshot(argv[2],mode,&exe);
    for(i=0;i<links.count && !status;i++)
        status=snapshot(argv[3+i],CW_INPUT_LEGACY,&links.files[i]);
    if(!status)status=cw_plan_linked(&exe,&plan,bindings,&links);
    if(!status){
        needed=(size_t)plan.image_bytes+CW_STACK+links.bytes;
        arena=malloc(needed);
        if(!arena)return 65;
        if(!strcmp(argv[1],"mutate"))links.files[0].bytes[0]=0;
        if(!strcmp(argv[1],"corrupt"))memset(links.targets,0xff,sizeof(links.targets));
        if(!strcmp(argv[1],"short"))needed--;
        status=cw_start_linked(&exe,bindings,&links,!strcmp(argv[1],"alias")?exe.bytes:arena,
                               needed,&m,&s,&launch,NULL,0);
    }
    free(exe.bytes);
    for(i=0;i<links.count;i++)free(links.files[i].bytes);
    if(status && (m.image || m.services || s.bound_machine || links.active || m.instructions))return 66;
    if(!status){
        if(!protected_links(&m,&links))return 67;
        status=cw_run(&m,!strcmp(argv[1],"budget")?4:10000);
        if(!protected_links(&m,&links))return 68;
        if(!status && (!m.exited || s.output_bytes[1]))return 69;
    }
    fwrite(s.output[0],1,s.output_bytes[0],stdout);
    fprintf(stderr,"%s steps=%u code=%u error=%u active=%u bytes=%u imports=%u\n",
            cw_status_name(status),m.instructions,m.exit_code,s.last_error,links.active,
            links.bytes,m.plan.import_count);
    free(arena);
    return status?1:0;
}
