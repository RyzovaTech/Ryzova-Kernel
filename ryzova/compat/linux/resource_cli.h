/* SPDX-License-Identifier: GPL-3.0-only */
/* Explicit launcher capabilities; never populated by guest input. */
#ifndef RYZ_PLAN9
#include <sys/file.h>
#endif
#include "resource_volume.h"
typedef struct ResourceCLI {
    int volume,wait_volume,cache_volume;
    Volume *disk;
    RyzFsResources resources;RyzFsMount mounts[RYZ_FS_MOUNTS];ResourceHost hosts[RYZ_FS_MOUNTS];
    RyzFsView views[16];char *mounts_text[RYZ_FS_MOUNTS],*views_text[16],*control;
    unsigned int opened;
    const char *store_path;
#ifdef RYZ_PLAN9
    int marker;
    char marker_path[1024];
#endif
} ResourceCLI;
static int resource_cli_mib(ResourceCLI *c,const char *value)
{
    if(c->resources.store_mib)return 0;
    if(!strcmp(value,"160")){c->resources.store_mib=RYZ_STORE_MIB_V2;return 1;}
    if(!strcmp(value,"576")){c->resources.store_mib=RYZ_STORE_MIB_V3;return 1;}
    if(!strcmp(value,"1152")){c->resources.store_mib=RYZ_STORE_MIB_V4;return 1;}
    if(!strcmp(value,"2304")){c->resources.store_mib=RYZ_STORE_MIB_V5;return 1;}
    if(!strcmp(value,"4608")){c->resources.store_mib=RYZ_STORE_MIB_V6;return 1;}
    if(!strcmp(value,"9216")){c->resources.store_mib=RYZ_STORE_MIB_V7;return 1;}
    if(!strcmp(value,"18432")){c->resources.store_mib=RYZ_STORE_MIB_V8;return 1;}
    if(!strcmp(value,"16")){c->resources.store_mib=16;return 1;}
    if(value[0]<'2' || value[0]>'8' || value[1])return 0;
    c->resources.store_mib=(unsigned int)(value[0]-'0');
    return 1;
}
/* The larger budget is available only for the new labelled volume.
 * A waiting contender must acquire the lease before reading either bank. */
static int resource_cli_volume_valid(ResourceCLI *c)
{
    unsigned int mib=c->resources.store_mib;
    if(c->wait_volume==2 && mib!=RYZ_STORE_MIB_V4 && mib!=RYZ_STORE_MIB_V5 && mib!=RYZ_STORE_MIB_V6 && mib!=RYZ_STORE_MIB_V7 && mib!=RYZ_STORE_MIB_V8)return 0;
    if(c->cache_volume && (!c->volume || mib<RYZ_STORE_MIB_V3))return 0;
    if(!c->volume)return !c->wait_volume && mib<RYZ_STORE_MIB_V2;
    return mib==16 || mib==RYZ_STORE_MIB_V2 || mib==RYZ_STORE_MIB_V3 ||
           mib==RYZ_STORE_MIB_V4 || mib==RYZ_STORE_MIB_V5 || mib==RYZ_STORE_MIB_V6 || mib==RYZ_STORE_MIB_V7 || mib==RYZ_STORE_MIB_V8;
}
/* The lock is a launcher resource, never a guest descriptor. Only one
 * mount may be writable. Readers using this option serialize too. */
static int resource_cli_lock(ResourceCLI *c)
{
    size_t i;
    unsigned int index=0;
    ResourceHost *h;
    for(i=0;i<c->opened;i++){
        if(!strcmp(c->mounts[i].path,c->store_path)){
            if(index)return 0;
            index=(unsigned int)i+1;
        }else if(c->mounts[i].rights&RYZ_FS_WRITE)return 0;
    }
    if(!index)return 0;
    h=&c->hosts[index-1];
    if(c->volume){
        RyzFsMount *m=&c->mounts[index-1];
        c->disk=vol_load(h,m->rights&RYZ_FS_WRITE,c->resources.store_mib,
                         c->wait_volume==2?6000:c->wait_volume?500:0,c->cache_volume);
        if(!c->disk)return 0;
        m->context=c->disk;
        m->allowed=vol_allowed;
        m->call=vol_call;
        c->resources.store=index;
        return 1;
    }
#ifdef RYZ_PLAN9
    /* OEXCL never truncates an existing marker. A stale marker after a
     * system crash requires operator inspection, never timeout takeover. */
    if(!host_path(h,RYZ_STORE_MARKER,c->marker_path))return 0;
    c->marker=create(c->marker_path,OWRITE|OEXCL|ORCLOSE,0600);
    if(c->marker<0)return 0;
    h->locked=1;
#else
    if(flock(h->root,LOCK_EX|LOCK_NB))return 0;
#endif
    c->resources.store=index;
    return 1;
}
static int resource_cli_prepare(ResourceCLI *c)
{
    size_t i;char *text,*eq,*colon,*end;unsigned long r,w;
    c->resources.mounts=c->mounts;c->resources.views=c->views;
    for(i=0;i<c->resources.view_count;i++){
        text=c->views_text[i];colon=strchr(text,':');if(!colon)return 0;*colon++=0;
        r=strtoul(colon,&end,10);if(*end!=':')return 0;w=strtoul(end+1,&end,10);if(*end || r>15 || w>15 || (w&~r))return 0;
        c->views[i].executable=text;c->views[i].read_mask=(unsigned int)r;c->views[i].write_mask=(unsigned int)w;
    }
    for(i=0;i<c->resources.count;i++){
        text=c->mounts_text[i];colon=strchr(text,':');if(!colon)return 0;*colon++=0;
        if(strcmp(text,"r") && strcmp(text,"rw"))return 0;
        eq=strchr(colon,'=');if(!eq || !eq[1])return 0;*eq++=0;
        if(!resource_host_open(&c->hosts[i],eq,c->control))return 0;
        c->opened++;
        c->mounts[i].path=colon;c->mounts[i].rights=!strcmp(text,"rw")?3:1;
        c->mounts[i].allowed=resource_host_allowed;c->mounts[i].call=resource_host_call;c->mounts[i].context=&c->hosts[i];
    }
    return !c->store_path || resource_cli_lock(c);
}
/* Publish remaining changes only on a successful exit. */
static int resource_cli_finish(ResourceCLI *c)
{
    Volume *v=c->disk;
    if(!v)return 1;
    if(v->failed || (v->dirty && (!vol_allowed(v,RYZ_FS_WRITE) || vol_sync(v))))return 0;
#ifdef RYZ_PLAN9
    fprint(2,"COMPACT_VOLUME generation=%ud barriers=%ud storage=virtio-scsi waits=%ud reads=%ud writes=%ud hits=%ud evictions=%ud cache_bytes=%ud\n",
           v->generation,v->barriers,v->waits,v->reads,v->writes,
           v->hits,v->evictions,v->cache?VOL_LINES*VOL_MAX_PAGE:0U);
#else
    fprintf(stderr,"COMPACT_VOLUME generation=%u barriers=%u storage=image waits=%u reads=%u writes=%u hits=%u evictions=%u cache_bytes=%u\n",
            v->generation,v->barriers,v->waits,v->reads,v->writes,
           v->hits,v->evictions,v->cache?VOL_LINES*VOL_MAX_PAGE:0U);
#endif
    return 1;
}
static void resource_cli_close(ResourceCLI *c)
{
    unsigned int i;
    for(i=0;i<c->opened;i++)resource_host_close(&c->hosts[i]);
#ifdef RYZ_PLAN9
    if(c->resources.store && !c->disk)close(c->marker);
#endif
    if(c->disk){vol_close(c->disk);c->disk=NULL;}
    c->resources.store=0;
    c->opened=0;
}
