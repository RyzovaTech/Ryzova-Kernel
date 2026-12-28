/* SPDX-License-Identifier: GPL-3.0-only */
/* Bounded two-generation store. All integers on disk are little endian.
 * Each page has two physical copies. A zero selector represents a hole.
 * Never overwrite a copy referenced by the current stable generation. */
enum {
    VOL_META=32768, VOL_PAGE=4096, VOL_FILES=4, VOL_PAGES=4096,
    VOL_LIMIT=VOL_PAGE*VOL_PAGES, VOL_BYTES=2*(VOL_META+VOL_FILES*VOL_LIMIT)
};
typedef struct Volume {
    ResourceHost *host;
    int fd,raw,lease,dirty,failed;
    unsigned int refs[VOL_FILES+1],generation,barriers;
    unsigned char stable[VOL_META],work[VOL_META],page[VOL_PAGE];
} Volume;
#include "volume_io.h"

static unsigned int vol_get(unsigned char *p)
{
    return p[0]|p[1]<<8|p[2]<<16|(unsigned int)p[3]<<24;
}
static void vol_put(unsigned char *p,unsigned int x)
{
    p[0]=x;p[1]=x>>8;p[2]=x>>16;p[3]=x>>24;
}
static unsigned int vol_crc(unsigned char *p)
{
    unsigned int crc=~0U,i,j;
    for(i=0;i<VOL_META-4;i++){
        crc^=p[i];
        for(j=0;j<8;j++)crc=(crc>>1)^((crc&1)?0xedb88320U:0);
    }
    return ~crc;
}
static unsigned char *vol_entry(unsigned char *m,int i)
{
    return m+64+128*i;
}
static int vol_name(const char *s)
{
    return *s && strlen(s)<64 && !strchr(s,'/') && strcmp(s,".") && strcmp(s,"..");
}
static int vol_valid(unsigned char *m,unsigned int bank)
{
    unsigned int i,j;
    unsigned char *e;
    if(memcmp(m,"RYZ-L21-VOL1",12) || (vol_get(m+12)&1)!=bank ||
       vol_get(m+VOL_META-4)!=vol_crc(m))return 0;
    for(i=0;i<VOL_FILES;i++){
        e=vol_entry(m,i);
        if(e[63] || vol_get(e+64)>VOL_LIMIT || vol_get(e+68)>0777)return 0;
        if(!e[0])continue;
        if(!vol_name((char *)e))return 0;
        for(j=0;j<i;j++)if(!strcmp((char *)e,(char *)vol_entry(m,j)))return 0;
    }
    for(i=0;i<VOL_FILES*VOL_PAGES;i++)if(m[VOL_PAGE+i]>2)return 0;
    return 1;
}
static Volume *vol_load(ResourceHost *host,int writable)
{
    int a,b;
    Volume *v=malloc(sizeof *v);
    if(!v)return NULL;
    memset(v,0,sizeof *v);
    v->host=host;
    v->fd=v->raw=v->lease=-1;
    if(!vol_open(v,host,writable) ||
       pread(v->fd,v->stable,VOL_META,0)!=VOL_META ||
       pread(v->fd,v->work,VOL_META,VOL_META)!=VOL_META)goto fail;
    a=vol_valid(v->stable,0);
    b=vol_valid(v->work,1);
    if(!a && !b)goto fail;
    if(b && (!a || vol_get(v->work+12)>vol_get(v->stable+12)))
        memcpy(v->stable,v->work,VOL_META);
    v->generation=vol_get(v->stable+12);
    memcpy(v->work,v->stable,VOL_META);
    return v;
fail:
    vol_close(v);
    return NULL;
}
/* After a failed I/O the durable generation may be uncertain. Never
 * reuse either bank in that job. Reopen under a fresh exclusive lock. */
static int vol_sync(Volume *v)
{
    unsigned int next=v->generation+1;
    if(v->failed || !vol_flush(v))goto fail;
    if(v->dirty){
        if(!next)goto fail;
        vol_put(v->work+12,next);
        vol_put(v->work+VOL_META-4,vol_crc(v->work));
        if(pwrite(v->fd,v->work,VOL_META,(next&1)*VOL_META)!=VOL_META ||
           !vol_flush(v))goto fail;
        memcpy(v->stable,v->work,VOL_META);
        v->generation=next;
        v->dirty=0;
    }
    v->barriers++;
    return 0;
fail:
    v->failed=1;
    return -5;
}
static unsigned int vol_offset(unsigned int page,unsigned int copy)
{
    return 2*VOL_META+(2*page+copy-1)*VOL_PAGE;
}
static int vol_io(Volume *v,int slot,unsigned int pos,unsigned char *buf,size_t n,int writing)
{
    unsigned int page,off,len,copy;
    while(n){
        page=slot*VOL_PAGES+pos/VOL_PAGE;
        off=pos%VOL_PAGE;
        len=VOL_PAGE-off;
        if(len>n)len=(unsigned int)n;
        copy=v->work[VOL_PAGE+page];
        if(!writing || len!=VOL_PAGE){
            if(!copy)memset(v->page,0,VOL_PAGE);
            else if(pread(v->fd,v->page,VOL_PAGE,vol_offset(page,copy))!=VOL_PAGE)goto fail;
        }
        if(writing){
            if(buf)memcpy(v->page+off,buf,len);
            else memset(v->page+off,0,len);
            copy=v->stable[VOL_PAGE+page]==1?2:1;
            if(pwrite(v->fd,v->page,VOL_PAGE,vol_offset(page,copy))!=VOL_PAGE)goto fail;
            v->work[VOL_PAGE+page]=copy;
            v->dirty=1;
        }else memcpy(buf,v->page+off,len);
        pos+=len;
        if(buf)buf+=len;
        n-=len;
    }
    return 0;
fail:
    v->failed=1;
    return -5;
}
static int vol_resize(Volume *v,int i,unsigned int size)
{
    unsigned char *e=vol_entry(v->work,i);
    unsigned int first=(size+VOL_PAGE-1)/VOL_PAGE;
    if(size<vol_get(e+64)){
        if(size%VOL_PAGE && vol_io(v,i,size,NULL,first*VOL_PAGE-size,1)<0)return -5;
        memset(v->work+VOL_PAGE+i*VOL_PAGES+first,0,VOL_PAGES-first);
    }
    vol_put(e+64,size);
    v->dirty=1;
    return 0;
}
static int vol_allowed(void *context,unsigned int rights)
{
    Volume *v=context;
    return resource_host_allowed(v->host,rights);
}
static void vol_stat(Volume *v,int i,RyzFsStat *s)
{
    s->device=21;s->inode=i+1;s->mtime=v->generation;
    s->mode=i==VOL_FILES?0040700:0100000|vol_get(vol_entry(v->work,i)+68);
    s->size=i==VOL_FILES?0:vol_get(vol_entry(v->work,i)+64);
}
static int64_t vol_call(void *context,RyzFsCall *c)
{
    Volume *v=context;
    int i,empty=-1;
    unsigned int op=c->operation,size;
    unsigned char *e;
    size_t n=c->size;
    if(c->handle>=0){
        if(c->handle>VOL_FILES || !v->refs[c->handle])return -9;
        i=(int)c->handle;
        if(op==RYZ_FS_CLOSE){v->refs[i]--;return 0;}
    }else if(!c->path[0])i=VOL_FILES;
    else{
        if(!vol_name(c->path))return -36;
        for(i=0;i<VOL_FILES;i++){
            e=vol_entry(v->work,i);
            if(!strcmp(c->path,(char *)e))break;
            if(!*e && !v->refs[i])empty=i;
        }
        if(i==VOL_FILES)i=-1;
    }
    if(v->failed)return -5;
    if(op==RYZ_FS_OPEN){
        if(i>=0 && (c->flags&0300)==0300)return -17;
        if(i!=VOL_FILES && (c->flags&0200000))return -20;
        if(i==VOL_FILES && (c->flags&01003))return -21;
        if(i<0){
            if(!(c->flags&0100))return -2;
            if(empty<0)return -28;
            i=empty;
            e=vol_entry(v->work,i);
            memset(e,0,128);
            memcpy(e,c->path,strlen(c->path));
            vol_put(e+68,c->mode&0777);
            memset(v->work+VOL_PAGE+i*VOL_PAGES,0,VOL_PAGES);
            v->dirty=1;
        }
        if(c->flags&01000)vol_resize(v,i,0);
        v->refs[i]++;
        vol_stat(v,i,&c->stat);
        return i;
    }
    if(i<0)return -2;
    if(op==RYZ_FS_STAT){vol_stat(v,i,&c->stat);return 0;}
    if(op==RYZ_FS_SYNC)return vol_sync(v);
    if(op==RYZ_FS_LIST){
        if(i!=VOL_FILES)return -20;
        for(i=0;i<VOL_FILES;i++){
            e=vol_entry(v->work,i);
            if(!*e)continue;
            if(c->offset){c->offset--;continue;}
            memcpy(c->name,e,strlen((char *)e)+1);
            vol_stat(v,i,&c->stat);
            return 1;
        }
        return 0;
    }
    if(i==VOL_FILES)return -21;
    e=vol_entry(v->work,i);
    size=vol_get(e+64);
    switch(op){
    case RYZ_FS_UNLINK:*e=0;v->dirty=1;return 0;
    case RYZ_FS_CHMOD:vol_put(e+68,c->mode&0777);v->dirty=1;return 0;
    case RYZ_FS_TRUNCATE:
        if(c->offset>VOL_LIMIT)return -27;
        return vol_resize(v,i,(unsigned int)c->offset);
    case RYZ_FS_READ_OP:
        if(c->offset>=size)return 0;
        if(n>size-c->offset)n=size-(size_t)c->offset;
        break;
    case RYZ_FS_WRITE_OP:
        if(c->offset>VOL_LIMIT || n>VOL_LIMIT-c->offset)return -27;
        if(n && c->offset+n>size)vol_put(e+64,(unsigned int)(c->offset+n));
        break;
    default:return -95;
    }
    if(vol_io(v,i,(unsigned int)c->offset,c->bytes,n,op==RYZ_FS_WRITE_OP)<0)return -5;
    return (int64_t)n;
}
