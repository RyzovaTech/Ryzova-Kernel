/* SPDX-License-Identifier: GPL-3.0-only */
/* Bounded two-generation store. All integers on disk are little endian.
 * Each page has two physical copies. A zero selector represents a hole.
 * Never overwrite a copy referenced by the current stable generation. */
enum {
    VOL_META=32768, VOL_META_V4=65536, VOL_META_V5=131072, VOL_META_V6=262144, VOL_META_V7=327680, VOL_META_V8=655360, VOL_MAP=4096, VOL_FILES=4, VOL_MAX_PAGE=32768, VOL_LINES=16
};
typedef struct VolLine {
    unsigned int page,copy;
    unsigned char data[VOL_MAX_PAGE];
} VolLine;
typedef struct Volume {
    ResourceHost *host;
    int fd,raw,lease,dirty,failed,packed;
    VolLine *cache;
    unsigned int hits,evictions;
    uint64_t limit;
    unsigned int meta,page_size,pages,waits,reads,writes;
    unsigned int refs[VOL_FILES+1],generation,barriers;
    unsigned char stable[VOL_META_V8],work[VOL_META_V8],page[VOL_MAX_PAGE];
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
static unsigned int vol_crc(Volume *v,unsigned char *p)
{
    unsigned int crc=~0U,i,j,x,table[256];
    for(i=0;i<256;i++){
        x=i;
        for(j=0;j<8;j++)x=(x>>1)^((x&1)?0xedb88320U:0);
        table[i]=x;
    }
    for(i=0;i<v->meta-4;i++)crc=table[(crc^p[i])&255]^(crc>>8);
    return ~crc;
}
static unsigned char *vol_entry(unsigned char *m,int i)
{
    return m+64+128*i;
}
/* V6 through V8 use two little-endian length words. V1 through V5 have a
 * single length word immediately followed by mode. */
static uint64_t vol_length(Volume *v,unsigned char *e)
{
    uint64_t hi=v->meta>=VOL_META_V6?vol_get(e+68):0;
    return (hi<<32)|vol_get(e+64);
}
static void vol_length_set(Volume *v,unsigned char *e,uint64_t size)
{
    vol_put(e+64,(unsigned int)size);
    if(v->meta>=VOL_META_V6)vol_put(e+68,(unsigned int)(size>>32));
}
static unsigned char *vol_mode(Volume *v,unsigned char *e)
{
    return e+(v->meta>=VOL_META_V6?72:68);
}
static int vol_name(const char *s)
{
    return *s && strlen(s)<64 && !strchr(s,'/') && strcmp(s,".") && strcmp(s,"..");
}
/* V3 through V8 use two bits per logical page. All slot starts are byte aligned.
 * V1 and V2 retain the original one-byte selectors. */
static unsigned int vol_selector(Volume *v,unsigned char *bank,unsigned int page)
{
    if(!v->packed)return bank[VOL_MAP+page];
    return (bank[VOL_MAP+page/4]>>(2*(page%4)))&3;
}
static void vol_select(Volume *v,unsigned int page,unsigned int copy)
{
    unsigned int shift=2*(page%4);
    unsigned char *p=v->work+VOL_MAP+page/4;
    if(v->packed)*p=(*p&~(3U<<shift))|(copy<<shift);
    else v->work[VOL_MAP+page]=copy;
}
static void vol_clear(Volume *v,int slot,unsigned int first)
{
    unsigned int base=slot*v->pages;
    if(v->packed){
        while(first%4){vol_select(v,base+first,0);first++;}
        memset(v->work+VOL_MAP+(base+first)/4,0,(v->pages-first)/4);
    }else memset(v->work+VOL_MAP+base+first,0,v->pages-first);
}
static int vol_valid(Volume *v,unsigned char *m,unsigned int bank)
{
    unsigned int i,j;
    unsigned char *e;
    const char *magic=v->meta==VOL_META_V8?"RYZ-L28-VOL8":
                      v->meta==VOL_META_V7?"RYZ-L27-VOL7":
                      v->meta==VOL_META_V6?"RYZ-L26-VOL6":
        v->meta==VOL_META_V5?"RYZ-L25-VOL5":
        v->meta==VOL_META_V4?"RYZ-L24-VOL4":v->packed?"RYZ-L23-VOL3":
        v->page_size==VOL_MAX_PAGE?"RYZ-L22-VOL2":"RYZ-L21-VOL1";
    if(memcmp(m,magic,12) || (vol_get(m+12)&1)!=bank ||
       vol_get(m+v->meta-4)!=vol_crc(v,m))return 0;
    for(i=0;i<VOL_FILES;i++){
        e=vol_entry(m,i);
        if(e[63] || vol_length(v,e)>v->limit || vol_get(vol_mode(v,e))>0777)return 0;
        if(!e[0])continue;
        if(!vol_name((char *)e))return 0;
        for(j=0;j<i;j++)if(!strcmp((char *)e,(char *)vol_entry(m,j)))return 0;
    }
    /* A packed selector is invalid iff both bits of any pair are set. */
    if(v->packed){
        for(i=0;i<VOL_FILES*v->pages/4;i++){
            unsigned int bits=m[VOL_MAP+i];
            if(bits & (bits>>1) & 0x55U)return 0;
        }
    }else for(i=0;i<VOL_FILES*v->pages;i++)if(vol_selector(v,m,i)>2)return 0;
    return 1;
}
/* Transfer at most 64 KiB per call. V8 uses ten chunks per bank, with
 * the CRC at the end. Only a complete inactive bank can be published. */
static int vol_bank(Volume *v,unsigned char *data,unsigned int bank,int writing)
{
    unsigned int pos,n,offset;
    for(pos=0;pos<v->meta;pos+=n){
        n=v->meta-pos;
        if(n>VOL_META_V4)n=VOL_META_V4;
        offset=bank*v->meta+pos;
        if(writing){
            if(pwrite(v->fd,data+pos,n,offset)!=n)return 0;
        }else if(pread(v->fd,data+pos,n,offset)!=n)return 0;
    }
    return 1;
}
static Volume *vol_load(ResourceHost *host,int writable,unsigned int mib,unsigned int waits,int cache)
{
    int a,b;
    Volume *v=malloc(sizeof *v);
    if(!v)return NULL;
    memset(v,0,sizeof *v);
    v->host=host;
    v->meta=mib==RYZ_STORE_MIB_V8?VOL_META_V8:
            mib==RYZ_STORE_MIB_V7?VOL_META_V7:
            mib==RYZ_STORE_MIB_V6?VOL_META_V6:
        mib==RYZ_STORE_MIB_V5?VOL_META_V5:mib==RYZ_STORE_MIB_V4?VOL_META_V4:VOL_META;
    v->packed=mib>=RYZ_STORE_MIB_V3;
    v->page_size=mib==16?4096:VOL_MAX_PAGE;
    v->limit=(uint64_t)mib*RYZ_FS_STORE_MAX;
    v->pages=v->limit/v->page_size;
    if(v->pages>(v->meta-VOL_MAP-4)/VOL_FILES*(v->packed?4:1)){free(v);return NULL;}
    if(cache){
        v->cache=malloc(VOL_LINES*sizeof(VolLine));
        if(!v->cache){free(v);return NULL;}
        memset(v->cache,0,VOL_LINES*sizeof(VolLine));
    }
    v->fd=v->raw=v->lease=-1;
    if(!vol_open(v,host,writable,waits) ||
       !vol_bank(v,v->stable,0,0) || !vol_bank(v,v->work,1,0))goto fail;
    a=vol_valid(v,v->stable,0);
    b=vol_valid(v,v->work,1);
    if(!a && !b)goto fail;
    if(b && (!a || vol_get(v->work+12)>vol_get(v->stable+12)))
        memcpy(v->stable,v->work,v->meta);
    v->generation=vol_get(v->stable+12);
    memcpy(v->work,v->stable,v->meta);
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
        vol_put(v->work+v->meta-4,vol_crc(v,v->work));
        if(!vol_bank(v,v->work,next&1,1) || !vol_flush(v))goto fail;
        memcpy(v->stable,v->work,v->meta);
        v->generation=next;
        v->dirty=0;
    }
    v->barriers++;
    return 0;
fail:
    v->failed=1;
    return -5;
}
static uint64_t vol_offset(Volume *v,unsigned int page,unsigned int copy)
{
    /* V8 groups the four slots by copy so adjacent active pages can share I/O. */
    if(v->meta==VOL_META_V8)
        return 2*v->meta+((uint64_t)(copy-1)*VOL_FILES*v->pages+page)*v->page_size;
    return 2*v->meta+((uint64_t)2*page+copy-1)*v->page_size;
}
/* Direct-mapped, private to the exclusive lease. All writes go through
 * to the inactive physical copy before updating the cached bytes. A hole
 * never reads an old cache line, including after truncate and slot reuse. */
static void vol_remember(Volume *v,VolLine *line,unsigned int page,unsigned int copy,unsigned char *data)
{
    if(!line)return;
    if(line->copy && line->page!=page)v->evictions++;
    line->page=page;line->copy=copy;
    memcpy(line->data,data,v->page_size);
}
static int vol_io(Volume *v,int slot,uint64_t pos,unsigned char *buf,size_t n,int writing)
{
    unsigned int page,off,len,copy;
    VolLine *line;
    while(n){
        page=slot*v->pages+pos/v->page_size;
        off=pos%v->page_size;
        len=v->page_size-off;
        if(len>n)len=(unsigned int)n;
        copy=vol_selector(v,v->work,page);
        line=v->cache?&v->cache[(page^(page>>11))%VOL_LINES]:NULL;
        /* Two cold, aligned pages on the same copy fit a single 64 KiB request. */
        if(!writing && v->meta==VOL_META_V8 && !off && n>=2*v->page_size &&
           copy && vol_selector(v,v->work,page+1)==copy){
            VolLine *next=v->cache?&v->cache[((page+1)^((page+1)>>11))%VOL_LINES]:NULL;
            if(!line || ((line->page!=page || line->copy!=copy) &&
                         (next->page!=page+1 || next->copy!=copy))){
                if(pread(v->fd,buf,2*v->page_size,vol_offset(v,page,copy))!=2*v->page_size)goto fail;
                v->reads++;
                vol_remember(v,line,page,copy,buf);
                vol_remember(v,next,page+1,copy,buf+v->page_size);
                buf+=2*v->page_size;pos+=2*v->page_size;n-=2*v->page_size;
                continue;
            }
        }
        if(!writing || len!=v->page_size){
            if(!copy)memset(v->page,0,v->page_size);
            else if(line && line->page==page && line->copy==copy){
                v->hits++;
                if(!writing){
                    memcpy(buf,line->data+off,len);
                    buf+=len;pos+=len;n-=len;
                    continue;
                }
                memcpy(v->page,line->data,v->page_size);
            }else{
                if(pread(v->fd,v->page,v->page_size,vol_offset(v,page,copy))!=v->page_size)goto fail;
                v->reads++;
                if(!writing)vol_remember(v,line,page,copy,v->page);
            }
        }
        if(writing){
            if(buf)memcpy(v->page+off,buf,len);
            else memset(v->page+off,0,len);
            copy=vol_selector(v,v->stable,page)==1?2:1;
            if(pwrite(v->fd,v->page,v->page_size,vol_offset(v,page,copy))!=v->page_size)goto fail;
            v->writes++;
            vol_select(v,page,copy);
            vol_remember(v,line,page,copy,v->page);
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
static int vol_resize(Volume *v,int i,uint64_t size)
{
    unsigned char *e=vol_entry(v->work,i);
    unsigned int first=(size+v->page_size-1)/v->page_size;
    if(size<vol_length(v,e)){
        if(size%v->page_size && vol_io(v,i,size,NULL,(uint64_t)first*v->page_size-size,1)<0)return -5;
        vol_clear(v,i,first);
    }
    vol_length_set(v,e,size);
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
    s->mode=i==VOL_FILES?0040700:0100000|vol_get(vol_mode(v,vol_entry(v->work,i)));
    s->size=i==VOL_FILES?0:vol_length(v,vol_entry(v->work,i));
}
static int64_t vol_call(void *context,RyzFsCall *c)
{
    Volume *v=context;
    int i,empty=-1;
    unsigned int op=c->operation;
    uint64_t size;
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
            vol_put(vol_mode(v,e),c->mode&0777);
            vol_clear(v,i,0);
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
    size=vol_length(v,e);
    switch(op){
    case RYZ_FS_UNLINK:*e=0;v->dirty=1;return 0;
    case RYZ_FS_CHMOD:vol_put(vol_mode(v,e),c->mode&0777);v->dirty=1;return 0;
    case RYZ_FS_TRUNCATE:
        if(c->offset>v->limit)return -27;
        return vol_resize(v,i,c->offset);
    case RYZ_FS_READ_OP:
        if(c->offset>=size)return 0;
        if(n>size-c->offset)n=size-(size_t)c->offset;
        break;
    case RYZ_FS_WRITE_OP:
        if(c->offset>v->limit || n>v->limit-c->offset)return -27;
        if(n && c->offset+n>size)vol_length_set(v,e,c->offset+n);
        break;
    default:return -95;
    }
    if(vol_io(v,i,c->offset,c->bytes,n,op==RYZ_FS_WRITE_OP)<0)return -5;
    return (int64_t)n;
}
