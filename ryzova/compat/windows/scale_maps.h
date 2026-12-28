/* SPDX-License-Identifier: GPL-3.0-only */
/* File-backed Win32 sections in the paged CLI. A view is guest address space,
 * never a pointer into a host mapping. The launch owns the sources, so the
 * view remains valid after both Win32 handles close. */

static int
cli_source_info(CliSource *file,int first)
{
    uint64_t size;
#ifdef CW_PLAN9
    Dir *d=dirfstat(file->fd);
    if(!d || (d->qid.type&(QTDIR|QTMOUNT)) || d->length<0){free(d);return 0;}
    size=d->length;
    if(first)file->version=d->qid.vers;
    else if(file->version!=d->qid.vers){free(d);return 0;}
    free(d);
#else
    struct stat st;
    if(fstat(file->fd,&st)<0 || !S_ISREG(st.st_mode) || st.st_size<0)return 0;
    size=st.st_size;
    if(first)file->modified=st.st_mtim;
    else if(file->modified.tv_sec!=st.st_mtim.tv_sec ||
            file->modified.tv_nsec!=st.st_mtim.tv_nsec)return 0;
#endif
    if(first)file->size=size;
    return file->size==size && size<=UINT64_C(8589934592);
}

static int
cli_pin(CliSource *file,const char *path)
{
#ifdef CW_PLAN9
    file->fd=open((char *)path,OREAD);
#else
    file->fd=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK|O_NOCTTY);
#endif
    return file->fd>=3 && cli_source_info(file,1);
}

/* Bound logical reads and physical I/O separately. A guest cannot bypass
 * either limit by reopening, remapping or thrashing the direct-mapped cache. */
static int
cli_fetch(CliInputs *fs,CliSource *file,uint64_t offset,unsigned char *dst,unsigned n)
{
    if(offset>file->size || n>file->size-offset)return CW_MEMORY;
    if(n>CliReadLimit-fs->bytes-fs->view_bytes)return CW_BOUNDS;
    if(file->dest){
        memmove(dst,file->copy+(unsigned)offset,n);
        return CW_OK;
    }
    if(file->copy){
        if(n>CW_STREAM_LIMIT-fs->copy_bytes)return CW_BOUNDS;
        memcpy(dst,file->copy+(unsigned)offset,n);
        fs->copy_bytes+=n;
        return CW_OK;
    }
    if(!fs->frames){
        fs->frames=calloc(CliFrames,sizeof *fs->frames);
        if(!fs->frames)return CW_MEMORY;
    }
    while(n){
        unsigned within=(unsigned)(offset%SPage);
        uint64_t page=offset-within;
        unsigned slot=(unsigned)((page/SPage+(file-fs->sources))%CliFrames);
        CliFrame *frame=&fs->frames[slot];
        unsigned take=SPage-within;
        if(frame->source!=file || frame->offset!=page){
            unsigned len=file->size-page<SPage?(unsigned)(file->size-page):SPage;
            if(len>CliReadLimit-fs->fetched)return CW_BOUNDS;
            frame->source=NULL;
            if(!cli_source_info(file,0) ||
               pread_full(file->fd,(off_t)page,frame->data,len) ||
               !cli_source_info(file,0))return CW_API;
            frame->offset=page;
            frame->source=file;
            fs->loads++;
            fs->fetched+=len;
        }
        if(take>n)take=n;
        memcpy(dst,frame->data+within,take);
        offset+=take;
        dst+=take;
        n-=take;
    }
    return CW_OK;
}

/* A section handle (including a duplicate) or a surviving view pins the
 * result even after CloseHandle on the original disk and section. */
static int
cli_section_live(CliInputs *fs,CliSource *file)
{
    unsigned i;
    if(!file || !file->mappable)return 0;
    for(i=0;i<CW_FILE_HANDLES;i++)
        if(fs->handles[i].kind==CliMapping && fs->handles[i].node==file->node)return 1;
    for(i=0;i<CliViews;i++)if(fs->views[i].source==file)return 1;
    return 0;
}

static CliView *
cli_view_range(CliInputs *fs,uint64_t at,uint64_t n)
{
    unsigned i;
    for(i=0;i<CliViews;i++){
        CliView *v=&fs->views[i];
        uint64_t delta=at-v->base;
        if(v->source && delta<v->length && n<=v->length-delta)return v;
    }
    return NULL;
}

#include "scale_cow.h"

static int
cli_view_transfer(CliInputs *fs,uint64_t at,unsigned char *buf,size_t n,unsigned right)
{
    CliView *v;
    uint64_t pos;
    if(!fs || fs->fault || !(v=cli_view_range(fs,at,n)))return 0;
    if(v->cow){
        if(right!=CW_R && right!=CW_W)return 0;
        if(!buf)return 1;
        fs->fault=cli_private_transfer(fs,v,at-v->base,buf,n,right);
        return !fs->fault;
    }
    pos=v->offset+(at-v->base);
    if(right==CW_W){
        CliSource *file=v->source;
        if(!v->writable || !file->mappable || !file->copy ||
           pos>file->size || n>file->size-pos)return 0;
        if(!buf)return 1; /* Permission probes must never consume quota. */
        if(n>CW_STREAM_LIMIT-fs->charged){fs->fault=CW_BOUNDS;return 0;}
        memmove(file->copy+(unsigned)pos,buf,n);
        fs->charged+=(unsigned)n;
        fs->written+=(unsigned)n;
        fs->writes++;
        return 1;
    }
    if(right!=CW_R)return 0;
    if(!buf)return 1;
    fs->fault=cli_fetch(fs,v->source,pos,buf,(unsigned)n);
    if(fs->fault)return 0;
    fs->view_bytes+=(unsigned)n;
    return 1;
}

/* Duplicate only process-local file or section handles. A new file
 * handle shares the original open file cursor, including after a seek. */
static int
cli_duplicate(Scale *s,uint64_t *a,uint64_t *result)
{
    CliInputs *fs=s->cli->files;
    CliOpen *h,*other;
    unsigned i;
    unsigned char b[8];
    uint64_t x[3];
    if(!cli_args(s,x,3))return CW_ABI;
    if(a[0]!=UINT64_MAX || a[2]!=UINT64_MAX || (unsigned)x[1] || (unsigned)x[2]!=2)
        return cli_file_error(s,result,0,5);
    h=cli_handle(fs,a[1],CliDisk);
    if(!h)h=cli_handle(fs,a[1],CliMapping);
    if(!h)return cli_file_error(s,result,0,6);
    for(i=0;i<CW_FILE_HANDLES;i++)if(!fs->handles[i].kind)break;
    if(i==CW_FILE_HANDLES || fs->serial==UINT32_MAX)return cli_file_error(s,result,0,4);
    other=&fs->handles[i];
    *other=*h;
    other->token=UINT64_C(0x400000000)+ ++fs->serial;
    if(other->kind==CliDisk)other->cursor->refs++;
    putle(b,other->token,8);
    if(!transfer(s,a[3],b,8,CW_W))return CW_MEMORY;
    *result=1;
    return CW_OK;
}

static int
cli_map_call(Scale *s,char *f,uint64_t *a,uint64_t *result)
{
    CliInputs *fs=s->cli->files;
    CliOpen *h;
    CliSource *file;
    CliView *v;
    unsigned i,write,cow,extended;
    uint64_t x[2],size,offset,span;
    if(!strcmp(f,"FlushViewOfFile")){
        v=cli_view_range(fs,a[0],a[1]);
        if(!v)return cli_file_error(s,result,0,487);
        if(!v->source->mappable && !v->cow)return cli_file_error(s,result,0,5);
        /* No dirty private page is written back. Shared result stores
         * are already synchronous, and flushing cannot publish them. */
        *result=1;
        return s->masks[0]&(1U<<CW_FLUSH_FILE_BUFFERS)?CW_OK:CW_API;
    }
    if(!strcmp(f,"UnmapViewOfFile")){
        for(i=0;i<CliViews;i++){
            v=&fs->views[i];
            if(v->source && a[0]==v->base){
                cli_drop_private(fs,v);
                v->source=NULL;
                fs->active--;
                fs->unmapped++;
                *result=1;
                return CW_OK;
            }
        }
        return cli_file_error(s,result,0,487);
    }
    if(!strcmp(f,"CreateFileMappingW") || !strcmp(f,"CreateFileMappingA")){
        h=cli_handle(fs,a[0],CliDisk);
        if(!h)return cli_file_error(s,result,0,6);
        file=fs->nodes[h->node].file;
        write=(unsigned)a[2]==4; /* PAGE_READWRITE */
        cow=(unsigned)a[2]==8;   /* PAGE_WRITECOPY */
        if(!h->readable || !file || (file->dest && !file->mappable) ||
           (write && (!file->mappable || !h->writable)) || (cow && !file->cow) ||
           (!write && !cow && (unsigned)a[2]!=2))
            return cli_file_error(s,result,0,5);
        if(!cli_args(s,x,2))return CW_ABI;
        if(a[1] || x[1])return cli_file_error(s,result,0,50);
        size=((uint64_t)(uint32_t)a[3]<<32)|(uint32_t)x[0];
        if(!size)size=file->size;
        if(!size)return cli_file_error(s,result,0,1006);
        if(size>file->size && !write)return cli_file_error(s,result,0,5);
        for(i=0;i<CW_FILE_HANDLES;i++)if(!fs->handles[i].kind)break;
        if(i==CW_FILE_HANDLES || fs->serial==UINT32_MAX)return cli_file_error(s,result,0,4);
        if(size>file->size){
            int rc=cli_resize(fs,file,size);
            if(rc)return rc;
        }
        memset(&fs->handles[i],0,sizeof fs->handles[i]);
        fs->handles[i].kind=CliMapping;
        fs->handles[i].node=h->node;
        fs->handles[i].maximum=size;
        fs->handles[i].writable=write;
        fs->handles[i].token=UINT64_C(0x400000000)+ ++fs->serial;
        fs->maps++;
        *result=fs->handles[i].token;
        return CW_OK;
    }
    h=cli_handle(fs,a[0],CliMapping);
    if(!h)return cli_file_error(s,result,0,6);
    if(!strcmp(f,"CloseHandle")){
        h->kind=0;
        *result=1;
        return CW_OK;
    }
    extended=!strcmp(f,"MapViewOfFileEx");
    if(!cli_args(s,x,extended?2:1))return CW_ABI;
    if(extended && x[1])return cli_file_error(s,result,0,50);
    file=fs->nodes[h->node].file;
    write=(unsigned)a[1]==2 || (unsigned)a[1]==6; /* FILE_MAP_WRITE, optionally with READ */
    /* Both PAGE_READONLY and PAGE_WRITECOPY permit FILE_MAP_COPY on
     * explicitly granted inputs. Neither grants shared write access. */
    cow=(unsigned)a[1]==1;
    if((write && !h->writable) || (cow && !file->cow) ||
       (!write && !cow && (unsigned)a[1]!=4))return cli_file_error(s,result,0,5);
    offset=((uint64_t)(uint32_t)a[2]<<32)|(uint32_t)a[3];
    if(offset%CliGranularity)return cli_file_error(s,result,0,1132);
    if(offset>=h->maximum || x[0]>h->maximum-offset)return cli_file_error(s,result,0,87);
    size=x[0]?x[0]:h->maximum-offset;
    /* Retire virtual addresses on unmap so a stale pointer cannot alias a
     * subsequent view. Leave at least one guard interval between views. */
    span=(size/CliGranularity+2)*CliGranularity;
    if(fs->active==CliViews || span>CliViewEnd-fs->next_base)
        return cli_file_error(s,result,0,8);
    for(i=0;i<CliViews;i++)if(!fs->views[i].source)break;
    if(i==CliViews)return CW_BOUNDS;
    v=&fs->views[i];
    v->source=file;
    v->writable=write;
    v->cow=cow;
    fs->private_views+=cow;
    v->base=fs->next_base;
    v->length=size;
    v->offset=offset;
    fs->next_base+=span;
    fs->views_created++;
    fs->active++;
    if(fs->active>fs->peak)fs->peak=fs->active;
    *result=v->base;
    return CW_OK;
}

static void
cli_map_report(CliInputs *fs)
{
    if(!fs->paged && !fs->maps)return;
#ifdef CW_PLAN9
    fprint(2,"CW_MAP files=%ud maps=%ud views=%ud unmapped=%ud peak=%ud bytes=%ud loads=%ud fetched=%ud\n",
#else
    fprintf(stderr,"CW_MAP files=%u maps=%u views=%u unmapped=%u peak=%u bytes=%u loads=%u fetched=%u\n",
#endif
        fs->paged,fs->maps,fs->views_created,fs->unmapped,fs->peak,fs->view_bytes,fs->loads,fs->fetched);
    if(!fs->private_views)return;
#ifdef CW_PLAN9
    fprint(2,"CW_COW views=%ud pages=%ud live=%ud peak=%ud stored=%ud\n",
#else
    fprintf(stderr,"CW_COW views=%u pages=%u live=%u peak=%u stored=%u\n",
#endif
        fs->private_views,fs->allocated,fs->dirty,fs->dirty_peak,fs->stored);
}
