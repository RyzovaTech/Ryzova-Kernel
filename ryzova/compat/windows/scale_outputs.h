/* SPDX-License-Identifier: GPL-3.0-only */
/* Results live in the private drive until all guest work has succeeded.
 * Only the trusted launcher can name a destination or a directory member. */
static int
cli_destination(const char *name)
{
    unsigned i;
    if(!name || !*name || *name=='.')return 0;
    for(i=0;name[i];i++){
        unsigned c=name[i];
        if(i>=63 || !((c>='a' && c<='z') || (c>='A' && c<='Z') ||
           (c>='0' && c<='9') || c=='.' || c=='-' || c=='_'))return 0;
    }
    return 1;
}

static int
cli_visible(CliSource *file)
{
    return !file || !file->dest || file->created;
}

/* Grow lazily. Keep the total allocation bounded even across deletion
 * and renames. A private mapping resolves the source anew on every access. */
static int
cli_buffer(CliInputs *fs,CliSource *file,unsigned need)
{
    unsigned char *p;
    unsigned cap=file->capacity?file->capacity:CW_FILE_LIMIT;
    if(need<=file->capacity)return 1;
    while(cap<need)cap*=2;
    if(cap-file->capacity>2*fs->write_limit-fs->reserved)return 0;
    p=realloc(file->copy,cap);
    if(!p)return 0;
    fs->reserved+=cap-file->capacity;
    file->capacity=cap;
    file->copy=p;
    return 1;
}

/* Charge holes too. Shrinking never refunds work or exposes stale bytes. */
static int
cli_resize(CliInputs *fs,CliSource *file,uint64_t end)
{
    if(end>fs->file_limit)return CW_BOUNDS;
    if(end>file->size){
        unsigned gap=(unsigned)(end-file->size);
        if(gap>fs->write_limit-fs->charged)return CW_BOUNDS;
        if(!cli_buffer(fs,file,(unsigned)end))return CW_MEMORY;
        memset(file->copy+(unsigned)file->size,0,gap);
        fs->charged+=gap;
    }
    file->size=end;
    return CW_OK;
}

static int
cli_file_write(Scale *s,CliOpen *h,uint64_t at,unsigned n)
{
    CliInputs *fs=s->cli->files;
    CliSource *file=fs->nodes[h->node].file;
    uint64_t pos=h->cursor->position;
    unsigned done=0;
    if(!h->writable || !file || !file->dest)return CW_API;
    if(!n)return CW_OK;
    if(pos>fs->file_limit || n>fs->file_limit-pos || n>fs->write_limit-fs->charged)
        return CW_BOUNDS;
    if(!cli_buffer(fs,file,(unsigned)pos+n))return CW_MEMORY;
    fs->charged+=n;
    if(pos>file->size){
        int rc=cli_resize(fs,file,pos);
        if(rc)return rc;
    }
    /* A transfer fault aborts the entire job, including any earlier writes. */
    if(at>=CliViewBase && at<CliViewEnd){
        /* A view of this same output can overlap the destination by more
         * than one transfer chunk. Resolve it in a single memmove. */
        if(!cli_view_transfer(fs,at,file->copy+(unsigned)pos,n,CW_R))return CW_MEMORY;
        done=n;
    }
    while(done<n){
        unsigned take=n-done;
        if(take>CW_FILE_LIMIT)take=CW_FILE_LIMIT;
        if(at+done<at || !transfer(s,at+done,file->copy+(unsigned)pos+done,take,CW_R))
            return CW_MEMORY;
        done+=take;
    }
    h->cursor->position=pos+n;
    if(file->size<pos+n)file->size=pos+n;
    fs->writes++;
    fs->written+=n;
    return CW_OK;
}

/* No delete-pending objects. A mutation requires closed disk handles,
 * including duplicates. Read-only sources can only be copied. */
static int
cli_busy(CliInputs *fs,unsigned node)
{
    unsigned i;
    if(cli_section_live(fs,fs->nodes[node].file))return 1;
    for(i=0;i<CW_FILE_HANDLES;i++)
        if(fs->handles[i].kind==CliDisk && fs->handles[i].node==node)return 1;
    return 0;
}

static int
cli_change_file(Scale *s,char *name,uint64_t *a,uint64_t *result)
{
    CliInputs *fs=s->cli->files;
    CliSource *src,*dst;
    uint16_t path[CW_PATH_LIMIT+1];
    unsigned id,flags=0;
    int rc,copy=name[0]=='C';
    if(!strcmp(name,"MoveFileExW")){
        flags=(unsigned)a[2];
        if(flags&~1U)return cli_file_error(s,result,0,87);
    }
    rc=cli_path(s,a[0],path,NULL);
    if(rc==CW_MEMORY)return rc;
    if(rc)return cli_file_error(s,result,0,123);
    id=cli_lookup(fs,path);
    if(id==CliNodes || !cli_visible(fs->nodes[id].file))return cli_file_error(s,result,0,2);
    src=fs->nodes[id].file;
    if(!src || src->stream || (!copy && !src->dest))return cli_file_error(s,result,0,5);
    if(cli_busy(fs,id))return cli_file_error(s,result,0,32);
    if(name[0]=='D'){
        src->size=0;
        src->created=0;
        *result=1;
        return CW_OK;
    }
    rc=cli_path(s,a[1],path,NULL);
    if(rc==CW_MEMORY)return rc;
    if(rc)return cli_file_error(s,result,0,123);
    id=cli_lookup(fs,path);
    if(id==CliNodes)return cli_file_error(s,result,0,5);
    dst=fs->nodes[id].file;
    if(!dst || !dst->dest || dst->stream || dst==src)return cli_file_error(s,result,0,5);
    if(dst->created && (copy?(unsigned)a[2]!=0:!flags))
        return cli_file_error(s,result,0,copy?80:183);
    if(cli_busy(fs,id))return cli_file_error(s,result,0,32);
    if(copy){
        unsigned n;
        if(src->size>fs->file_limit || src->size>fs->write_limit-fs->charged)return CW_BOUNDS;
        n=(unsigned)src->size;
        if(n){
            if(!cli_buffer(fs,dst,n))return CW_MEMORY;
            rc=cli_fetch(fs,src,0,dst->copy,n);
            if(rc)return rc;
        }
        dst->size=n;
        fs->reads++;
        fs->bytes+=n;
        fs->charged+=n;
        fs->writes++;
        fs->written+=n;
    }else{
        /* Swap backing stores, never the launcher names or grant rights. */
        unsigned char *old=dst->copy;
        unsigned cap=dst->capacity;
        dst->capacity=src->capacity;
        src->capacity=cap;
        dst->copy=src->copy;
        src->copy=old;
        dst->size=src->size;
        src->size=0;
        src->created=0;
    }
    dst->attributes=src->attributes;
    memcpy(dst->times,src->times,sizeof dst->times);
    dst->created=1;
    *result=1;
    return CW_OK;
}

#include "scale_publish.h"
