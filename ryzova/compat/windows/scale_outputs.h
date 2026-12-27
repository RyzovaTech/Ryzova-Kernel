/* SPDX-License-Identifier: GPL-3.0-only */
/* A single result belongs to this invocation. Only the trusted launcher
 * supplies the destination, relative to its private working directory. */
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

/* Charge holes too. Shrinking never refunds work or exposes stale bytes. */
static int
cli_resize(CliInputs *fs,uint64_t end)
{
    CliSource *file=fs->nodes[fs->result].file;
    if(end>CliResultLimit)return CW_BOUNDS;
    if(end>file->size){
        unsigned gap=(unsigned)(end-file->size);
        if(gap>CW_STREAM_LIMIT-fs->charged)return CW_BOUNDS;
        memset(fs->staged+(unsigned)file->size,0,gap);
        fs->charged+=gap;
    }
    file->size=end;
    return CW_OK;
}

static int
cli_file_write(Scale *s,CliOpen *h,uint64_t at,unsigned n)
{
    CliInputs *fs=s->cli->files;
    CliSource *file=fs->nodes[fs->result].file;
    uint64_t pos=h->cursor->position;
    unsigned done=0;
    if(!h->writable || h->node!=fs->result)return CW_API;
    if(!n)return CW_OK;
    if(pos>CliResultLimit || n>CliResultLimit-pos || n>CW_STREAM_LIMIT-fs->charged)
        return CW_BOUNDS;
    fs->charged+=n;
    if(pos>file->size && cli_resize(fs,pos))return CW_BOUNDS;
    /* A transfer fault aborts the entire job, including any earlier writes. */
    while(done<n){
        unsigned take=n-done;
        if(take>CW_FILE_LIMIT)take=CW_FILE_LIMIT;
        if(at+done<at || !transfer(s,at+done,fs->staged+(unsigned)pos+done,take,CW_R))
            return CW_MEMORY;
        done+=take;
    }
    h->cursor->position=pos+n;
    if(file->size<pos+n)file->size=pos+n;
    fs->writes++;
    fs->written+=n;
    return CW_OK;
}

/* Complete a private file before making its final name visible. The caller
 * owns the working directory. Never open, truncate or remove the target. */
static int
cli_publish(CliInputs *fs)
{
    unsigned pos=0,size=(unsigned)fs->nodes[fs->result].file->size;
    int fd,ok;
#ifdef CW_PLAN9
    char temp[48];
    Dir d;
    unsigned i;
    fd=-1;
    for(i=0;i<16 && fd<0;i++){
        snprint(temp,sizeof temp,".cw24-%d-%ud",getpid(),i);
        fd=create(temp,OWRITE|OEXCL,0600);
    }
#else
    char temp[]=".cw24-XXXXXX";
    fd=mkstemp(temp);
#endif
    if(fd<0)return CW_API;
    while(pos<size){
        unsigned n=size-pos;
        long sent;
        if(n>CW_FILE_LIMIT)n=CW_FILE_LIMIT;
        sent=write(fd,fs->staged+pos,n);
#ifndef CW_PLAN9
        if(sent<0 && errno==EINTR)continue;
#endif
        if(sent<=0)break;
        pos+=(unsigned)sent;
    }
    ok=close(fd)==0 && pos==size;
#ifdef CW_PLAN9
    nulldir(&d);
    d.name=(char *)fs->dest;
    if(ok && dirwstat(temp,&d)>=0)return CW_OK;
    remove(temp);
    return CW_API;
#else
    if(ok)ok=link(temp,fs->dest)==0;
    unlink(temp);
    return ok?CW_OK:CW_API;
#endif
}

static int
cli_finish_output(Scale *s,int rc)
{
    CliInputs *fs=s->cli->files;
    int published=0;
    if(!fs || !fs->result)return rc;
    if(!rc && s->machine.exited && fs->created){
        rc=cli_publish(fs);
        published=!rc;
    }
    if(!s->stdio || (rc && (!s->machine.exited || !s->machine.exit_code))){
#ifdef CW_PLAN9
        fprint(2,"CW_OUTPUT created=%ud writes=%ud bytes=%ud charged=%ud size=%ud published=%d\n",
#else
        fprintf(stderr,"CW_OUTPUT created=%u writes=%u bytes=%u charged=%u size=%u published=%d\n",
#endif
            fs->created,fs->writes,fs->written,fs->charged,
            (unsigned)fs->nodes[fs->result].file->size,published);
    }
    return rc;
}
