/* SPDX-License-Identifier: GPL-3.0-only */
/* The launcher owns the working directory. Finish and close every member
 * before the one operation that makes the requested name visible. */
static int
cli_save_fd(int fd,CliSource *file)
{
    unsigned pos=0,size=(unsigned)file->size;
    while(pos<size){
        unsigned n=size-pos;
        long sent;
        if(n>CW_FILE_LIMIT)n=CW_FILE_LIMIT;
        sent=write(fd,file->copy+pos,n);
#ifndef CW_PLAN9
        if(sent<0 && errno==EINTR)continue;
#endif
        if(sent<=0)break;
        pos+=(unsigned)sent;
    }
    return close(fd)==0 && pos==size;
}

#ifdef CW_PLAN9
static int
cli_rename_new(char *temp,const char *target)
{
    Dir d;
    nulldir(&d);
    d.name=(char *)target;
    return dirwstat(temp,&d)>=0;
}
#endif

/* Keep the W24 single-file path available on POSIX hard-link filesystems. */
static int
cli_publish(CliSource *file)
{
    int fd,ok;
#ifdef CW_PLAN9
    char temp[48];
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
    ok=cli_save_fd(fd,file);
#ifdef CW_PLAN9
    if(ok && cli_rename_new(temp,file->dest))return CW_OK;
    remove(temp);
    return CW_API;
#else
    if(ok)ok=link(temp,file->dest)==0;
    unlink(temp);
    return ok?CW_OK:CW_API;
#endif
}

static int
cli_publish_group(CliInputs *fs)
{
    /* Each basename was checked before launch. Track only members we
     * actually created, including a member whose write or close failed. */
    char paths[CliMaxOutputs][128];
    unsigned i,count=0;
    int fd;
#ifdef CW_PLAN9
    char temp[48];
    fd=-1;
    for(i=0;i<16 && fd<0;i++){
        snprint(temp,sizeof temp,".cw25-%d-%ud",getpid(),i);
        fd=create(temp,OREAD|OEXCL,DMDIR|0700);
    }
    if(fd<0)return CW_API;
    if(close(fd)<0)goto failed;
#else
    char temp[]=".cw25-XXXXXX";
    if(!mkdtemp(temp))return CW_API;
#endif
    for(i=0;i<fs->count;i++){
        CliSource *file=&fs->sources[i];
        if(!file->dest || !file->created)continue;
#ifdef CW_PLAN9
        snprint(paths[count],sizeof paths[count],"%s/%s",temp,file->dest);
        fd=create(paths[count],OWRITE|OEXCL,0600);
#else
        snprintf(paths[count],sizeof paths[count],"%s/%s",temp,file->dest);
        fd=open(paths[count],O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC,0600);
#endif
        if(fd<0)goto failed;
        count++;
        if(!cli_save_fd(fd,file))goto failed;
    }
    /* Never fall back to a check-then-rename sequence. An empty existing
     * directory is just as much a collision as a populated one. */
#ifdef CW_PLAN9
    if(cli_rename_new(temp,fs->target))return CW_OK;
#else
#ifdef __linux__
#ifdef RENAME_NOREPLACE
    if(renameat2(AT_FDCWD,temp,AT_FDCWD,fs->target,RENAME_NOREPLACE)==0)return CW_OK;
#endif
#endif
#endif
failed:
    while(count)remove(paths[--count]);
    remove(temp);
    return CW_API;
}

static int
cli_finish_output(Scale *s,int rc)
{
    CliInputs *fs=s->cli->files;
    CliSource *last=NULL;
    unsigned i,created=0,size=0,published=0;
    if(!fs || !fs->outputs)return rc;
    for(i=0;i<fs->count;i++){
        CliSource *file=&fs->sources[i];
        if(!file->dest || !file->created)continue;
        last=file;
        size+=(unsigned)file->size;
        created++;
    }
    if(!rc && s->machine.exited && last){
        rc=fs->grouped?cli_publish_group(fs):cli_publish(last);
        if(!rc)published=created;
    }
    if(!s->stdio || (rc && (!s->machine.exited || !s->machine.exit_code))){
#ifdef CW_PLAN9
        fprint(2,"CW_OUTPUT created=%ud writes=%ud bytes=%ud charged=%ud size=%ud published=%ud\n",
#else
        fprintf(stderr,"CW_OUTPUT created=%u writes=%u bytes=%u charged=%u size=%u published=%u\n",
#endif
            created,fs->writes,fs->written,fs->charged,size,published);
    }
    return rc;
}
