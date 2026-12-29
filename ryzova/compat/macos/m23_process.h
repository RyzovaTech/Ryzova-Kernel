/* SPDX-License-Identifier: GPL-3.0-only */
/* Run a caller-selected guest image synchronously. The child interpreter
 * owns a new address space, runtime and fd table. No host process starts. */
typedef struct Mac23Launch Mac23Launch;
struct Mac23Launch {
    Mac23Task task;
    char *argv[M22Args+13];
    char data[M22ArgBytes-PgSize];
};

static int
m23_spawn(M20Graph *g,Mac21Word *a,Mac21Word *r)
{
    Mac22 *p=g->posix;
    Mac23World *w=p->world;
    Mac23Launch *launch;
    unsigned char ptr[8];
    unsigned i,used=0,first=3;
    uint64_t value;
    char *name;
    int error;
    if(p->task || !p->options.program){*r=2;return 1;}
    if(a[2] || a[3]){*r=45;return 1;}
    if(w->started>=M23Children){*r=35;return 1;}
    if(a[0] && !m22_span(g,a[0],4,PgW)){*r=14;return 1;}
    if(a[5]){
        if(!m22_span(g,a[5],8,PgR)){*r=14;return 1;}
        if(!m22_copy(g,a[5],ptr,8,PgR))return 0;
        if(dm64(ptr)){*r=45;return 1;}
    }
    name=(char *)p->other;
    error=m23_string(g,a[1],name,M23Path);
    if(error){*r=error;return 1;}
    if(!strncmp(name,"./",2))name+=2;
    if(strcmp(name,p->options.program)){*r=2;return 1;}
    launch=malloc(sizeof *launch);
    if(!launch){*r=12;return 1;}
    memset(launch,0,sizeof *launch);
    launch->task.pid=1001+w->started;
    launch->task.parent=p;
    /* The helper always gets a private 1 MiB pager, without nested swap. */
    launch->argv[0]="1";
    launch->argv[1]="--posix";
    launch->argv[2]="--vfs";
    if(p->ipc)launch->argv[first++]="--ipc";
    if(p->dispatch)launch->argv[first++]="--dispatch";
    if(p->foundation)launch->argv[first++]="--foundation";
    if(p->graphics)launch->argv[first++]="--graphics";
    if(p->text)launch->argv[first++]="--text";
    if(p->animation)launch->argv[first++]="--animation";
    if(p->ui)launch->argv[first++]="--appkit";
    launch->argv[first++]=p->options.image;
    launch->argv[first++]="--";
    for(i=0;i<=M22Args;i++){
        if(a[4]>UINT64_MAX-8*i || !m22_span(g,a[4]+8*i,8,PgR) ||
           !m22_copy(g,a[4]+8*i,ptr,8,PgR)){*r=14;goto done;}
        value=dm64(ptr);
        if(!value)break;
        if(i==M22Args){*r=7;goto done;}
        name=launch->data+used;
        error=m23_string(g,value,name,sizeof launch->data-used);
        if(error){*r=error==63?7:error;goto done;}
        launch->argv[first+i]=name;
        used+=strlen(name)+1;
    }
    if(!i || !*launch->argv[first]){*r=22;goto done;}
    m20_launch(first+i,launch->argv,&launch->task);
    if(!launch->task.ok){*r=8;goto done;}
    if(launch->task.peak>w->childpeak)w->childpeak=launch->task.peak;
    w->status[w->started++]=(launch->task.code&255)<<8;
    if(a[0] && !m22_store(g,a[0],launch->task.pid,4))g->error="child-pid";
done:
    free(launch);
    return !g->error;
}

static int
m23_wait(M20Graph *g,int pid,uint64_t at,unsigned flags,Mac21Word *r)
{
    Mac22 *p=g->posix;
    Mac23World *w=p->world;
    unsigned i;
    if(flags&~1U)return m22_errno(g,r,UINT64_MAX,22);
    if(!p->task)for(i=0;i<w->started;i++){
        if(w->status[i]==UINT32_MAX || (pid!=-1 && pid!=1001+(int)i))continue;
        if(at){
            if(!m22_span(g,at,4,PgW))return m22_errno(g,r,UINT64_MAX,14);
            if(!m22_store(g,at,w->status[i],4))return 0;
        }
        w->status[i]=UINT32_MAX;
        w->waited++;
        *r=1001+i;
        return 1;
    }
    return m22_errno(g,r,UINT64_MAX,10);
}

static int
m23_service(M20Graph *g,const char *name,Mac21Word *a,Mac21Word *r)
{
    Mac22 *p=g->posix;
    Mac23Node *node=NULL;
    unsigned fd=(unsigned)a[0],mask;
    int err=0;
    if(!strcmp(name,"_getpid"))*r=p->pid;
    else if(!strcmp(name,"_getppid"))*r=p->task?1000:1;
    else if(!strcmp(name,"_getuid") || !strcmp(name,"_geteuid"))*r=501;
    else if(!strcmp(name,"_getgid") || !strcmp(name,"_getegid"))*r=20;
    else if(!strcmp(name,"_posix_spawn"))return m23_spawn(g,a,r);
    else if(!strcmp(name,"_waitpid"))return m23_wait(g,(int)a[0],a[1],(unsigned)a[2],r);
    else if(!strcmp(name,"_wait"))return m23_wait(g,-1,a[0],0,r);
    else if(!strcmp(name,"_umask")){*r=p->mask;p->mask=(unsigned)a[0]&0777;}
    else if(!strcmp(name,"_openat"))
        return m23_open(g,(int)a[0],a[1],(unsigned)a[2],(unsigned)a[3],r);
    else if(!strcmp(name,"_pwrite"))return m22_fd(g,name,a,r);
    else if(!strcmp(name,"_getcwd"))return m23_pwd(g,a[0],a[1],r);
    else if(!strncmp(name,"_mkdir",6) || !strncmp(name,"_unlink",7) ||
            !strncmp(name,"_rename",7) || !strcmp(name,"_rmdir"))
        err=m23_change(g,name,a);
    else if(!strncmp(name,"_opendir",8) || !strncmp(name,"_readdir",8) ||
            !strcmp(name,"_closedir") || !strcmp(name,"_rewinddir") || !strcmp(name,"_dirfd"))
        return m23_dir(g,name,a,r);
    else if(!strncmp(name,"_fstatat",8)){
        if((unsigned)a[3]&~0x20U)err=22;
        else err=m23_lookup(g,(int)a[0],a[1],&node);
        if(!err)return m23_stat(g,node,a[2],r);
    }else{
        if(name[1]=='f'){
            if(fd>=M22Fds || !p->fd[fd])err=9;
            else if(!(node=p->fd[fd]->node))err=22;
        }else err=m23_lookup(g,M23Cwd,a[0],&node);
        if(err)return m22_errno(g,r,UINT64_MAX,err);
        if(!strcmp(name,"_chdir") || !strcmp(name,"_fchdir")){
            if(!node->dir)err=20;
            else if(!(node->mode&0100))err=13;
            else{
                node->refs++;
                m23_release(p->world,p->cwd);
                p->cwd=node;
            }
        }else if(!strcmp(name,"_access")){
            mask=(unsigned)a[1];
            if(mask&~7U)err=22;
            else if(((node->mode>>6)&mask)!=mask)err=13;
        }else if(!strcmp(name,"_truncate") || !strcmp(name,"_ftruncate")){
            if(node->dir)err=21;
            else if(node->grant || (name[1]=='f'?!p->fd[fd]->access:!(node->mode&0200)))err=13;
            else if(a[1]>>63)err=22;
            else if(a[1]>M23Size)err=27;
            else m23_shrink(p->world,node,a[1]);
        }else if(!strcmp(name,"_fsync")){
            if(node->grant)err=22;
        }else return m23_stat(g,node,a[1],r);
    }
    return err?m22_errno(g,r,UINT64_MAX,err):1;
}
