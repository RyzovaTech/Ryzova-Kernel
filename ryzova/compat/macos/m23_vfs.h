/* SPDX-License-Identifier: GPL-3.0-only */
/* Resolve each component against node identity, including "." and "..".
 * A missing final leaf is returned separately for create and rename.
 * No guest string is ever handed to a host pathname operation. */
typedef struct Mac23Path Mac23Path;
struct Mac23Path {
    Mac23Node *parent,*node;
    unsigned special,slash;
    char name[256];
};

static int
m23_string(M20Graph *g,uint64_t at,char *buf,unsigned limit)
{
    unsigned i;
    for(i=0;i<limit;i++){
        if(!m22_span(g,at+i,1,PgR) ||
           !m22_copy(g,at+i,(unsigned char *)buf+i,1,PgR))return 14;
        if(!buf[i])return 0;
    }
    return 63;
}

static int
m23_path(M20Graph *g,int fd,uint64_t at,Mac23Path *out)
{
    Mac22 *p=g->posix;
    Mac23Node *dir,*child;
    char *s,*start;
    unsigned i,len;
    int error=m23_string(g,at,(char *)p->other,M23Path);
    if(error)return error;
    s=(char *)p->other;
    if(!*s)return 2;
    if(*s=='/')dir=p->world->nodes;
    else if(fd==M23Cwd)dir=p->cwd;
    else{
        if(fd<0 || fd>=M22Fds || !p->fd[fd])return 9;
        dir=p->fd[fd]->node;
        if(!dir || !dir->dir)return 20;
    }
    while(*s=='/')s++;
    memset(out,0,sizeof *out);
    if(!*s){out->node=dir;out->parent=dir;out->special=1;return 0;}
    for(;;){
        if(!dir->dir)return 20;
        if(!(dir->mode&0100))return 13;
        start=s;
        while(*s && *s!='/')s++;
        len=(unsigned)(s-start);
        if(len>255)return 63;
        memmove(out->name,start,len);
        out->name[len]=0;
        out->slash=*s=='/';
        while(*s=='/')s++;
        out->parent=dir;
        out->special=1;
        if(!strcmp(out->name,"."))out->node=dir;
        else if(!strcmp(out->name,".."))out->node=dir->parent;
        else{
            out->special=0;
            out->node=NULL;
            for(i=1;i<M23Nodes;i++){
                child=&p->world->nodes[i];
                if(child->parent==dir && !strcmp(child->name,out->name)){
                    out->node=child;
                    break;
                }
            }
        }
        if(!*s){
            if(out->slash && out->node && !out->node->dir)return 20;
            return 0;
        }
        if(!out->node)return 2;
        dir=out->node;
    }
}

static int
m23_lookup(M20Graph *g,int fd,uint64_t path,Mac23Node **node)
{
    Mac23Path dst;
    int err=m23_path(g,fd,path,&dst);
    if(err)return err;
    *node=dst.node;
    return dst.node?0:2;
}

static int
m23_canchange(Mac23Path *path)
{
    return (path->parent->mode&0200) && !path->special && !(path->node && path->node->grant);
}

static int
m23_open(M20Graph *g,int base,uint64_t at,unsigned flags,unsigned mode,Mac21Word *r)
{
    Mac22 *p=g->posix;
    Mac23Path path;
    Mac23Node *node;
    Mac22Fd *d;
    unsigned char raw[4];
    unsigned access=flags&3,fd=m22_slot(p,0);
    int err=m23_path(g,base,at,&path);
    if(err)return m22_errno(g,r,UINT64_MAX,err);
    if(access==3 || (flags&~(15U|M23Create|M23Trunc|M23Excl|M23Directory|M23Cloexec)) ||
       ((flags&M23Trunc) && !access))return m22_errno(g,r,UINT64_MAX,22);
    if(fd==M22Fds)return m22_errno(g,r,UINT64_MAX,24);
    node=path.node;
    if(!node){
        if(!(flags&M23Create) || path.slash || (flags&M23Directory))
            return m22_errno(g,r,UINT64_MAX,2);
        if(!m23_canchange(&path))return m22_errno(g,r,UINT64_MAX,13);
        if(g->page==16384){
            if(!m22_copy(g,g->io.sp,raw,4,PgR))return 0;
            mode=dm32(raw);
        }
        node=m23_new(p->world,path.parent,path.name,0,mode&0777&~p->mask);
        if(!node)return m22_errno(g,r,UINT64_MAX,28);
        p->world->creates++;
    }else{
        if((flags&M23Create) && (flags&M23Excl))return m22_errno(g,r,UINT64_MAX,17);
        if((flags&M23Directory) && !node->dir)return m22_errno(g,r,UINT64_MAX,20);
        if(access && node->dir)return m22_errno(g,r,UINT64_MAX,21);
        if((access!=1 && !(node->mode&0400)) || (access && !(node->mode&0200)))
            return m22_errno(g,r,UINT64_MAX,13);
        if(flags&M23Trunc)m23_shrink(p->world,node,0);
    }
    m22_attach(p,fd,node->grant?M22File:M23Local,0);
    d=p->fd[fd];
    d->node=node;
    node->refs++;
    d->access=access;
    d->append=flags&8;
    d->nonblock=flags&4;
    if(flags&M23Cloexec)p->cloexec|=1U<<fd;
    p->opens++;
    *r=fd;
    return 1;
}

static int
m23_remove(Mac23World *w,Mac23Path *path,int dir)
{
    Mac23Node *node=path->node;
    unsigned i;
    if(!node)return 2;
    if(!m23_canchange(path))return 13;
    if(dir && !node->dir)return 20;
    if(!dir && node->dir)return 21;
    if(node->dir){
        if(node->refs)return 16;
        for(i=1;i<M23Nodes;i++)if(w->nodes[i].parent==node)return 66;
    }
    node->parent=NULL;
    w->deleted++;
    m23_reclaim(w,node);
    return 0;
}

static int
m23_change(M20Graph *g,const char *name,Mac21Word *a)
{
    Mac22 *p=g->posix;
    Mac23World *w=p->world;
    Mac23Path src,dst;
    Mac23Node *ancestor;
    int relative=!strcmp(name,"_mkdirat") || !strcmp(name,"_unlinkat") || !strcmp(name,"_renameat");
    int err=m23_path(g,relative?(int)a[0]:M23Cwd,a[relative],&src);
    if(err)return err;
    if(!strncmp(name,"_mkdir",6)){
        if(src.node)return 17;
        if(!m23_canchange(&src))return 13;
        if(!m23_new(w,src.parent,src.name,1,(unsigned)a[relative+1]&0777&~p->mask))return 28;
        w->creates++;
        return 0;
    }
    if(!strcmp(name,"_unlinkat") && ((unsigned)a[2]&~0x80U))return 22;
    if(strncmp(name,"_rename",7))
        return m23_remove(w,&src,!strcmp(name,"_rmdir") || (relative && (a[2]&0x80)));
    if(!src.node)return 2;
    if(!m23_canchange(&src))return 13;
    err=m23_path(g,relative?(int)a[2]:M23Cwd,a[relative?3:1],&dst);
    if(err)return err;
    if(!m23_canchange(&dst))return 13;
    if(src.node==dst.node)return 0;
    if(dst.slash && !dst.node)return 2;
    for(ancestor=dst.parent;;ancestor=ancestor->parent){
        if(ancestor==src.node)return 22;
        if(ancestor==ancestor->parent)break;
    }
    /* All checks precede the single namespace update. The destination
     * can be open. Its existing descriptors keep the old contents. */
    if(dst.node && (err=m23_remove(w,&dst,src.node->dir))!=0)return err;
    src.node->parent=dst.parent;
    memmove(src.node->name,dst.name,strlen(dst.name)+1);
    w->renames++;
    return 0;
}

static int
m23_pwd(M20Graph *g,uint64_t dst,uint64_t size,Mac21Word *r)
{
    Mac22 *p=g->posix;
    Mac23Node *node=p->cwd;
    unsigned n,i=M23Path-1;
    p->other[i]=0;
    if(node==node->parent)p->other[--i]='/';
    while(node!=node->parent){
        n=strlen(node->name);
        if(n+1>i)return m22_errno(g,r,0,63);
        i-=n;
        memmove(p->other+i,node->name,n);
        p->other[--i]='/';
        node=node->parent;
    }
    n=M23Path-i;
    if(!size || !dst)return m22_errno(g,r,0,22);
    if(size<n)return m22_errno(g,r,0,34);
    if(!m22_span(g,dst,n,PgW))return m22_errno(g,r,0,14);
    *r=dst;
    return m22_copy(g,dst,p->other+i,n,PgW);
}

static void
m23_put(unsigned char *b,uint64_t value,unsigned n)
{
    unsigned i;
    for(i=0;i<n;i++)b[i]=(unsigned char)(value>>(8*i));
}

/* Darwin LP64 stat with virtual identity and deterministic zero times. */
static int
m23_stat(M20Graph *g,Mac23Node *node,uint64_t dst,Mac21Word *r)
{
    unsigned char b[144];
    if(!m22_span(g,dst,sizeof b,PgW))return m22_errno(g,r,UINT64_MAX,14);
    memset(b,0,sizeof b);
    m23_put(b,1,4);
    m23_put(b+4,(node->dir?0040000:0100000)|node->mode,2);
    m23_put(b+6,node->parent?1:0,2);
    m23_put(b+8,node->ino,8);
    m23_put(b+16,501,4);
    m23_put(b+20,20,4);
    m23_put(b+96,node->size,8);
    m23_put(b+104,node->grant?(node->size+511)/512:node->pages*8,8);
    m23_put(b+112,PgSize,4);
    return m22_copy(g,dst,b,sizeof b,PgW);
}

static int
m23_dir(M20Graph *g,const char *name,Mac21Word *a,Mac21Word *r)
{
    Mac22 *p=g->posix;
    Mac23Stream *s;
    Mac23Node *dir,*child;
    uint64_t base=p->area+Mac8HeapBytes;
    unsigned i,len;
    const char *entry;
    if(!strncmp(name,"_opendir",8)){
        for(i=0;i<M23Streams;i++)if(!p->streams[i].description)break;
        if(i==M23Streams)return m22_errno(g,r,0,24);
        if(!m23_open(g,M23Cwd,a[0],M23Directory|M23Cloexec,0,r))return 0;
        if(*r==UINT64_MAX){*r=0;return 1;}
        s=&p->streams[i];
        s->fd=(unsigned)*r;
        s->description=p->fd[s->fd];
        s->index=0;
        *r=base+i*PgSize;
        return 1;
    }
    if(a[0]-base>=M23DirBytes || (a[0]-base)%PgSize)
        return m22_errno(g,r,!strncmp(name,"_readdir",8)?0:UINT64_MAX,9);
    s=&p->streams[(unsigned)((a[0]-base)/PgSize)];
    if(!s->description || s->description!=p->fd[s->fd])
        return m22_errno(g,r,!strncmp(name,"_readdir",8)?0:UINT64_MAX,9);
    if(!strcmp(name,"_closedir")){m22_close(p,s->fd);return 1;}
    if(!strcmp(name,"_dirfd")){*r=s->fd;return 1;}
    if(!strcmp(name,"_rewinddir")){s->index=0;return 1;}
    dir=s->description->node;
    while(s->index<M23Nodes+2){
        i=s->index++;
        if(i<2){
            child=i?dir->parent:dir;
            entry=i?"..":".";
        }else{
            child=&p->world->nodes[i-2];
            if(child==dir || child->parent!=dir)continue;
            entry=child->name;
        }
        len=strlen(entry);
        memset(p->other,0,1048);
        m23_put(p->other,child->ino,8);
        m23_put(p->other+8,s->index,8);
        m23_put(p->other+16,(len+25)&~3U,2);
        m23_put(p->other+18,len,2);
        p->other[20]=child->dir?4:8;
        memmove(p->other+21,entry,len);
        *r=a[0]+16;
        return m22_copy(g,*r,p->other,1048,PgW);
    }
    return 1;
}
