/* SPDX-License-Identifier: GPL-3.0-only */
/* A catalog grant owns one file. Guest paths are logical names only.
 * A commit replaces the older bank and is published in memory last. */
enum { D34Entry=4240,D34Bank=16+D34Entry*S33Files+4 };
struct D34Volume {
    char path[512],root[2][32],input[D34Path];
    int fd,blocked;
    unsigned base,folder,signature,version,commits,conflicts;
    unsigned mode,target,observed,destination;
    D34Edit edit;
    unsigned char bank[D34Bank];
};

static int
d34_grant(S33Shell *d,char **fields)
{
    D34Volume *v;
    if(d->volume || !s33_leaf(fields[1]) || !s33_leaf(fields[2]) ||
       s33_eq(fields[1],fields[2]) || fields[3][0]=='-')return 0;
    d->volume=v=malloc(sizeof *v);
    if(!v)return 0;
    memset(v,0,sizeof *v);
    v->fd=-1;
    return s33_copy(v->root[0],32,fields[1]) && s33_copy(v->root[1],32,fields[2]) &&
           s33_copy(v->path,sizeof v->path,fields[3]);
}

static int
d34_name(const char *leaf)
{
    return s33_leaf(leaf) && d34_utf8((const unsigned char *)leaf,strlen(leaf));
}

static unsigned
d34_folder(D34Volume *v,const char *name)
{
    unsigned i,n;
    if(strlen(name)>=D34Path)return 0;
    for(i=0;i<2;i++){
        n=strlen(v->root[i]);
        if(!strncmp(name,v->root[i],n) && name[n]=='/' && d34_name(name+n+1))
            return v->folder+i;
    }
    return 0;
}

static unsigned
d34_lookup(S33Shell *d,const char *name)
{
    unsigned i;
    if(!d->volume)return 0;
    for(i=d->volume->base+1;i<=d->count;i++)if(s33_eq(d->file[i].name,name))return i;
    return 0;
}

static void
d34_signature(S33Shell *d)
{
    unsigned i;
    S33File *f;
    d->signature=d->volume->signature;
    for(i=d->volume->base+1;i<=d->count;i++){
        f=d->file+i;
        d->signature=s33_hash(d->signature,f->name,strlen(f->name)+1);
        d->signature=s33_hash(d->signature,f->trashed?"T":"F",1);
    }
}

static int
d34_lock(D34Volume *v)
{
#ifdef CW_PLAN9
    Dir *st;
    int ok;
    v->fd=open(v->path,ORDWR);
    if(v->fd<0)v->fd=create(v->path,ORDWR|OEXCL,0600);
    if(v->fd<0)return 0;
    st=dirfstat(v->fd);
    ok=st && !(st->mode&DMDIR) && st->length>=0 && st->length<=2*D34Bank;
    free(st);
    return ok;
#else
    struct stat st;
    struct flock lock;
    v->fd=open(v->path,O_RDWR|O_CREAT|O_NOFOLLOW|O_NONBLOCK,0600);
    if(v->fd<0 || fstat(v->fd,&st) || !S_ISREG(st.st_mode) || st.st_nlink!=1 ||
       st.st_size<0 || st.st_size>2*D34Bank)return 0;
    memset(&lock,0,sizeof lock);
    lock.l_type=F_WRLCK;lock.l_whence=SEEK_SET;
    return fcntl(v->fd,F_SETLK,&lock)==0;
#endif
}

static int
d34_commit(S33Shell *d,unsigned id,S33File *candidate)
{
    D34Volume *v=d->volume;
    S33File *f;
    unsigned char *p=v->bank,*q;
    unsigned count=id>d->count?id:d->count,i,n,off;
    long k;
    if(v->version==UINT32_MAX || v->blocked)return 0;
    memset(p,0,D34Bank);
    memmove(p,"RFS1",4);
    d31_word(p+4,v->version+1);
    d31_word(p+8,count-v->base);
    for(i=v->base+1;i<=count;i++){
        f=i==id?candidate:d->file+i;
        q=p+16+(i-1-v->base)*D34Entry;
        d31_word(q,f->revision);d31_word(q+4,f->trashed);d31_word(q+8,f->bytes);
        memmove(q+16,f->name,strlen(f->name)+1);
        memmove(q+144,f->data,f->bytes);
    }
    d31_word(p+D34Bank-4,s33_hash(2166136261U,p,D34Bank-4));
    off=(v->version%2)*D34Bank;
    /* After any uncertain write, only a reopen may select the winner. */
    v->blocked=1;
    for(n=0;n<D34Bank;n+=k){
        k=pwrite(v->fd,p+n,D34Bank-n>4096?4096:D34Bank-n,off+n);
        if(k<=0)return 0;
    }
#ifndef CW_PLAN9
    if(fsync(v->fd))return 0;
#endif
    v->blocked=0;
    v->version++;
    if(id){
        d->file[id]=*candidate;
        d->count=count;
        v->commits++;
    }
    d34_signature(d);
    return 1;
}

static int
d34_open(S33Shell *d)
{
    D34Volume *v=d->volume;
    unsigned char *p,*q,*winner=NULL;
    char *alias;
    unsigned i,j,n=0,count,version;
    long k;
    S33File *f;
    int ok=0;
    if(!v)return 1;
    v->base=d->count;v->folder=d->folders+1;v->signature=d->signature;
    for(i=0;i<3;i++){
        alias=i<2?v->root[i]:"Trash";
        if(!d34_name(alias))return 0;
        for(j=1;j<=d->folders;j++)if(s33_eq(alias,d->folder[j]))return 0;
        if(!s33_copy(d->folder[++d->folders],32,alias))return 0;
    }
    if(!d34_lock(v))return 0;
    winner=malloc(D34Bank);
    if(!winner)return 0;
    p=v->bank;
    for(i=0;i<2;i++){
        for(n=0;n<D34Bank;n+=k){
            k=pread(v->fd,p+n,D34Bank-n>4096?4096:D34Bank-n,i*D34Bank+n);
            if(k<0)goto done;
            if(!k)break;
        }
        if(!i && !n){ok=d34_commit(d,0,NULL);goto done;}
        if(n!=D34Bank || memcmp(p,"RFS1",4) ||
           s33_word(p+D34Bank-4)!=s33_hash(2166136261U,p,D34Bank-4))continue;
        version=s33_word(p+4);
        if(version>v->version && (version-1)%2==i){
            v->version=version;
            memmove(winner,p,D34Bank);
        }
    }
    if(!v->version)goto done;
    count=s33_word(winner+8);
    if(count>S33Files-v->base)goto done;
    for(i=0;i<count;i++){
        q=winner+16+i*D34Entry;
        f=d->file+d->count+1;
        f->revision=s33_word(q);
        f->trashed=s33_word(q+4);
        f->bytes=s33_word(q+8);
        if(!f->revision || f->revision>v->version || f->trashed>1 || f->bytes>B32Bytes ||
           q[143] || !s33_copy(f->name,D34Path,(char *)q+16) || d34_lookup(d,f->name))goto done;
        f->folder=d34_folder(v,f->name);
        if(!f->folder)goto done;
        memmove(f->data,q+144,f->bytes);
        d->count++;
    }
    d34_signature(d);
    ok=1;
done:
    free(winner);
    return ok;
}
