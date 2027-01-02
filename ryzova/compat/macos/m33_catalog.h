/* SPDX-License-Identifier: GPL-3.0-only */
/* The caller grants the catalog and its sources. Snapshot regular documents
 * before forking. Guest strings are only compared with these virtual names. */
#ifndef CW_PLAN9
#include <dirent.h>
#endif
static unsigned
s33_hash(unsigned v,const void *data,unsigned n)
{
    const unsigned char *p=data;
    while(n--)v=(v^*p++)*16777619U;
    return v;
}

static int
s33_copy(char *to,unsigned cap,const char *from)
{
    unsigned n=strlen(from);
    if(!n || n>=cap)return 0;
    memmove(to,from,n+1);
    return 1;
}

static int
s33_lower(int c)
{
    return c>='A' && c<='Z'?c+32:c;
}

static int
s33_eq(const char *a,const char *b)
{
    while(*a && s33_lower(*a)==s33_lower(*b)){a++;b++;}
    return !*a && !*b;
}

static int
s33_leaf(const char *name)
{
    const unsigned char *p=(const unsigned char *)name;
    if(!*p || *p=='.')return 0;
    for(;*p;p++)if(*p<32 || *p==127 || *p=='/' || *p==':' || *p=='\\')return 0;
    return 1;
}

static unsigned s33_word(unsigned char *);
#include "m34_volume.h"

static int
s33_tokens(const char *s,int list)
{
    int first=1;
    int c;
    for(;*s;s++){
        c=s33_lower(*s);
        if(list && c==',' && !first){first=1;continue;}
        if(!((c>='a' && c<='z') || (c>='0' && c<='9') ||
           c=='-' || c=='+' || (!list && c=='.')))return 0;
        first=0;
    }
    return !first;
}

static int
s33_loadfd(int fd,unsigned char *buf,unsigned size)
{
    long n;
    unsigned got=0;
#ifdef CW_PLAN9
    Dir *d;
    int ok;
    if(fd<0)return -1;
    d=dirfstat(fd);
    ok=d && !(d->mode&DMDIR) && d->length>=0 && (uint64_t)d->length<=size;
    free(d);
#else
    struct stat st;
    int ok;
    if(fd<0)return -1;
    ok=!fstat(fd,&st) && S_ISREG(st.st_mode) && st.st_size>=0 && (uint64_t)st.st_size<=size;
#endif
    if(!ok){close(fd);return -1;}
    while(got<size){
        n=read(fd,buf+got,size-got);
        if(n<0){close(fd);return -1;}
        if(!n)break;
        got+=n;
    }
    if(got==size && read(fd,&n,1)!=0){close(fd);return -1;}
    close(fd);
    return (int)got;
}

static int
s33_fd(char *path)
{
#ifdef CW_PLAN9
    return open(path,OREAD);
#else
    return open(path,O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
#endif
}

static int
s33_grant(S33Shell *d,unsigned folder,const char *name,int fd,int picture)
{
    unsigned i,n=0;
    int bytes;
    S33File *f;
    if(fd<0)return 0;
    if(!s33_leaf(name) || d->count==S33Files){close(fd);return 0;}
    f=&d->file[d->count+1];
    if(folder){
        n=strlen(d->folder[folder]);
        memmove(f->name,d->folder[folder],n);
        f->name[n++]='/';
    }
    if(!s33_copy(f->name+n,sizeof f->name-n,name)){close(fd);return 0;}
    for(i=1;i<=d->count;i++)if(s33_eq(f->name,d->file[i].name)){close(fd);return 0;}
    if(picture){
        if(d->pictures>=4 || !(f->picture=malloc(I36Limit))){close(fd);return 0;}
        bytes=s33_loadfd(fd,f->picture,I36Limit);
        if(bytes<=0){free(f->picture);f->picture=NULL;return 0;}
        f->pictureBytes=bytes;d->pictures++;
    }else{
        bytes=s33_loadfd(fd,f->data,sizeof f->data);
        if(bytes<0)return 0;
        f->bytes=bytes;
    }
    f->folder=folder;f->revision=1;
    d->count++;
    return 1;
}

static int
s33_add(S33Shell *d,unsigned folder,const char *name,int fd)
{
    return s33_grant(d,folder,name,fd,0);
}

static int
s33_directory(S33Shell *d,char *alias,char *path)
{
    unsigned i,k=d->folders+1;
    int ok=1;
#ifdef CW_PLAN9
    Dir *items;
    long n,j;
    int fd;
    char file[768];
#else
    DIR *dir;
    struct dirent *e;
    struct stat st;
    int fd;
#endif
    if(k>=S33Folders || !s33_leaf(alias) || !s33_copy(d->folder[k],32,alias))return 0;
    for(i=1;i<k;i++)if(s33_eq(d->folder[i],alias))return 0;
    d->folders=k;
#ifdef CW_PLAN9
    if(strlen(path)>=512 || (fd=open(path,OREAD))<0)return 0;
    while(ok && (n=dirread(fd,&items))>0){
        for(j=0;j<n && ok;j++){
            if(items[j].name[0]=='.' || (items[j].mode&DMDIR) || items[j].length>B32Bytes)continue;
            if(strlen(items[j].name)>=128){ok=0;break;}
            snprint(file,sizeof file,"%s/%s",path,items[j].name);
            ok=s33_add(d,k,items[j].name,s33_fd(file));
        }
        free(items);
    }
    close(fd);
    return ok && n==0;
#else
    fd=open(path,O_RDONLY|O_DIRECTORY|O_NOFOLLOW);
    if(fd<0)return 0;
    dir=fdopendir(fd);
    if(!dir){close(fd);return 0;}
    while(ok){
        errno=0;
        e=readdir(dir);
        if(!e){if(errno)ok=0;break;}
        if(e->d_name[0]=='.')continue;
        if(fstatat(fd,e->d_name,&st,AT_SYMLINK_NOFOLLOW)){ok=0;break;}
        if(!S_ISREG(st.st_mode) || st.st_size>B32Bytes || st.st_nlink!=1)continue;
        ok=s33_add(d,k,e->d_name,openat(fd,e->d_name,O_RDONLY|O_NOFOLLOW|O_NONBLOCK));
    }
    closedir(dir);
    return ok;
#endif
}

static int s33_font(S33Shell *,char *);
static int
s33_line(B32Server *s,char **v,unsigned n)
{
    S33Shell *d=s->shell;
    S33App *a;
    unsigned i;
    if(n==4 && !strcmp(v[0],"volume"))return d34_grant(d,v);
    if(n==2 && !strcmp(v[0],"font"))return !d->font && s33_font(d,v[1]);
    if(n==3 && !strcmp(v[0],"picture"))return s33_grant(d,0,v[1],s33_fd(v[2]),1);
    if(n==3 && !strcmp(v[0],"file"))return s33_add(d,0,v[1],s33_fd(v[2]));
    if(n==3 && !strcmp(v[0],"folder"))return s33_directory(d,v[1],v[2]);
    if(n!=6 || strcmp(v[0],"app") || s->count>=B32Max)return 0;
    if(!s33_tokens(v[1],0) || !s33_leaf(v[2]) || !s33_tokens(v[3],1) || !s33_tokens(v[4],1))return 0;
    for(i=1;i<=s->count;i++){
        a=d->app+i;
        if(s33_eq(a->key,v[1]) || s33_eq(a->title,v[2]) ||
           s33_eq(a->title,v[1]) || s33_eq(a->key,v[2]))return 0;
    }
    a=&d->app[++s->count];
    return s33_copy(a->key,sizeof a->key,v[1]) && s33_copy(a->title,sizeof a->title,v[2]) &&
           s33_copy(a->types,sizeof a->types,v[3]) && s33_copy(a->schemes,sizeof a->schemes,v[4]) &&
           *v[5]!='-' && s33_copy(a->path,sizeof a->path,v[5]);
}

static int
s33_catalog(B32Server *s,char *path)
{
    S33Shell *d=s->shell;
    char *raw=malloc(S33Catalog+2),*v[6],*p;
    unsigned i,j,n=1;
    int size,ok=0;
    S33File *tmp;
    if(!raw)return 0;
    size=s33_loadfd(s33_fd(path),(unsigned char *)raw,S33Catalog);
    if(size<=0)goto done;
    d->signature=s33_hash(2166136261U,raw,size);
    raw[size]='\n';raw[size+1]=0;
    v[0]=raw;
    for(p=raw;p<=raw+size;p++){
        if(!*p)goto done;
        if(*p=='\t'){
            if(n==6 || p==v[n-1])goto done;
            *p=0;v[n++]=p+1;
        }else if(*p=='\n'){
            *p=0;
            if(p>v[n-1] && p[-1]=='\r')p[-1]=0;
            if(n!=1 || *v[0]){
                if(!*v[n-1] || !s33_line(s,v,n))goto done;
            }
            n=1;v[0]=p+1;
        }
    }
    if(!s->count)goto done;
    /* The unused zero slot keeps sorting off the stack. */
    tmp=d->file;
    for(i=1;i<=d->count;i++){
        *tmp=d->file[i];
        for(j=i;j>1 && strcmp(tmp->name,d->file[j-1].name)<0;j--)d->file[j]=d->file[j-1];
        d->file[j]=*tmp;
    }
    for(i=1;i<=d->count;i++)
        d->signature=s33_hash(d->signature,d->file[i].name,strlen(d->file[i].name)+1);
    ok=1;
done:
    free(raw);
    return ok;
}
