/* SPDX-License-Identifier: GPL-3.0-only */
/* Two independent little-endian checkpoints. No pointers, host filenames,
 * document contents, URL parameters, clipboard or IPC payloads on disk. */
static unsigned
s33_word(unsigned char *p)
{
    return p[0]|((unsigned)p[1]<<8)|((unsigned)p[2]<<16)|((unsigned)p[3]<<24);
}

static int
s33_slot(unsigned char *p)
{
    return !memcmp(p,"RDS1",4) && s33_word(p+4) &&
           s33_word(p+S33Record-4)==s33_hash(2166136261U,p,S33Record-4);
}

static int
s33_restore(B32Server *s,unsigned char *p)
{
    S33Shell *d=s->shell;
    unsigned i,k,bit,seen=0,mask=(1U<<s->count)-1;
    S33App *a;
    if(s33_word(p+8)!=d->signature)return 1;
    if((p[12]&~mask) || (p[13]&~p[12]) || p[14]>1 || p[15]>1 ||
       p[16]>S33Apps+d->folders || (p[17]&~mask) || p[80]>S33Files)return 0;
    for(i=0;i<s->count;i++){
        k=p[32+i];
        if(!k || k>s->count || (seen&b32_bit(k)))return 0;
        s->order[i]=k;
        seen|=b32_bit(k);
        k=p[36+i];
        if(k>d->count)return 0;
        if(k && d->file[k].trashed)return 0;
        if(k && (p[12]&(1U<<i))){
            char *ext=s33_suffix(d->file[k].name);
            a=&d->app[1+i];
            if(!s33_accept(a->types,ext,strlen(ext)))return 0;
            a->items[0].file=k;
            if(!s33_copy(a->items[0].name,256,d->file[k].name))return 0;
            a->used=1;
        }
    }
    seen=0;
    for(i=0;i<S33Slots;i++){
        k=p[40+i];
        if(k>d->count)return 0;
        if(k){
            bit=b32_bit(k);
            if(seen&bit)return 0;
            seen|=bit;
        }
        d->recent[i]=k;
    }
    for(i=1;i<=d->count;i++){
        k=p[47+i];
        if(k>s->count)return 0;
        if(k){
            char *ext=s33_suffix(d->file[i].name);
            if(!s33_accept(d->app[k].types,ext,strlen(ext)))return 0;
        }
        d->preferred[i]=k;
    }
    d->pending=p[12];s->hidden=p[13];d->finder=p[14];d->theme=p[15];
    d->tab=p[16];d->pinned=p[17];d->stars=s33_word(p+20);
    d->fx=s33_word(p+24);d->fy=s33_word(p+28);d->selection=p[80];
    d->restored=1;
    memmove(d->last,p,S33Record);
    return 1;
}

static int
s33_state(B32Server *s,char *path)
{
    S33Shell *d=s->shell;
    unsigned char buf[S33Record*2],*best=NULL,*p;
    unsigned i,n=0;
    long k;
#ifdef CW_PLAN9
    Dir *st;
    int ok;
#else
    struct stat st;
    struct flock lock;
#endif
    if(!strcmp(path,"-"))return 1;
#ifdef CW_PLAN9
    d->fd=open(path,ORDWR);
    if(d->fd<0)d->fd=create(path,ORDWR|OEXCL,0600);
    if(d->fd<0)return 0;
    st=dirfstat(d->fd);
    ok=st && !(st->mode&DMDIR) && st->length>=0 && st->length<=sizeof buf;
    free(st);
    if(!ok)return 0;
#else
    d->fd=open(path,O_RDWR|O_CREAT|O_NOFOLLOW|O_NONBLOCK,0600);
    if(d->fd<0 || fstat(d->fd,&st) || !S_ISREG(st.st_mode) || st.st_nlink!=1 ||
       st.st_size<0 || (uint64_t)st.st_size>sizeof buf)return 0;
    memset(&lock,0,sizeof lock);lock.l_type=F_WRLCK;lock.l_whence=SEEK_SET;
    if(fcntl(d->fd,F_SETLK,&lock)<0)return 0;
#endif
    while(n<sizeof buf){
        k=pread(d->fd,buf+n,sizeof buf-n,n);
        if(k<0)return 0;
        if(!k)break;
        n+=k;
    }
    if(!n)return 1;
    for(i=0;i+S33Record<=n;i+=S33Record){
        p=buf+i;
        if(s33_slot(p) && (!best || s33_word(p+4)>s33_word(best+4)))best=p;
    }
    if(!best)return 0;
    d->version=s33_word(best+4);
    return s33_restore(s,best);
}

static int
s33_save(B32Server *s)
{
    S33Shell *d=s->shell;
    unsigned char p[S33Record];
    unsigned i,off,n=0;
    long k;
    S33App *a;
    if(d->fd<0)return 1;
    memset(p,0,sizeof p);
    memmove(p,"RDS1",4);
    d31_word(p+8,d->signature);
    p[12]=s->live&~s->closing;p[13]=s->hidden&p[12];
    p[14]=d->finder;p[15]=d->theme;p[16]=d->tab;p[17]=d->pinned;
    d31_word(p+20,d->stars);
    d31_word(p+24,d->fx);d31_word(p+28,d->fy);
    for(i=0;i<s->count;i++){
        p[32+i]=s->order[i];a=d->app+1+i;
        if(p[12]&(1U<<i)){
            unsigned doc=s->peer[1+i].document;
            if(doc && doc<=d->count && !d->file[doc].trashed &&
               s33_accept(a->types,s33_suffix(d->file[doc].name),strlen(s33_suffix(d->file[doc].name))))
                p[36+i]=doc;
            else p[36+i]=a->used?a->items[(a->first+a->used-1)%S33Slots].file:a->current;
        }
    }
    for(i=0;i<S33Slots;i++)p[40+i]=d->recent[i];
    for(i=1;i<=d->count;i++)p[47+i]=d->preferred[i];
    p[80]=d->selection;
    if(!memcmp(p+8,d->last+8,S33Record-12) && d->last[0])return 1;
    if(d->version==UINT32_MAX)return 0;
    off=(d->version%2)*S33Record;
    d31_word(p+4,d->version+1);
    d31_word(p+S33Record-4,s33_hash(2166136261U,p,S33Record-4));
    while(n<sizeof p){
        k=pwrite(d->fd,p+n,sizeof p-n,off+n);
        if(k<=0)return 0;
        n+=k;
    }
#ifndef CW_PLAN9
    if(fsync(d->fd))return 0;
#endif
    d->saved++;d->version++;
    memmove(d->last,p,sizeof p);
    return 1;
}
