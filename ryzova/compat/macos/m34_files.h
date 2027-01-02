/* SPDX-License-Identifier: GPL-3.0-only */
static int
d34_busy(S33Shell *d,unsigned id)
{
    S33App *a;
    unsigned i,j;
    for(i=1;i<=B32Max;i++){
        a=d->app+i;
        for(j=0;j<a->used;j++)if(a->items[(a->first+j)%S33Slots].file==id)return 1;
    }
    return 0;
}

/* All UI and worker mutations cross this boundary. Index zero is the
 * unpublished candidate, so failed writes never alter a visible file. */
static unsigned
d34_mutate(S33Shell *d,unsigned op,unsigned id,unsigned expected,const char *dest,
           const unsigned char *data,unsigned n)
{
    D34Volume *v=d->volume;
    S33File *f=d->file,*old;
    unsigned k,i,count=0;
    int renamed=0;
    if(!v || id>d->count || n>B32Bytes)return 0;
    if(op==D34Create){
        if(id)return 0;
        memset(f,0,sizeof *f);
    }else{
        if(!id || (id<=v->base && op!=D34Copy))return 0;
        old=d->file+id;
        if(old->picture || old->trashed!=(op==D34Restore))return 0;
        if(!expected || old->revision!=expected){v->conflicts++;return 0;}
        if((op==D34Trash || op==D34Move) && d34_busy(d,id))return 0;
        *f=*old;
    }
    k=id;
    if(op==D34Create || op==D34Copy){
        if(d->count==S33Files)return 0;
        k=d->count+1;
    }
    if(op==D34Create || op==D34Move || op==D34Copy){
        if(!dest || !d34_folder(v,dest))return 0;
        i=d34_lookup(d,dest);
        if(i && (op!=D34Move || i!=id))return 0;
        if(!s33_copy(f->name,sizeof f->name,dest))return 0;
        f->folder=d34_folder(v,dest);
        renamed=op==D34Move;
    }else if(op==D34Trash)f->trashed=1;
    else if(op==D34Restore)f->trashed=0;
    else if(op!=D34Save)return 0;
    if(op==D34Save || op==D34Create){
        if(n)memmove(f->data,data,n);
        f->bytes=n;
    }
    for(i=v->base+1;i<=d->count;i++)if(i!=k && d->file[i].folder==f->folder)count++;
    if(count>=M26Items)return 0;
    f->revision=v->version+1;
    if(!d34_commit(d,k,f))return 0;
    if(renamed || op==D34Trash){
        d->preferred[k]=0;
        for(i=1;i<=B32Max;i++)if(d->app[i].current==k)d->app[i].current=0;
    }
    return k;
}

static int
d34_service(B32Server *s,unsigned client,B32Record *q)
{
    S33Shell *d=s->shell;
    D34Volume *v=d->volume;
    B32Peer *c=s->peer+client;
    S33File *f;
    char *path=(char *)s->buf,*dest;
    unsigned i,k=0,n=q->a,used=0,folder;
    if(!v)goto reply;
    if(q->op==D34Save){
        if(q->n<=B32Bytes)k=d34_mutate(d,D34Save,q->a,q->b,NULL,s->buf,q->n);
        goto reply;
    }
    if(!n || n>=D34Path || q->n<n+1 || path[n] || strlen(path)!=n)goto reply;
    dest=path+n+1;
    if(q->op==D34List){
        if(!strcmp(path,v->root[0]))folder=v->folder;
        else if(!strcmp(path,v->root[1]))folder=v->folder+1;
        else goto reply;
        for(i=v->base+1;i<=d->count;i++){
            f=d->file+i;
            if(f->folder!=folder || f->trashed)continue;
            dest=f->name+n+1;
            memmove(path+used,dest,strlen(dest)+1);
            used+=strlen(dest)+1;
        }
        return b32_reply(c,1,0,0,s->buf,used);
    }
    if(!d34_folder(v,path))goto reply;
    i=d34_lookup(d,path);
    if(q->op==D34Create){
        k=d34_mutate(d,D34Create,0,0,path,(unsigned char *)dest,q->n-n-1);
    }else if(i){
        f=d->file+i;
        if(q->op==D34Read && !f->trashed)
            return b32_reply(c,i,f->revision,0,f->data,f->bytes);
        if(q->op==D34Copy || q->op==D34Move){
            if(q->n<=n+1 || q->n>=n+1+D34Path || strlen(dest)!=q->n-n-1)goto reply;
            k=d34_mutate(d,q->op,i,f->revision,dest,NULL,0);
        }else if(q->op==D34Trash || q->op==D34Restore)
            k=d34_mutate(d,q->op,i,f->revision,NULL,NULL,0);
    }
reply:
    return b32_reply(c,k,k?d->file[k].revision:0,0,NULL,0);
}
