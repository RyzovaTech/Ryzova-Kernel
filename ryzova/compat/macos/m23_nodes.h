/* SPDX-License-Identifier: GPL-3.0-only */
/* File contents are quota-limited storage, separate from guest RAM.
 * Indices are sorted, so holes cost no storage even above 4 GiB. */
static void
m23_shrink(Mac23World *w,Mac23Node *node,uint64_t size)
{
    Mac23Page **link=&node->blocks,*b;
    uint64_t start;
    while((b=*link)!=NULL){
        start=b->index*PgSize;
        if(start>=size){
            *link=b->next;
            free(b);
            node->pages--;
            w->pages--;
        }else{
            if(size-start<PgSize)memset(b->data+(unsigned)(size-start),0,PgSize-(unsigned)(size-start));
            link=&b->next;
        }
    }
    node->size=size;
}

static void
m23_freepages(Mac23Page *b)
{
    Mac23Page *next;
    while(b){next=b->next;free(b);b=next;}
}

/* Allocate all missing blocks before publishing a write. Quota failure
 * leaves the previous data, size and shared file position unchanged. */
static int
m23_reserve(Mac23World *w,Mac23Node *node,uint64_t at,unsigned n)
{
    uint64_t first=at/PgSize,end=(at+n-1)/PgSize;
    Mac23Page *added=NULL,*b=node->blocks,*q,**link;
    unsigned count=0;
    if(end-first>=M23Pages)return 0;
    while(first<=end){
        while(b && b->index<first)b=b->next;
        if(!b || b->index!=first){
            if(count>=M23Pages-w->pages || !(q=malloc(sizeof *q))){
                m23_freepages(added);
                return 0;
            }
            memset(q,0,sizeof *q);
            q->index=first;
            q->next=added;
            added=q;
            count++;
        }
        first++;
    }
    /* Added blocks are in descending order. All old blocks in this
     * interval are already present, so insert each at its sorted link. */
    while(added){
        b=added;
        added=added->next;
        link=&node->blocks;
        while(*link && (*link)->index<b->index)link=&(*link)->next;
        b->next=*link;
        *link=b;
    }
    node->pages+=count;
    w->pages+=count;
    if(w->pages>w->peak)w->peak=w->pages;
    return 1;
}

static void
m23_transfer(Mac23Node *node,uint64_t at,unsigned char *buf,unsigned n,int writing)
{
    Mac23Page *b=node->blocks;
    unsigned off,k;
    while(n){
        off=(unsigned)(at%PgSize);
        k=PgSize-off;
        if(k>n)k=n;
        while(b && b->index<at/PgSize)b=b->next;
        if(!b || b->index!=at/PgSize)memset(buf,0,k);
        else if(writing)memmove(b->data+off,buf,k);
        else memmove(buf,b->data+off,k);
        n-=k;at+=k;buf+=k;
    }
    if(writing && node->size<at)node->size=at;
}

/* Unlinked files stay live until the final open description disappears. */
static void
m23_reclaim(Mac23World *w,Mac23Node *node)
{
    if(node->parent || node->refs)return;
    m23_shrink(w,node,0);
    memset(node,0,sizeof *node);
}

static void
m23_release(Mac23World *w,Mac23Node *node)
{
    node->refs--;
    m23_reclaim(w,node);
}

static Mac23Node *
m23_new(Mac23World *w,Mac23Node *parent,const char *name,unsigned dir,unsigned mode)
{
    unsigned i;
    Mac23Node *node;
    for(i=0;i<M23Nodes;i++){
        node=&w->nodes[i];
        if(node->ino)continue;
        node->ino=++w->sequence;
        node->parent=parent?parent:node;
        node->mode=mode;
        node->dir=dir;
        memmove(node->name,name,strlen(name)+1);
        return node;
    }
    return NULL;
}

static int
m23_start(Mac22 *p)
{
    Mac23Node *node;
    Mac22 *parent;
    unsigned i;
    if(p->task){
        parent=p->task->parent;
        p->pid=p->task->pid;
        p->world=parent->world;
        p->cwd=parent->cwd;
        p->mask=parent->mask;
        p->pipes=parent->pipes;
        p->file=parent->file;
        p->length=parent->length;
        p->options.input=parent->options.input;
        for(i=0;i<M22Fds;i++){
            if(!parent->fd[i] || (parent->cloexec&(1U<<i)))continue;
            p->fd[i]=parent->fd[i];
            p->fd[i]->refs++;
        }
    }else{
        if(p->file>=0 && !strcmp(p->options.alias,"tmp"))return 0;
        p->world=malloc(sizeof *p->world);
        if(!p->world)return 0;
        memset(p->world,0,sizeof *p->world);
        p->pid=1000;
        p->mask=022;
        p->cwd=m23_new(p->world,NULL,"",1,0755);
        m23_new(p->world,p->cwd,"tmp",1,0777);
        if(p->file>=0){
            node=m23_new(p->world,p->cwd,p->options.alias,0,0444);
            node->grant=1;
            node->size=p->length;
        }
    }
    p->cwd->refs++;
    return 1;
}

static void
m23_finish(Mac22 *p)
{
    Mac23World *w=p->world;
    unsigned i;
    m23_release(w,p->cwd);
    if(p->task)return;
    for(i=0;i<M23Nodes;i++)m23_shrink(w,&w->nodes[i],0);
#ifdef CW_PLAN9
    fprint(2,"M23_VFS creates=%ud renames=%ud deleted=%ud blocks_peak=%ud blocks_left=%ud spawned=%ud waited=%ud child_peak=%ud\n",
#else
    fprintf(stderr,"M23_VFS creates=%u renames=%u deleted=%u blocks_peak=%u blocks_left=%u spawned=%u waited=%u child_peak=%u\n",
#endif
            w->creates,w->renames,w->deleted,w->peak,w->pages,w->started,w->waited,w->childpeak);
    free(w);
}
