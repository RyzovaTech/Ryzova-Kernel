/* SPDX-License-Identifier: GPL-3.0-only */
/* A clean page always comes from the pinned input. A private page belongs
 * to exactly one view and never enters the shared, replaceable frame cache. */
struct CliPrivate {
    CliPrivate *next;
    uint64_t offset;
    unsigned char data[SPage];
};

static void
cli_drop_private(CliInputs *fs,CliView *v)
{
    unsigned i;
    if(!v->cow)return;
    for(i=0;i<CliBuckets;i++){
        while(v->pages[i]){
            CliPrivate *p=v->pages[i];
            v->pages[i]=p->next;
            free(p);
            fs->dirty--;
        }
    }
    v->cow=0;
}

/* The caller checks the complete range against the exact view length.
 * Account reads even on private hits and stores even on repeated writes.
 * The allocation limit also bounds first-touch copying across remaps. */
static int
cli_private_transfer(CliInputs *fs,CliView *v,uint64_t delta,unsigned char *buf,size_t n,unsigned right)
{
    unsigned total;
    if(right==CW_W){
        if(n>fs->write_limit-fs->charged)return CW_BOUNDS;
    }else if(n>CliReadLimit-fs->bytes-fs->view_bytes)return CW_BOUNDS;
    total=(unsigned)n;
    while(n){
        unsigned within=(unsigned)(delta%SPage);
        uint64_t base=delta-within;
        unsigned bucket=(unsigned)((base/SPage)%CliBuckets);
        unsigned take=SPage-within;
        CliPrivate *p;
        int rc;
        if(take>n)take=(unsigned)n;
        for(p=v->pages[bucket];p && p->offset!=base;p=p->next)
            ;
        if(!p && right==CW_W){
            unsigned len=v->length-base<SPage?(unsigned)(v->length-base):SPage;
            if(fs->dirty>=CliDirtyLimit || fs->allocated>=CliCopyLimit)return CW_BOUNDS;
            p=malloc(sizeof *p);
            if(!p)return CW_MEMORY;
            rc=cli_fetch(fs,v->source,v->offset+base,p->data,len);
            if(rc){free(p);return rc;}
            p->offset=base;
            p->next=v->pages[bucket];
            v->pages[bucket]=p;
            fs->allocated++;
            fs->dirty++;
            if(fs->dirty>fs->dirty_peak)fs->dirty_peak=fs->dirty;
        }
        if(right==CW_W)memcpy(p->data+within,buf,take);
        else if(p)memcpy(buf,p->data+within,take);
        else{
            rc=cli_fetch(fs,v->source,v->offset+delta,buf,take);
            if(rc)return rc;
        }
        delta+=take;
        buf+=take;
        n-=take;
    }
    if(right==CW_W){
        fs->charged+=total;
        fs->stored+=total;
    }else fs->view_bytes+=total;
    return CW_OK;
}
